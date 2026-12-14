"""
Lightweight local web server for System Log Anomaly Analysis.
Uses only Python standard library modules for zero-dependency execution.
"""

from __future__ import annotations

import json
import mimetypes
import subprocess
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from analyzer import run_analysis
from sample_logs import LINUX_SAMPLE_LOG, WINDOWS_SAMPLE_CSV

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
HOST = "127.0.0.1"
PORT = 8000


def fetch_local_windows_logs(max_events: int = 40) -> str:
    """
    Safely fetch recent System and Application events from the local
    Windows machine using PowerShell Get-WinEvent (no admin rights required).
    """
    ps_script = (
        f"Get-WinEvent -LogName System,Application -MaxEvents {int(max_events)} "
        "| Select-Object "
        "@{Name='Date and Time';Expression={$_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')}}, "
        "@{Name='Event ID';Expression={$_.Id}}, "
        "@{Name='Source';Expression={$_.ProviderName}}, "
        "@{Name='Level';Expression={$_.LevelDisplayName}}, "
        "@{Name='Task Category';Expression={'System/App'}}, "
        "@{Name='Message';Expression={($_.Message -replace '[\\r\\n]+', ' ').Trim()}} "
        "| ConvertTo-Csv -NoTypeInformation"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_script],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(proc.stderr.strip() or "Unable to read local Windows Event Logs.")
    return proc.stdout


class LogAnalyzerHandler(BaseHTTPRequestHandler):
    """HTTP handler serving the UI and /api/analyze endpoint."""

    def log_message(self, format: str, *args: Any) -> None:
        # Keep console output clean
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        req_path = self.path.split("?", 1)[0]
        if req_path == "/":
            req_path = "/index.html"

        target = (STATIC_DIR / req_path.lstrip("/")).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "File not found")
            return

        mime, _ = mimetypes.guess_type(str(target))
        content = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self) -> None:
        if self.path != "/api/analyze":
            self.send_error(HTTPStatus.NOT_FOUND, "Unknown endpoint")
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            body = json.loads(raw_body) if raw_body else {}
        except json.JSONDecodeError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON payload."})
            return

        mode = body.get("mode", "sample_windows")
        try:
            if mode == "sample_windows":
                result = run_analysis(WINDOWS_SAMPLE_CSV, os_type="windows", source_name="Windows Sample (Event Viewer CSV)")
            elif mode == "sample_linux":
                result = run_analysis(LINUX_SAMPLE_LOG, os_type="linux", source_name="Linux Sample (syslog / auth.log)")
            elif mode == "live_windows":
                csv_text = fetch_local_windows_logs(max_events=50)
                result = run_analysis(csv_text, os_type="windows", source_name="Local Windows System & Application Logs")
            elif mode == "upload":
                content = body.get("content", "")
                filename = body.get("filename", "Uploaded Log")
                if not content.strip():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Uploaded file is empty."})
                    return
                result = run_analysis(content, os_type="auto", source_name=f"Uploaded: {filename}")
            else:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Unsupported mode: {mode}"})
                return

            self._send_json(HTTPStatus.OK, result)
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), LogAnalyzerHandler)
    print(f"System Log Anomaly Analysis running at http://{HOST}:{PORT}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
        server.server_close()


if __name__ == "__main__":
    main()
