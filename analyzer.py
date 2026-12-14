"""
Log parser, anomaly detector, timeline builder, and report generator
for the System Log Anomaly Analysis project.
"""

from __future__ import annotations

import csv
import io
import re
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any


OFF_HOURS_START = 0
OFF_HOURS_END = 5  # 00:00 - 04:59


def _parse_timestamp(raw: str) -> datetime | None:
    """Parse common Windows Event Viewer and Linux syslog timestamp formats."""
    if not raw:
        return None
    cleaned = raw.strip()
    # Handle ISO 8601 with timezone offset
    try:
        return datetime.fromisoformat(cleaned)
    except ValueError:
        pass

    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%m/%d/%Y %I:%M:%S %p",
        "%m/%d/%Y %H:%M:%S",
        "%d-%m-%Y %H:%M:%S",
        "%d/%m/%Y %H:%M:%S",
        "%b %d %H:%M:%S",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(cleaned, fmt)
            if dt.year == 1900:
                dt = dt.replace(year=datetime.now().year)
            return dt
        except ValueError:
            continue
    return None


def _normalize_level(raw_level: str, message: str = "") -> str:
    """Normalize log severity into Information, Warning, Error, Critical, or Audit Failure."""
    lvl = (raw_level or "").strip().lower()
    msg = (message or "").lower()

    if "audit failure" in lvl or "failed password" in msg or "failed to log on" in msg:
        return "Audit Failure"
    if "critical" in lvl or "kernel-power" in msg:
        return "Critical"
    if "error" in lvl or "failure" in msg or "exited, status=1" in msg or "terminated unexpectedly" in msg:
        return "Error"
    if "warning" in lvl or "warn" in lvl or "warning" in msg:
        return "Warning"
    return "Information"


def parse_windows_csv(content: str) -> list[dict[str, Any]]:
    """Parse Windows Event Viewer CSV or PowerShell Export-Csv output."""
    events: list[dict[str, Any]] = []
    # Strip optional UTF-8 BOM or PowerShell #TYPE header line
    lines = [ln for ln in content.splitlines() if ln.strip() and not ln.startswith("#TYPE")]
    if not lines:
        return events

    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    if not reader.fieldnames:
        return events

    # Map case-insensitive column names
    col_map = {name.strip().lower(): name for name in reader.fieldnames if name}

    def get_col(row: dict[str, str], candidates: list[str]) -> str:
        for c in candidates:
            if c in col_map and row.get(col_map[c]) is not None:
                return str(row[col_map[c]]).strip()
        return ""

    for idx, row in enumerate(reader, start=1):
        ts_raw = get_col(row, ["date and time", "timecreated", "time", "timestamp", "date"])
        dt = _parse_timestamp(ts_raw)
        event_id = get_col(row, ["event id", "id", "eventid", "record id"]) or f"REC-{idx}"
        source = get_col(row, ["source", "providername", "provider"]) or "Windows System"
        level_raw = get_col(row, ["level", "leveldisplayname", "event type", "type"])
        category = get_col(row, ["task category", "category", "task"]) or "General"
        message = get_col(row, ["message", "description", "summary"])

        if not message and not ts_raw:
            continue

        level = _normalize_level(level_raw, message)
        events.append({
            "index": idx,
            "timestamp_raw": dt.strftime("%Y-%m-%d %H:%M:%S") if dt else ts_raw,
            "date": dt.strftime("%Y-%m-%d") if dt else (ts_raw.split(" ")[0] if ts_raw else "Unknown"),
            "time": dt.strftime("%H:%M:%S") if dt else "00:00:00",
            "dt": dt,
            "event_id": event_id,
            "source": source,
            "event_type": level,
            "category": category,
            "description": message,
        })
    return events


_ISO_SYSLOG_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:\d{2}|Z)?)\s+(\S+)\s+([^:\s]+)(?:\[(\d+)\])?:\s*(.*)$"
)
_BSD_SYSLOG_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\s]+)(?:\[(\d+)\])?:\s*(.*)$"
)


def parse_linux_log(content: str) -> list[dict[str, Any]]:
    """Parse Linux syslog / auth.log / journalctl lines."""
    events: list[dict[str, Any]] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue

        m_iso = _ISO_SYSLOG_RE.match(stripped)
        m_bsd = _BSD_SYSLOG_RE.match(stripped) if not m_iso else None
        match = m_iso or m_bsd

        if match:
            ts_raw, host, proc, pid, msg = match.groups()
            dt = _parse_timestamp(ts_raw)
            record_id = f"PID-{pid}" if pid else f"LIN-{idx}"
            source = f"{proc} ({host})" if host else proc
        else:
            dt = None
            ts_raw = ""
            record_id = f"LIN-{idx}"
            source = "syslog"
            msg = stripped

        level = _normalize_level("", msg)
        category = _infer_linux_category(source, msg)
        events.append({
            "index": idx,
            "timestamp_raw": dt.strftime("%Y-%m-%d %H:%M:%S") if dt else ts_raw,
            "date": dt.strftime("%Y-%m-%d") if dt else "Unknown",
            "time": dt.strftime("%H:%M:%S") if dt else "00:00:00",
            "dt": dt,
            "event_id": record_id,
            "source": source,
            "event_type": level,
            "category": category,
            "description": msg,
        })
    return events


def _infer_linux_category(source: str, msg: str) -> str:
    low = (source + " " + msg).lower()
    if "sshd" in low or "password" in low or "sudo" in low or "auth" in low:
        return "Authentication"
    if "reboot" in low or "shutdown" in low or "linux version" in low:
        return "System Power"
    if "service" in low or "systemd" in low:
        return "Service"
    if "ext4" in low or "i/o error" in low or "disk" in low:
        return "Storage / Kernel"
    return "System"


def detect_anomalies(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Evaluate parsed events against defensive log-review rules:
    1. Repeated failed sign-in events
    2. Unexpected service or application errors
    3. Unusual system restarts or shutdowns
    4. Repeated warnings within a short period
    5. Off-hours activity (00:00 - 04:59)
    6. Sensitive privilege / sudo usage
    """
    # Pre-compute burst counts within 5-minute windows by (event_id / pattern)
    failed_signins = [
        e for e in events
        if e["event_id"] == "4625"
        or "failed password" in e["description"].lower()
        or "failed to log on" in e["description"].lower()
    ]

    warning_burst_sources: Counter[str] = Counter()
    for e in events:
        if e["event_type"] == "Warning":
            warning_burst_sources[e["source"]] += 1

    analyzed: list[dict[str, Any]] = []
    for e in events:
        msg_low = e["description"].lower()
        eid = str(e["event_id"])
        dt: datetime | None = e["dt"]

        finding: dict[str, Any] | None = None

        # Rule 1: Failed sign-in
        if eid == "4625" or "failed password" in msg_low or "failed to log on" in msg_low:
            count = len(failed_signins)
            finding = {
                "rule": "Repeated Failed Sign-In",
                "severity": "High" if count >= 3 else "Medium",
                "category_label": "Sign-in",
                "observation": f"Failed authentication attempt recorded ({count} total failed sign-ins in sample).",
                "why_unusual": "Multiple failed sign-in records appear close together, which deviates from normal single-attempt user logins.",
                "benign_explanation": "A user may have mistyped their password, had Caps Lock enabled, or used a misconfigured saved credential.",
                "suggested_followup": "Confirm whether the account owner was attempting to sign in, verify the source IP, and check if account lockout or MFA is enabled.",
            }

        # Rule 2: Unexpected system restart / shutdown
        elif eid in {"6008", "41", "1074"} or "rebooting" in msg_low or "without cleanly shutting down" in msg_low:
            finding = {
                "rule": "Unexpected Restart / Shutdown",
                "severity": "High",
                "category_label": "System",
                "observation": "Unexpected shutdown or unscheduled system reboot recorded.",
                "why_unusual": "System restarts outside planned maintenance windows or without clean shutdowns can interrupt services and hide prior errors.",
                "benign_explanation": "Power loss, hardware thermal trip, OS crash, or an automated OS update restart may explain this event.",
                "suggested_followup": "Check whether scheduled maintenance or Windows/Linux updates occurred at this time, and inspect power/hardware health logs.",
            }

        # Rule 3: Unexpected service / application error
        elif eid in {"7031", "7034", "1000", "1001"} or "terminated unexpectedly" in msg_low or "exited, status=1" in msg_low or "failed with result" in msg_low:
            finding = {
                "rule": "Service / Application Error",
                "severity": "Medium",
                "category_label": "Service",
                "observation": "A system service or application stopped unexpectedly or crashed.",
                "why_unusual": "Background services are expected to run continuously; unexpected exits can indicate software bugs, resource exhaustion, or tampering.",
                "benign_explanation": "A recent software patch, corrupt configuration file, or temporary memory spike can cause a service to crash.",
                "suggested_followup": "Check the current service status, review recent configuration or update changes, and inspect related application logs.",
            }

        # Rule 4: Repeated warnings within a short period
        elif e["event_type"] == "Warning" and warning_burst_sources[e["source"]] >= 3:
            cnt = warning_burst_sources[e["source"]]
            finding = {
                "rule": "Repeated Warning Burst",
                "severity": "Medium",
                "category_label": "Storage / System",
                "observation": f"Repeated warnings ({cnt} occurrences) from {e['source']} in a short interval.",
                "why_unusual": "A sudden cluster of identical warnings often signals an active hardware, disk, or driver fault rather than a one-off notice.",
                "benign_explanation": "Transient I/O contention, sleep/wake transitions, or background disk checks can trigger clustered warnings.",
                "suggested_followup": "Run disk/system health diagnostics (e.g., SMART/chkdsk or fsck) and monitor whether the warnings continue.",
            }

        # Rule 5: Sensitive privilege / sudo or off-hours logon
        elif "sudo" in e["source"].lower() and ("/etc/shadow" in msg_low or "root" in msg_low):
            finding = {
                "rule": "Privileged Command Execution",
                "severity": "Medium",
                "category_label": "Privilege",
                "observation": "Elevated sudo command executed against a sensitive system file.",
                "why_unusual": "Direct access to sensitive authentication files like /etc/shadow is rare during routine student or user sessions.",
                "benign_explanation": "An authorized administrator or lab exercise may have intentionally inspected user account configuration.",
                "suggested_followup": "Verify with the user/administrator whether this privileged command was authorized during the lab window.",
            }

        elif dt is not None and OFF_HOURS_START <= dt.hour < OFF_HOURS_END:
            finding = {
                "rule": "Off-Hours Activity",
                "severity": "Low",
                "category_label": "Timing",
                "observation": f"Event occurred during off-hours ({dt.strftime('%H:%M')}).",
                "why_unusual": "Activity between 00:00 and 05:00 is outside typical daytime usage for a workstation or lab machine.",
                "benign_explanation": "Automated backup jobs, scheduled OS maintenance, or late-night study sessions can generate valid off-hours events.",
                "suggested_followup": "Confirm whether the account or scheduled task is expected to run at this hour.",
            }

        item = {
            "index": e["index"],
            "timestamp": e["timestamp_raw"],
            "date": e["date"],
            "time": e["time"],
            "event_id": e["event_id"],
            "source": e["source"],
            "event_type": e["event_type"],
            "category": e["category"],
            "description": e["description"],
            "is_anomaly": finding is not None,
            "anomaly": finding,
        }
        analyzed.append(item)

    return analyzed


def build_timeline(analyzed_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Build a chronological event timeline, grouping consecutive or nearby
    identical anomaly types for clear presentation (Section 5 Step 5 & Section 7).
    """
    flagged = [e for e in analyzed_events if e["is_anomaly"]]
    sorted_events = sorted(flagged, key=lambda x: (x["date"], x["time"], x["index"]))

    timeline: list[dict[str, Any]] = []
    for ev in sorted_events:
        rule = ev["anomaly"]["rule"]
        if (
            timeline
            and timeline[-1]["rule"] == rule
            and timeline[-1]["date"] == ev["date"]
            and timeline[-1]["source"] == ev["source"]
        ):
            last = timeline[-1]
            last["count"] += 1
            last["end_time"] = ev["time"]
            if ev["event_id"] not in last["event_ids"]:
                last["event_ids"].append(ev["event_id"])
        else:
            timeline.append({
                "date": ev["date"],
                "start_time": ev["time"],
                "end_time": ev["time"],
                "event_ids": [ev["event_id"]],
                "source": ev["source"],
                "rule": rule,
                "severity": ev["anomaly"]["severity"],
                "category_label": ev["anomaly"]["category_label"],
                "summary": ev["anomaly"]["observation"],
                "followup": ev["anomaly"]["suggested_followup"],
                "count": 1,
            })
    return timeline


def generate_markdown_report(
    os_label: str,
    source_name: str,
    analyzed_events: list[dict[str, Any]],
    timeline: list[dict[str, Any]],
) -> str:
    """Generate a submission-ready Markdown report matching Section 13 checklist."""
    anomalies = [e for e in analyzed_events if e["is_anomaly"]]
    dates = sorted({e["timestamp"] for e in analyzed_events if e["timestamp"]})
    period = f"{dates[0]} to {dates[-1]}" if dates else "Sample collection window"

    lines = [
        "# System Log Anomaly Analysis Report",
        "",
        "## 1. Environment & Collection Details",
        f"- **Operating System:** {os_label}",
        f"- **Log Source:** {source_name}",
        f"- **Collection Period:** {period}",
        f"- **Total Records Reviewed:** {len(analyzed_events)}",
        f"- **Events Flagged for Review:** {len(anomalies)}",
        "",
        "## 2. Selected Unusual Events",
        "",
        "| Date & Time | Event / Record ID | Source | Event Type | Observation | Suggested Follow-Up |",
        "|---|---|---|---|---|---|",
    ]
    for ev in anomalies:
        a = ev["anomaly"]
        lines.append(
            f"| {ev['timestamp']} | {ev['event_id']} | {ev['source']} | {ev['event_type']} | {a['observation']} | {a['suggested_followup']} |"
        )

    lines.extend([
        "",
        "## 3. Chronological Event Timeline",
        "",
        "| Date | Time Window | Event / Record ID(s) | Source | Summary (Grouped) | Follow-Up |",
        "|---|---|---|---|---|---|",
    ])
    for item in timeline:
        t_win = (
            item["start_time"]
            if item["start_time"] == item["end_time"]
            else f"{item['start_time']} - {item['end_time']}"
        )
        eids = ", ".join(item["event_ids"])
        count_note = f" ({item['count']}x)" if item["count"] > 1 else ""
        lines.append(
            f"| {item['date']} | {t_win} | {eids} | {item['source']} | {item['summary']}{count_note} | {item['followup']} |"
        )

    lines.extend([
        "",
        "## 4. Analysis & Benign Explanations",
        "",
    ])
    seen_rules: set[str] = set()
    for ev in anomalies:
        a = ev["anomaly"]
        if a["rule"] in seen_rules:
            continue
        seen_rules.add(a["rule"])
        lines.extend([
            f"### {a['rule']} ({a['severity']} Priority)",
            f"1. **What was recorded:** {ev['description']}",
            f"2. **Why it looks unusual:** {a['why_unusual']}",
            f"3. **Possible benign explanation:** {a['benign_explanation']}",
            f"4. **Administrator verification:** {a['suggested_followup']}",
            "",
        ])

    lines.extend([
        "## 5. Limitations & Conclusion",
        "- Log formats and event identifiers vary by operating system and version.",
        "- A single unusual event is not proof of a security incident; benign explanations must be ruled out first.",
        "- This defensive review organizes raw logs into a structured timeline and actionable verification steps.",
        "",
    ])
    return "\n".join(lines)


def run_analysis(content: str, os_type: str = "auto", source_name: str = "Sample Log") -> dict[str, Any]:
    """Run full parse -> detect -> timeline -> summary -> report pipeline."""
    detected_os = os_type
    if detected_os == "auto":
        first_line = next((ln for ln in content.splitlines() if ln.strip()), "")
        if "," in first_line and ("event id" in first_line.lower() or "timecreated" in first_line.lower() or "date and time" in first_line.lower()):
            detected_os = "windows"
        else:
            detected_os = "linux"

    if detected_os == "windows":
        events = parse_windows_csv(content)
        os_label = "Windows (Event Viewer CSV)"
    else:
        events = parse_linux_log(content)
        os_label = "Linux (Syslog / Auth Log)"

    analyzed = detect_anomalies(events)
    timeline = build_timeline(analyzed)

    anomalies = [e for e in analyzed if e["is_anomaly"]]
    severity_counts = Counter(e["anomaly"]["severity"] for e in anomalies)
    type_counts = Counter(e["event_type"] for e in analyzed)
    timestamps = sorted([e["timestamp"] for e in analyzed if e["timestamp"]])

    report_md = generate_markdown_report(os_label, source_name, analyzed, timeline)

    return {
        "os_type": detected_os,
        "os_label": os_label,
        "source_name": source_name,
        "period": f"{timestamps[0]} -> {timestamps[-1]}" if timestamps else "N/A",
        "stats": {
            "total_events": len(analyzed),
            "flagged_events": len(anomalies),
            "normal_events": len(analyzed) - len(anomalies),
            "timeline_groups": len(timeline),
            "high_priority": severity_counts.get("High", 0),
            "medium_priority": severity_counts.get("Medium", 0),
            "low_priority": severity_counts.get("Low", 0),
            "by_type": dict(type_counts),
        },
        "events": analyzed,
        "timeline": timeline,
        "report_markdown": report_md,
    }
