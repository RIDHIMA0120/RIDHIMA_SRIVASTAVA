# System Log Anomaly Analysis

A lightweight, defensive log-review web application built for the **System Log Anomaly Analysis** cybersecurity project. It parses Windows Event Viewer CSV logs and Linux syslog/auth.log files, flags unusual patterns, builds a chronological timeline, and generates a structured Markdown/CSV report with benign explanations and administrator follow-up steps.

## Features
- **Zero external dependencies**: Runs on standard Python 3 (`http.server`, `csv`, `json`).
- **Dual OS support**: Includes realistic **Windows Event Viewer** and **Linux Syslog/Auth** samples, file upload (`.csv`, `.log`, `.txt`), and local Windows System/Application log inspection.
- **4-Step Investigation View**: For every flagged event, displays:
  1. What was recorded?
  2. Why does it look unusual?
  3. Possible benign explanation
  4. Suggested administrator follow-up
- **Chronological Event Timeline**: Groups consecutive repeated events into a clean timeline table.
- **Exportable Deliverables**: Export findings to **CSV** (for Excel/Google Sheets) or download the complete **Markdown Report (`.md`)** with an interactive submission checklist.

## How to Run
1. Open a terminal in `d:\ridhima_hcl`.
2. Start the server:
   ```powershell
   python app.py
   ```
3. Open `http://127.0.0.1:8000` in your browser.
