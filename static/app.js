const state = {
  analysis: null,
  selectedIndex: null,
};

const els = {
  datasetSelect: document.getElementById("datasetSelect"),
  fileUpload: document.getElementById("fileUpload"),
  exportCsvBtn: document.getElementById("exportCsvBtn"),
  exportMdBtn: document.getElementById("exportMdBtn"),
  copyReportBtn: document.getElementById("copyReportBtn"),
  metaSummary: document.getElementById("metaSummary"),
  kpiTotal: document.getElementById("kpiTotal"),
  kpiOs: document.getElementById("kpiOs"),
  kpiFlagged: document.getElementById("kpiFlagged"),
  kpiNormal: document.getElementById("kpiNormal"),
  kpiTimeline: document.getElementById("kpiTimeline"),
  kpiHigh: document.getElementById("kpiHigh"),
  kpiMedLow: document.getElementById("kpiMedLow"),
  searchInput: document.getElementById("searchInput"),
  typeFilter: document.getElementById("typeFilter"),
  flaggedOnlyToggle: document.getElementById("flaggedOnlyToggle"),
  visibleCount: document.getElementById("visibleCount"),
  eventsTableBody: document.getElementById("eventsTableBody"),
  timelineTableBody: document.getElementById("timelineTableBody"),
  reportPreview: document.getElementById("reportPreview"),
  detailEmpty: document.getElementById("detailEmpty"),
  detailContent: document.getElementById("detailContent"),
  detailSeverityBadge: document.getElementById("detailSeverityBadge"),
  detailEventId: document.getElementById("detailEventId"),
  detailRuleTitle: document.getElementById("detailRuleTitle"),
  detailTimestamp: document.getElementById("detailTimestamp"),
  detailRecorded: document.getElementById("detailRecorded"),
  detailSource: document.getElementById("detailSource"),
  detailWhy: document.getElementById("detailWhy"),
  detailBenign: document.getElementById("detailBenign"),
  detailFollowup: document.getElementById("detailFollowup"),
};

function badgeClassForType(type) {
  const t = (type || "").toLowerCase();
  if (t.includes("audit") || t === "error" || t === "critical") return "badge-error";
  if (t === "warning") return "badge-warning";
  return "badge-info";
}

function badgeClassForSeverity(sev) {
  const s = (sev || "").toLowerCase();
  if (s === "high") return "badge-high";
  if (s === "medium") return "badge-medium";
  if (s === "low") return "badge-low";
  return "badge-normal";
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function fetchAnalysis(payload) {
  els.metaSummary.textContent = "Analyzing log records...";
  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      alert(data.error || "Failed to analyze logs.");
      els.metaSummary.textContent = data.error || "Analysis error.";
      return;
    }
    state.analysis = data;
    state.selectedIndex = null;
    renderAll();
  } catch (err) {
    alert("Could not reach local analysis server.");
    els.metaSummary.textContent = "Server connection error.";
  }
}

function renderAll() {
  const data = state.analysis;
  if (!data) return;

  const { stats } = data;
  els.metaSummary.textContent = `${data.source_name} | Period: ${data.period}`;
  els.kpiTotal.textContent = stats.total_events;
  els.kpiOs.textContent = data.os_label;
  els.kpiFlagged.textContent = stats.flagged_events;
  els.kpiNormal.textContent = `${stats.normal_events} routine records`;
  els.kpiTimeline.textContent = stats.timeline_groups;
  els.kpiHigh.textContent = stats.high_priority;
  els.kpiMedLow.textContent = `${stats.medium_priority} medium / ${stats.low_priority} low`;

  renderEventsTable();
  renderTimelineTable();
  els.reportPreview.textContent = data.report_markdown;

  // Auto-select first flagged event if available
  const firstFlagged = data.events.find((e) => e.is_anomaly) || data.events[0];
  if (firstFlagged) {
    selectEvent(firstFlagged.index);
  } else {
    els.detailEmpty.classList.remove("hidden");
    els.detailContent.classList.add("hidden");
  }
}

function getFilteredEvents() {
  if (!state.analysis) return [];
  const q = els.searchInput.value.trim().toLowerCase();
  const typeVal = els.typeFilter.value;
  const flaggedOnly = els.flaggedOnlyToggle.checked;

  return state.analysis.events.filter((ev) => {
    if (flaggedOnly && !ev.is_anomaly) return false;
    if (typeVal !== "all" && ev.event_type !== typeVal) return false;
    if (q) {
      const hay = `${ev.event_id} ${ev.source} ${ev.description} ${ev.timestamp}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function renderEventsTable() {
  const rows = getFilteredEvents();
  els.visibleCount.textContent = `${rows.length} record${rows.length === 1 ? "" : "s"} shown`;

  if (rows.length === 0) {
    els.eventsTableBody.innerHTML = `
      <tr>
        <td colspan="6" style="text-align:center; color: var(--text-muted); padding: 24px;">
          No matching log records found for the current filters.
        </td>
      </tr>`;
    return;
  }

  els.eventsTableBody.innerHTML = rows
    .map((ev) => {
      const isSelected = ev.index === state.selectedIndex ? "selected" : "";
      const statusBadge = ev.is_anomaly
        ? `<span class="badge ${badgeClassForSeverity(ev.anomaly.severity)}">${escapeHtml(ev.anomaly.severity)} · ${escapeHtml(ev.anomaly.rule)}</span>`
        : `<span class="badge badge-normal">Routine</span>`;

      return `
        <tr data-index="${ev.index}" class="${isSelected}">
          <td class="mono">${escapeHtml(ev.timestamp)}</td>
          <td class="mono">${escapeHtml(ev.event_id)}</td>
          <td>${escapeHtml(ev.source)}</td>
          <td><span class="badge ${badgeClassForType(ev.event_type)}">${escapeHtml(ev.event_type)}</span></td>
          <td class="desc-cell">${escapeHtml(ev.description)}</td>
          <td>${statusBadge}</td>
        </tr>`;
    })
    .join("");

  els.eventsTableBody.querySelectorAll("tr[data-index]").forEach((tr) => {
    tr.addEventListener("click", () => {
      selectEvent(Number(tr.dataset.index));
    });
  });
}

function selectEvent(idx) {
  if (!state.analysis) return;
  const ev = state.analysis.events.find((e) => e.index === idx);
  if (!ev) return;

  state.selectedIndex = idx;
  els.eventsTableBody.querySelectorAll("tr[data-index]").forEach((tr) => {
    tr.classList.toggle("selected", Number(tr.dataset.index) === idx);
  });

  els.detailEmpty.classList.add("hidden");
  els.detailContent.classList.remove("hidden");

  els.detailEventId.textContent = `Event ID: ${ev.event_id}`;
  els.detailTimestamp.textContent = ev.timestamp;
  els.detailRecorded.textContent = ev.description;
  els.detailSource.textContent = `${ev.source} (${ev.event_type})`;

  if (ev.is_anomaly) {
    const a = ev.anomaly;
    els.detailSeverityBadge.className = `badge ${badgeClassForSeverity(a.severity)}`;
    els.detailSeverityBadge.textContent = `${a.severity} Priority`;
    els.detailRuleTitle.textContent = a.rule;
    els.detailWhy.textContent = a.why_unusual;
    els.detailBenign.textContent = a.benign_explanation;
    els.detailFollowup.textContent = a.suggested_followup;
  } else {
    els.detailSeverityBadge.className = "badge badge-normal";
    els.detailSeverityBadge.textContent = "Routine Activity";
    els.detailRuleTitle.textContent = "Baseline System Event";
    els.detailWhy.textContent = "This record matches expected operating-system behavior and did not trigger an anomaly rule.";
    els.detailBenign.textContent = "Normal scheduled or user-initiated activity.";
    els.detailFollowup.textContent = "No action required unless correlated with another flagged event.";
  }
}

function renderTimelineTable() {
  const timeline = state.analysis?.timeline || [];
  if (timeline.length === 0) {
    els.timelineTableBody.innerHTML = `
      <tr>
        <td colspan="7" style="text-align:center; color: var(--text-muted); padding: 24px;">
          No unusual events to display in the timeline.
        </td>
      </tr>`;
    return;
  }

  els.timelineTableBody.innerHTML = timeline
    .map((item) => {
      const timeWindow =
        item.start_time === item.end_time
          ? item.start_time
          : `${item.start_time} – ${item.end_time}`;
      const countBadge = item.count > 1 ? ` <strong>(${item.count}x)</strong>` : "";
      return `
        <tr>
          <td class="mono">${escapeHtml(item.date)}</td>
          <td class="mono">${escapeHtml(timeWindow)}</td>
          <td class="mono">${escapeHtml(item.event_ids.join(", "))}</td>
          <td>${escapeHtml(item.source)}</td>
          <td>${escapeHtml(item.summary)}${countBadge}</td>
          <td><span class="badge ${badgeClassForSeverity(item.severity)}">${escapeHtml(item.severity)}</span></td>
          <td>${escapeHtml(item.followup)}</td>
        </tr>`;
    })
    .join("");
}

function downloadFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function exportCsv() {
  if (!state.analysis) return;
  const headers = [
    "Date and Time",
    "Event ID",
    "Source",
    "Event Type",
    "Description",
    "Observation",
    "Suggested Follow-up",
  ];
  const rows = state.analysis.events
    .filter((e) => e.is_anomaly)
    .map((e) => [
      e.timestamp,
      e.event_id,
      e.source,
      e.event_type,
      e.description,
      e.anomaly.observation,
      e.anomaly.suggested_followup,
    ]);

  const csvLines = [headers, ...rows]
    .map((row) => row.map((cell) => `"${String(cell ?? "").replace(/"/g, '""')}"`).join(","))
    .join("\n");

  downloadFile("system_log_findings.csv", csvLines, "text/csv;charset=utf-8");
}

// Event Listeners
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
  });
});

els.datasetSelect.addEventListener("change", () => {
  fetchAnalysis({ mode: els.datasetSelect.value });
});

els.fileUpload.addEventListener("change", (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    fetchAnalysis({
      mode: "upload",
      filename: file.name,
      content: String(reader.result || ""),
    });
  };
  reader.readAsText(file);
  e.target.value = "";
});

[els.searchInput, els.typeFilter, els.flaggedOnlyToggle].forEach((el) => {
  el.addEventListener("input", renderEventsTable);
  el.addEventListener("change", renderEventsTable);
});

els.exportCsvBtn.addEventListener("click", exportCsv);
els.exportMdBtn.addEventListener("click", () => {
  if (!state.analysis) return;
  downloadFile("system_log_anomaly_report.md", state.analysis.report_markdown, "text/markdown;charset=utf-8");
});

els.copyReportBtn.addEventListener("click", async () => {
  if (!state.analysis) return;
  await navigator.clipboard.writeText(state.analysis.report_markdown);
  const orig = els.copyReportBtn.textContent;
  els.copyReportBtn.textContent = "Copied";
  setTimeout(() => {
    els.copyReportBtn.textContent = orig;
  }, 1500);
});

// Initial load
fetchAnalysis({ mode: "sample_windows" });
