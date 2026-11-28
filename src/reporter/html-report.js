import { sanitizeOutputText } from "../normalizer/redact.js";
import { normalizeReportLang } from "./i18n.js";

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function escapeJsonForScript(obj) {
  return sanitizeOutputText(JSON.stringify(obj))
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

const UI_STRINGS = {
  en: {
    pageTitle: (name) => `AiSG Security Report | ${name}`,
    skipToMain: "Skip to main report",
    subtitlePrefix: "Pre-launch Security Audit",
    gatePassed: "PASSED",
    gateBlocked: "BLOCKED",
    gatePassedSub: "No confirmed or unverified Critical/High issues remain open.",
    gateBlockedSub: "Open issues or tool checks require action before launch.",
    progressHeading: "Progress Since Previous Audit",
    progressFirst: "First recorded audit for this project (no previous run to compare yet).",
    summaryHeading: "Findings Summary",
    sevColHeader: "Severity",
    gateStatusPrefix: "Gate Status",
    scannersHeading: "Security Scanners",
    trendHeading: "Open Critical & High Findings Across Audits",
    trendEmpty: "Run another scan later to compare audit trends over time.",
    filterLabel: "Filter findings",
    severityGroupLabel: "Filter by severity",
    statusGroupLabel: "Filter by verification status",
    allSeverities: "All Severities",
    allStatuses: "All Statuses",
    confirmedLabel: "Confirmed",
    needsReviewLabel: "Needs Review",
    fixedLabel: "Verified Fixed",
    waivedLabel: "Waived",
    copySummaryBtn: "Copy Team Summary",
    copyFindingBtn: "Copy Finding",
    copiedFeedback: "Copied",
    copyFailedFeedback: "Copy failed",
    emptyFindingsTitle: "No open findings in this audit",
    emptyFindingsDesc: "All mandatory scanners passed without confirmed or suspected issues. Re-run after future code changes.",
    emptyFilterTitle: "No findings match this filter",
    emptyFilterDesc: "Try switching back to All Severities and All Statuses to inspect every item.",
    resetFilterBtn: "Show All Findings",
    locationLabel: "Location",
    scannerLabel: "Scanner",
    impactLabel: "Real Impact",
    fixLabel: "Recommended Fix",
    evidenceLabel: "Redacted Evidence",
    retestLabel: "Re-test",
    exceptionsHeading: "Temporary Exceptions & Audit History",
    noExceptions: "No active temporary exceptions applied.",
    colRunId: "Run ID",
    colType: "Type",
    colGate: "Gate",
    colCrit: "Critical",
    colHigh: "High",
    colFixed: "Verified Fixed",
    historyTableCaption: "Recorded security audit history",
    noticeText: "Automated tools and AI code reviews reduce risk but do not prove 100% immunity. Conduct a professional security review before launching apps handling money or sensitive user data.",
    sevNames: {
      critical: "Critical",
      high: "High",
      medium: "Medium",
      low: "Low",
      informational: "Info"
    },
    statusNames: {
      confirmed: "Confirmed",
      needs_validation: "Needs Review",
      fixed_verified: "Verified Fixed",
      waived: "Waived",
      rejected: "Dismissed"
    },
    toolStatusNames: {
      passed: "Passed",
      timeout: "Timed out",
      failed: "Failed",
      missing: "Missing",
      not_installed: "Not installed",
      skipped_offline: "Skipped offline",
      blocked_by_guardrail: "Blocked by guardrail"
    }
  },
  id: {
    pageTitle: (name) => `Laporan Keamanan AiSG | ${name}`,
    skipToMain: "Langsung ke isi laporan",
    subtitlePrefix: "Audit Keamanan Sebelum Rilis",
    gatePassed: "LOLOS",
    gateBlocked: "DIBLOKIR",
    gatePassedSub: "Tidak ada masalah Kritis atau Tinggi yang masih terbuka.",
    gateBlockedSub: "Masih ada celah terbuka atau alat yang perlu ditindaklanjuti sebelum rilis.",
    progressHeading: "Perbandingan dari Audit Sebelumnya",
    progressFirst: "Ini adalah audit pertama yang tercatat (belum ada hasil sebelumnya untuk dibandingkan).",
    summaryHeading: "Ringkasan Temuan",
    sevColHeader: "Tingkat",
    gateStatusPrefix: "Status Gerbang",
    scannersHeading: "Alat Pemeriksa",
    trendHeading: "Tren Masalah Kritis & Tinggi per Audit",
    trendEmpty: "Jalankan pemeriksaan berikutnya nanti untuk melihat perbandingan tren dari waktu ke waktu.",
    filterLabel: "Saring daftar temuan",
    severityGroupLabel: "Saring berdasarkan tingkat bahaya",
    statusGroupLabel: "Saring berdasarkan status kepastian",
    allSeverities: "Semua Tingkat",
    allStatuses: "Semua Status",
    confirmedLabel: "Terbukti",
    needsReviewLabel: "Perlu Dicek",
    fixedLabel: "Terbukti Beres",
    waivedLabel: "Ditunda",
    copySummaryBtn: "Salin Ringkasan Tim",
    copyFindingBtn: "Salin Temuan",
    copiedFeedback: "Tersalin",
    copyFailedFeedback: "Gagal menyalin",
    emptyFindingsTitle: "Tidak ada temuan terbuka pada audit ini",
    emptyFindingsDesc: "Semua alat wajib selesai memeriksa tanpa temuan terbuka. Jalankan ulang setelah ada perubahan kode baru.",
    emptyFilterTitle: "Tidak ada temuan yang cocok dengan saringan",
    emptyFilterDesc: "Pilih Semua Tingkat dan Semua Status untuk melihat kembali seluruh daftar temuan.",
    resetFilterBtn: "Tampilkan Semua",
    locationLabel: "Lokasi",
    scannerLabel: "Pemeriksa",
    impactLabel: "Dampak Nyata",
    fixLabel: "Langkah Perbaikan",
    evidenceLabel: "Bukti (Disamarkan)",
    retestLabel: "Tes Ulang",
    exceptionsHeading: "Pengecualian Sementara & Riwayat Audit",
    noExceptions: "Tidak ada pengecualian sementara yang aktif.",
    colRunId: "Nomor Sesi",
    colType: "Jenis",
    colGate: "Gerbang",
    colCrit: "Kritis",
    colHigh: "Tinggi",
    colFixed: "Terbukti Beres",
    historyTableCaption: "Daftar riwayat pemeriksaan keamanan",
    noticeText: "Alat otomatis dan tinjauan AI membantu menurunkan risiko, tetapi tidak menjamin aplikasi kebal 100% dari serangan. Lakukan peninjauan keamanan profesional sebelum meluncurkan aplikasi yang mengelola uang atau data penting pengguna.",
    sevNames: {
      critical: "Kritis",
      high: "Tinggi",
      medium: "Sedang",
      low: "Rendah",
      informational: "Informasi"
    },
    statusNames: {
      confirmed: "Terbukti",
      needs_validation: "Perlu Dicek",
      fixed_verified: "Terbukti Beres",
      waived: "Ditunda",
      rejected: "Ditolak Pemeriksa"
    },
    toolStatusNames: {
      passed: "Selesai",
      timeout: "Melebihi waktu",
      failed: "Gagal",
      missing: "Belum terpasang",
      not_installed: "Belum terpasang",
      skipped_offline: "Dilewati (offline)",
      blocked_by_guardrail: "Ditolak pagar"
    }
  }
};

function renderTrendChartSvg(historyRows, t) {
  if (!historyRows || historyRows.length === 0) {
    return `<p class="muted-note">${escapeHtml(t.trendEmpty)}</p>`;
  }
  const recent = historyRows.slice(-8);
  const maxVal = Math.max(1, ...recent.map((r) => (r.critical_open || 0) + (r.high_open || 0) + (r.fixed_verified || 0)));
  const width = 560;
  const height = 140;
  const padX = 20;
  const plotW = width - padX * 2;
  const barStep = plotW / recent.length;
  const barW = Math.min(34, Math.max(14, barStep * 0.55));

  const bars = recent.map((row, idx) => {
    const openTotal = (row.critical_open || 0) + (row.high_open || 0);
    const fixedTotal = row.fixed_verified || 0;
    const x = padX + idx * barStep + (barStep - barW) / 2;
    const openH = Math.round((openTotal / maxVal) * 86);
    const fixedH = Math.round((fixedTotal / maxVal) * 86);
    const openY = 104 - openH;
    const fixedY = 104 - fixedH;
    const stampLabel = String(row.run_id || "").slice(0, 10);
    const halfW = Math.max(6, Math.floor(barW / 2) - 1);

    return [
      `<g>`,
      `<rect x="${x.toFixed(1)}" y="${openY}" width="${halfW}" height="${Math.max(2, openH)}" rx="2" fill="#D92D20"><title>${escapeHtml(stampLabel)}: ${openTotal} open</title></rect>`,
      `<rect x="${(x + halfW + 2).toFixed(1)}" y="${fixedY}" width="${halfW}" height="${Math.max(2, fixedH)}" rx="2" fill="#22C55E"><title>${escapeHtml(stampLabel)}: ${fixedTotal} fixed</title></rect>`,
      `<text x="${(x + barW / 2).toFixed(1)}" y="124" text-anchor="middle" fill="#B6C0CC" font-size="10">${escapeHtml(stampLabel.slice(5))}</text>`,
      `</g>`
    ].join("");
  }).join("");

  return `
    <figure class="trend-figure">
      <svg viewBox="0 0 ${width} ${height}" role="img" aria-label="${escapeHtml(t.trendHeading)}" class="trend-svg">
        <title>${escapeHtml(t.trendHeading)}</title>
        <line x1="${padX}" y1="104" x2="${width - padX}" y2="104" stroke="#2A313C" stroke-width="1" />
        ${bars}
      </svg>
      <figcaption class="trend-legend">
        <span class="legend-item"><span class="swatch swatch-open" aria-hidden="true"></span> ${escapeHtml(t.colCrit)} + ${escapeHtml(t.colHigh)}</span>
        <span class="legend-item"><span class="swatch swatch-fixed" aria-hidden="true"></span> ${escapeHtml(t.colFixed)}</span>
      </figcaption>
    </figure>
  `;
}

function resolveDisplayStatus(finding) {
  if (finding.retest_status === "fixed_verified") return "fixed_verified";
  if (finding.retest_status === "waived") return "waived";
  return finding.verification_status || "needs_validation";
}

function buildCopySummaryText(payload, progressText, t) {
  const gateText = payload.gate_status === "PASSED" ? t.gatePassed : t.gateBlocked;
  const openItems = (payload.findings || []).filter(
    (f) => f.verification_status !== "rejected" && f.retest_status !== "fixed_verified" && f.retest_status !== "waived"
  );
  const topLines = openItems.slice(0, 5).map(
    (f, i) => `${i + 1}. [${t.sevNames[f.severity] || f.severity}] ${f.title} (${f.location?.file || "unknown"}:${f.location?.start_line || 1})`
  );
  return [
    `AiSG ${t.subtitlePrefix}: ${payload.project_name}`,
    `${t.gateStatusPrefix}: ${gateText}`,
    progressText,
    topLines.length > 0 ? topLines.join("\n") : t.emptyFindingsTitle
  ].join("\n");
}

/**
 * Renders a self-contained, offline-safe, accessible HTML report aligned with the official AiSG GitHub banner palette.
 */
export function renderHtmlReport({
  structuredPayload,
  priorHistory = [],
  progressText = "",
  lang = "en"
}) {
  const cleanLang = normalizeReportLang(lang);
  const t = UI_STRINGS[cleanLang];
  const isPassed = structuredPayload.gate_status === "PASSED";
  const gateLabel = isPassed ? t.gatePassed : t.gateBlocked;
  const gateSub = isPassed ? t.gatePassedSub : t.gateBlockedSub;

  const visibleFindings = (structuredPayload.findings || []).filter((f) => f.verification_status !== "rejected");
  const allHistoryRows = [...(priorHistory || [])];
  if (structuredPayload.run_id) {
    const c = structuredPayload.counts?.confirmed || {};
    const w = structuredPayload.counts?.waived || {};
    allHistoryRows.push({
      run_id: structuredPayload.run_id,
      source: structuredPayload.profile?.targetUrl ? "scan-live" : (structuredPayload.remediation_summary ? "verify-fix" : "scan"),
      gate_status: structuredPayload.gate_status,
      critical_open: c.critical || 0,
      high_open: c.high || 0,
      fixed_verified: structuredPayload.counts?.fixed_verified || 0,
      waived: (w.critical || 0) + (w.high || 0) + (w.medium || 0)
    });
  }

  const copySummaryPlain = buildCopySummaryText(structuredPayload, progressText || t.progressFirst, t);

  const severityRows = ["critical", "high", "medium", "low", "informational"].map((sev) => {
    const conf = structuredPayload.counts?.confirmed?.[sev] || 0;
    const unv = structuredPayload.counts?.needs_validation?.[sev] || 0;
    const waiv = structuredPayload.counts?.waived?.[sev] || 0;
    return `
      <tr>
        <th scope="row"><span class="sev-cell"><span class="sev-dot sev-${escapeHtml(sev)}" aria-hidden="true"></span><span>${escapeHtml(t.sevNames[sev])}</span></span></th>
        <td>${conf}</td>
        <td>${unv}</td>
        <td>${waiv}</td>
      </tr>
    `;
  }).join("");

  const scannerRows = Object.entries(structuredPayload.tools_status || {}).map(([tool, st]) => {
    const label = t.toolStatusNames[st] || st;
    const cls = st === "passed" ? "tool-ok" : (st === "skipped_offline" || st === "not_installed" ? "tool-muted" : "tool-fail");
    return `
      <li class="scanner-row">
        <span class="scanner-name">${escapeHtml(tool)}</span>
        <span class="scanner-state ${cls}">${escapeHtml(label)}</span>
      </li>
    `;
  }).join("");

  const findingCardsHtml = visibleFindings.map((f, index) => {
    const dispStatus = resolveDisplayStatus(f);
    const sevLabel = t.sevNames[f.severity] || f.severity;
    const stLabel = t.statusNames[dispStatus] || dispStatus;
    const cardTextId = `finding-copy-${index}`;
    const cardCopyText = [
      `[${sevLabel} | ${stLabel}] ${f.title} (${f.finding_id})`,
      `${t.locationLabel}: ${f.location?.file || "unknown"}:${f.location?.start_line || 1}`,
      `${t.impactLabel}: ${f.impact || ""}`,
      `${t.fixLabel}: ${f.remediation || ""}`
    ].join("\n");

    return `
      <article class="finding-card" data-severity="${escapeHtml(f.severity)}" data-status="${escapeHtml(dispStatus)}">
        <div class="finding-head">
          <div class="finding-title-wrap">
            <div class="finding-meta-row">
              <span class="badge badge-sev-${escapeHtml(f.severity)}">${escapeHtml(sevLabel)}</span>
              <span class="badge badge-st-${escapeHtml(dispStatus)}">${escapeHtml(stLabel)}</span>
              <code class="finding-id">${escapeHtml(f.finding_id)}</code>
            </div>
            <h3 class="finding-title">${escapeHtml(f.title)}</h3>
          </div>
          <span class="copy">
            <button type="button" class="btn-secondary copy-button" command="--copy" commandfor="${cardTextId}" aria-label="${escapeHtml(`${t.copyFindingBtn} ${f.finding_id}`)}">${escapeHtml(t.copyFindingBtn)}</button>
            <span class="tip" role="status"></span>
          </span>
        </div>
        <pre id="${cardTextId}" class="visually-hidden">${escapeHtml(cardCopyText)}</pre>
        <p class="finding-loc"><span class="label-inline">${escapeHtml(t.locationLabel)}:</span> <code>${escapeHtml(f.location?.file || "unknown")}:${escapeHtml(f.location?.start_line || 1)}</code> | <span class="label-inline">${escapeHtml(t.scannerLabel)}:</span> ${escapeHtml((f.source_tools || []).join(", "))}</p>
        <p class="finding-summary">${escapeHtml(f.summary)}</p>
        <dl class="finding-details">
          <div><dt>${escapeHtml(t.impactLabel)}</dt><dd>${escapeHtml(f.impact)}</dd></div>
          <div><dt>${escapeHtml(t.fixLabel)}</dt><dd>${escapeHtml(f.remediation)}</dd></div>
          <div><dt>${escapeHtml(t.evidenceLabel)}</dt><dd><code>${escapeHtml(f.redacted_evidence)}</code></dd></div>
          ${f.retest_evidence ? `<div><dt>${escapeHtml(t.retestLabel)}</dt><dd>${escapeHtml(f.retest_evidence)}</dd></div>` : ""}
        </dl>
      </article>
    `;
  }).join("");

  const activeExceptions = structuredPayload.exceptions?.active_used || [];
  const exceptionsHtml = activeExceptions.length === 0
    ? `<p class="muted-note">${escapeHtml(t.noExceptions)}</p>`
    : `<ul class="plain-list">${activeExceptions.map((ex) => `<li><code>${escapeHtml(ex.matched_finding_id || ex.finding_id)}</code>: ${escapeHtml(ex.reason)} (${escapeHtml(ex.approved_by)}, ${escapeHtml(ex.expires_at)})</li>`).join("")}</ul>`;

  const historyRowsHtml = [...allHistoryRows].reverse().slice(0, 10).map((row) => {
    const rowGate = row.gate_status === "PASSED" ? t.gatePassed : t.gateBlocked;
    const gateCls = row.gate_status === "PASSED" ? "tool-ok" : "tool-fail";
    return `
      <tr>
        <th scope="row"><code>${escapeHtml(row.run_id)}</code></th>
        <td>${escapeHtml(row.source || "scan")}</td>
        <td><span class="${gateCls}">${escapeHtml(rowGate)}</span></td>
        <td>${Number(row.critical_open || 0)}</td>
        <td>${Number(row.high_open || 0)}</td>
        <td>${Number(row.fixed_verified || 0)}</td>
      </tr>
    `;
  }).join("");

  const profileSummary = [
    (structuredPayload.profile?.languages || []).join(", ") || "-",
    (structuredPayload.profile?.frameworks || []).join(", "),
    (structuredPayload.profile?.domains || []).join(", ")
  ].filter(Boolean).join(" | ");

  const rawHtml = `<!doctype html>
<html lang="${cleanLang}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
  <title>${escapeHtml(t.pageTitle(structuredPayload.project_name || "project"))}</title>
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 40 40'%3E%3Crect width='40' height='40' rx='6' fill='%2314181D'/%3E%3Cpath d='M11 33V10h18v23h-5V15H16v18z' fill='%23F5F5F4'/%3E%3Crect x='2' y='18' width='36' height='4' fill='%23D92D20'/%3E%3C/svg%3E" />
  <style>
    :root {
      --bg-canvas: #0d1117;
      --bg-surface: #14181d;
      --bg-card: #161b22;
      --border-subtle: #2a313c;
      --text-primary: #f5f5f4;
      --text-secondary: #c4cdd8;
      --accent-red: #d92d20;
      --accent-red-strong: #b91c1c;
      --accent-green: #22c55e;
      --accent-green-ink: #0a2e16;
      --accent-green-text: #4ade80;
      --accent-amber-text: #fcd34d;
      --accent-red-soft: #fca5a5;
      --target-size: 44px;
    }
    *, *::before, *::after { box-sizing: border-box; }
    html { scroll-padding-top: 1.5rem; }
    body {
      margin: 0;
      background: var(--bg-canvas);
      color: var(--text-primary);
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif;
      line-height: 1.55;
      overflow-wrap: break-word;
    }
    code, pre {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      overflow-wrap: anywhere;
    }
    h1, h2, h3 { text-wrap: balance; margin-top: 0; }
    p, li, dd { text-wrap: pretty; }
    .visually-hidden:where(:not(:focus-within, :active)) {
      position: absolute !important;
      clip-path: inset(50%) !important;
      overflow: hidden !important;
      width: 1px !important;
      height: 1px !important;
      margin: -1px !important;
      padding: 0 !important;
      border: 0 !important;
      white-space: nowrap !important;
    }
    .skip-link:focus {
      position: fixed;
      top: 0.75rem;
      left: 0.75rem;
      z-index: 100;
      background: var(--text-primary);
      color: var(--bg-canvas);
      padding: 0.65rem 1rem;
      border-radius: 6px;
      font-weight: 700;
      text-decoration: none;
    }
    :where(a, button, [tabindex="0"]):focus-visible {
      outline: 3px solid var(--text-primary);
      outline-offset: 2px;
    }
    .site-header {
      background: var(--bg-surface);
      border-bottom: 2px solid var(--accent-red);
      padding: 1.25rem max(1rem, env(safe-area-inset-left, 0px)) 1.25rem max(1rem, env(safe-area-inset-right, 0px));
    }
    .container {
      max-width: 1180px;
      margin: 0 auto;
      padding: 0 0.5rem;
    }
    .header-inner {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
    }
    .brand-block {
      display: flex;
      align-items: center;
      gap: 0.9rem;
      min-inline-size: 0;
    }
    .brand-text h1 {
      font-size: clamp(1.25rem, 2.5vw, 1.75rem);
      margin-bottom: 0.15rem;
      color: var(--text-primary);
    }
    .brand-sub {
      margin: 0;
      color: var(--text-secondary);
      font-size: 0.92rem;
    }
    .gate-banner {
      display: flex;
      align-items: center;
      gap: 0.75rem;
      padding: 0.65rem 1rem;
      border-radius: 6px;
      font-weight: 700;
      letter-spacing: 0.02em;
    }
    .gate-passed {
      background: var(--accent-green);
      color: var(--accent-green-ink);
    }
    .gate-blocked {
      background: var(--accent-red);
      color: #ffffff;
    }
    .main-grid {
      display: grid;
      grid-template-columns: 1fr;
      gap: 1.5rem;
      padding: 1.5rem max(1rem, env(safe-area-inset-left, 0px)) 2.5rem max(1rem, env(safe-area-inset-right, 0px));
    }
    @media (min-width: 720px) {
      .overview-grid {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 1rem;
      }
    }
    @media (min-width: 1020px) {
      .main-grid {
        grid-template-columns: 340px minmax(0, 1fr);
        align-items: start;
      }
      .overview-grid {
        grid-template-columns: 1fr;
      }
    }
    .panel {
      background: var(--bg-card);
      border: 1px solid var(--border-subtle);
      border-radius: 8px;
      padding: 1.15rem;
      min-inline-size: 0;
    }
    .panel h2 {
      font-size: 1rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-secondary);
      margin-bottom: 0.85rem;
    }
    .progress-box {
      border-left: 3px solid var(--accent-red);
      padding-left: 0.85rem;
      margin-bottom: 1.15rem;
    }
    .progress-box.is-passed {
      border-left-color: var(--accent-green);
    }
    .progress-box p { margin: 0.25rem 0 0; color: var(--text-primary); }
    .table-scroll {
      overflow-x: auto;
      max-inline-size: 100%;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.92rem;
    }
    th, td {
      padding: 0.5rem 0.45rem;
      border-bottom: 1px solid var(--border-subtle);
      text-align: left;
    }
    th[scope="col"] {
      color: var(--text-secondary);
      font-weight: 600;
    }
    .sev-cell {
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      white-space: nowrap;
    }
    .sev-dot {
      display: inline-block;
      width: 10px;
      height: 10px;
      border-radius: 2px;
      flex: 0 0 auto;
    }
    .sev-critical { background: #ef4444; }
    .sev-high { background: #d92d20; }
    .sev-medium { background: #f59e0b; }
    .sev-low { background: #94a3b8; }
    .sev-informational { background: #64748b; }
    .scanner-list, .plain-list {
      list-style: none;
      padding: 0;
      margin: 0;
    }
    .scanner-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 0.4rem 0;
      border-bottom: 1px solid var(--border-subtle);
      gap: 0.5rem;
    }
    .scanner-row:last-child { border-bottom: none; }
    .tool-ok { color: var(--accent-green-text); font-weight: 600; }
    .tool-fail { color: var(--accent-red-soft); font-weight: 700; }
    .tool-muted { color: var(--text-secondary); }
    .trend-figure { margin: 0; }
    .trend-svg { width: 100%; height: auto; display: block; }
    .trend-legend {
      display: flex;
      gap: 1rem;
      flex-wrap: wrap;
      font-size: 0.85rem;
      color: var(--text-secondary);
      margin-top: 0.35rem;
    }
    .legend-item { display: inline-flex; align-items: center; gap: 0.4rem; }
    .swatch { width: 10px; height: 10px; border-radius: 2px; display: inline-block; }
    .swatch-open { background: #d92d20; }
    .swatch-fixed { background: #22c55e; }
    .toolbar-wrap {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      margin-bottom: 1rem;
    }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.65rem 1.25rem;
    }
    .toolbar [role="group"] {
      display: flex;
      flex-wrap: wrap;
      gap: 0.4rem;
    }
    button {
      font: inherit;
      cursor: pointer;
      min-inline-size: var(--target-size);
      min-block-size: var(--target-size);
      padding: 0.5rem 0.85rem;
      border-radius: 6px;
      border: 1px solid var(--border-subtle);
      background: var(--bg-surface);
      color: var(--text-primary);
    }
    @media (hover: hover) {
      button:hover { border-color: var(--text-secondary); }
    }
    @media (prefers-reduced-motion: no-preference) {
      button { transition: background-color 0.15s ease, border-color 0.15s ease; }
    }
    button[aria-pressed="true"] {
      background: var(--text-primary);
      color: var(--bg-canvas);
      border-color: var(--text-primary);
      font-weight: 700;
    }
    .btn-primary {
      background: var(--accent-red-strong);
      border-color: var(--accent-red);
      color: #ffffff;
      font-weight: 700;
    }
    .btn-secondary {
      font-size: 0.88rem;
      padding: 0.45rem 0.75rem;
    }
    .copy {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      position: relative;
    }
    .tip {
      font-size: 0.85rem;
      color: var(--accent-green-text);
      opacity: 0;
      min-width: 1px;
    }
    .copy-button[data-copied] + .tip { opacity: 1; color: var(--accent-green-text); }
    .copy-button[data-failed] + .tip { opacity: 1; color: var(--accent-red-soft); }
    .findings-stack {
      display: grid;
      gap: 1rem;
    }
    .finding-card {
      background: var(--bg-card);
      border: 1px solid var(--border-subtle);
      border-radius: 8px;
      padding: 1.1rem;
      min-inline-size: 0;
    }
    .finding-card[hidden] { display: none; }
    .finding-head {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 0.75rem;
      margin-bottom: 0.55rem;
    }
    .finding-title-wrap { min-inline-size: 0; flex: 1 1 260px; }
    .finding-meta-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.45rem;
      margin-bottom: 0.4rem;
    }
    .badge {
      display: inline-block;
      padding: 0.18rem 0.5rem;
      border-radius: 4px;
      font-size: 0.78rem;
      font-weight: 700;
    }
    .badge-sev-critical, .badge-sev-high { background: var(--accent-red-strong); color: #ffffff; }
    .badge-sev-medium { background: #78350f; color: var(--accent-amber-text); }
    .badge-sev-low, .badge-sev-informational { background: #1e293b; color: var(--text-secondary); }
    .badge-st-confirmed { border: 1px solid var(--accent-red); color: var(--accent-red-soft); }
    .badge-st-needs_validation { border: 1px solid #f59e0b; color: var(--accent-amber-text); }
    .badge-st-fixed_verified { border: 1px solid var(--accent-green); color: var(--accent-green-text); }
    .badge-st-waived { border: 1px solid var(--border-subtle); color: var(--text-secondary); }
    .finding-id { color: var(--text-secondary); font-size: 0.85rem; }
    .finding-title { font-size: 1.08rem; margin-bottom: 0; color: var(--text-primary); }
    .finding-loc { margin: 0.25rem 0 0.65rem; font-size: 0.9rem; color: var(--accent-red-soft); }
    .label-inline { color: var(--text-secondary); }
    .finding-summary { margin: 0 0 0.85rem; color: var(--text-primary); }
    .finding-details {
      margin: 0;
      display: grid;
      gap: 0.55rem;
      border-top: 1px solid var(--border-subtle);
      padding-top: 0.75rem;
      font-size: 0.92rem;
    }
    .finding-details div { display: grid; gap: 0.15rem; }
    .finding-details dt { font-weight: 700; color: var(--text-secondary); font-size: 0.84rem; }
    .finding-details dd { margin: 0; color: var(--text-primary); }
    .empty-state {
      background: var(--bg-card);
      border: 1px dashed var(--border-subtle);
      border-radius: 8px;
      padding: 1.5rem;
      text-align: left;
    }
    .empty-state[hidden] { display: none; }
    .muted-note { color: var(--text-secondary); font-size: 0.92rem; margin: 0; }
    .site-footer {
      border-top: 1px solid var(--border-subtle);
      padding: 1.25rem max(1rem, env(safe-area-inset-left, 0px)) 2rem max(1rem, env(safe-area-inset-right, 0px));
      color: var(--text-secondary);
      font-size: 0.88rem;
    }
    @media (forced-colors: active) {
      .gate-banner, button[aria-pressed="true"], .badge { border: 2px solid ButtonText; }
    }
  </style>
</head>
<body>
  <a href="#main-content" class="skip-link visually-hidden">${escapeHtml(t.skipToMain)}</a>

  <header class="site-header">
    <div class="container header-inner">
      <div class="brand-block">
        <svg width="40" height="40" viewBox="0 0 40 40" role="img" aria-label="AiSG logo">
          <title>AiSG Gate</title>
          <rect x="0" y="0" width="40" height="40" rx="4" fill="#14181D" />
          <path d="M11 33V10h18v23h-5V15H16v18z" fill="#F5F5F4" />
          <rect x="2" y="18" width="36" height="4" fill="#D92D20" />
        </svg>
        <div class="brand-text">
          <h1 id="main-content" tabindex="-1">${escapeHtml(structuredPayload.project_name || "AiSG Report")}</h1>
          <p class="brand-sub">${escapeHtml(t.subtitlePrefix)} | ${escapeHtml(String(structuredPayload.generated_at || "").slice(0, 10))} | ${escapeHtml(profileSummary)}</p>
        </div>
      </div>
      <div class="gate-banner ${isPassed ? "gate-passed" : "gate-blocked"}" role="status">
        <span>${escapeHtml(gateLabel)}</span>
      </div>
    </div>
  </header>

  <main class="container main-grid">
    <aside class="overview-grid" aria-label="${escapeHtml(t.summaryHeading)}">
      <section class="panel">
        <div class="progress-box ${isPassed ? "is-passed" : ""}">
          <h2>${escapeHtml(t.progressHeading)}</h2>
          <p>${escapeHtml(progressText || t.progressFirst)}</p>
          <p class="muted-note">${escapeHtml(gateSub)}</p>
        </div>
        <h2>${escapeHtml(t.summaryHeading)}</h2>
        <div class="table-scroll" role="region" tabindex="0" aria-label="${escapeHtml(t.summaryHeading)}">
          <table>
            <caption class="visually-hidden">${escapeHtml(t.summaryHeading)}</caption>
            <thead>
              <tr>
                <th scope="col">${escapeHtml(t.sevColHeader)}</th>
                <th scope="col">${escapeHtml(t.confirmedLabel)}</th>
                <th scope="col">${escapeHtml(t.needsReviewLabel)}</th>
                <th scope="col">${escapeHtml(t.waivedLabel)}</th>
              </tr>
            </thead>
            <tbody>${severityRows}</tbody>
          </table>
        </div>
      </section>

      <section class="panel">
        <h2>${escapeHtml(t.scannersHeading)}</h2>
        <ul class="scanner-list">${scannerRows}</ul>
      </section>

      <section class="panel">
        <h2>${escapeHtml(t.trendHeading)}</h2>
        ${renderTrendChartSvg(allHistoryRows, t)}
      </section>
    </aside>

    <section style="min-inline-size: 0;">
      <div class="toolbar-wrap">
        <div class="toolbar" role="toolbar" focusgroup="toolbar wrap" aria-label="${escapeHtml(t.filterLabel)}" aria-controls="findings-list">
          <div role="group" aria-label="${escapeHtml(t.severityGroupLabel)}">
            <button type="button" data-filter-sev="all" aria-pressed="true">${escapeHtml(t.allSeverities)}</button>
            <button type="button" data-filter-sev="critical" aria-pressed="false">${escapeHtml(t.sevNames.critical)}</button>
            <button type="button" data-filter-sev="high" aria-pressed="false">${escapeHtml(t.sevNames.high)}</button>
            <button type="button" data-filter-sev="medium" aria-pressed="false">${escapeHtml(t.sevNames.medium)}</button>
            <button type="button" data-filter-sev="low" aria-pressed="false">${escapeHtml(t.sevNames.low)}</button>
          </div>
          <div role="group" aria-label="${escapeHtml(t.statusGroupLabel)}">
            <button type="button" data-filter-st="all" aria-pressed="true">${escapeHtml(t.allStatuses)}</button>
            <button type="button" data-filter-st="confirmed" aria-pressed="false">${escapeHtml(t.confirmedLabel)}</button>
            <button type="button" data-filter-st="needs_validation" aria-pressed="false">${escapeHtml(t.needsReviewLabel)}</button>
            <button type="button" data-filter-st="fixed_verified" aria-pressed="false">${escapeHtml(t.fixedLabel)}</button>
          </div>
        </div>

        <span class="copy">
          <button type="button" class="btn-primary copy-button" command="--copy" commandfor="team-summary-source">${escapeHtml(t.copySummaryBtn)}</button>
          <span class="tip" role="status"></span>
        </span>
      </div>

      <pre id="team-summary-source" class="visually-hidden">${escapeHtml(copySummaryPlain)}</pre>

      <div id="findings-list" class="findings-stack">
        ${findingCardsHtml}
      </div>

      <div id="empty-audit-state" class="empty-state" ${visibleFindings.length === 0 ? "" : "hidden"}>
        <h3>${escapeHtml(t.emptyFindingsTitle)}</h3>
        <p class="muted-note">${escapeHtml(t.emptyFindingsDesc)}</p>
      </div>

      <div id="empty-filter-state" class="empty-state" hidden>
        <h3>${escapeHtml(t.emptyFilterTitle)}</h3>
        <p class="muted-note">${escapeHtml(t.emptyFilterDesc)}</p>
        <p style="margin-top: 0.75rem;"><button type="button" id="reset-filters-btn">${escapeHtml(t.resetFilterBtn)}</button></p>
      </div>

      <section class="panel" style="margin-top: 1.5rem;">
        <h2>${escapeHtml(t.exceptionsHeading)}</h2>
        ${exceptionsHtml}
        <div class="table-scroll" role="region" tabindex="0" aria-label="${escapeHtml(t.historyTableCaption)}" style="margin-top: 1rem;">
          <table>
            <caption class="visually-hidden">${escapeHtml(t.historyTableCaption)}</caption>
            <thead>
              <tr>
                <th scope="col">${escapeHtml(t.colRunId)}</th>
                <th scope="col">${escapeHtml(t.colType)}</th>
                <th scope="col">${escapeHtml(t.colGate)}</th>
                <th scope="col">${escapeHtml(t.colCrit)}</th>
                <th scope="col">${escapeHtml(t.colHigh)}</th>
                <th scope="col">${escapeHtml(t.colFixed)}</th>
              </tr>
            </thead>
            <tbody>${historyRowsHtml}</tbody>
          </table>
        </div>
      </section>
    </section>
  </main>

  <footer class="site-footer">
    <div class="container">
      <p style="margin: 0;">${escapeHtml(t.noticeText)}</p>
    </div>
  </footer>

  <script type="application/json" id="aisg-report-data">${escapeJsonForScript({ run_id: structuredPayload.run_id, gate_status: structuredPayload.gate_status, counts: structuredPayload.counts })}</script>
  <script>
    (function () {
      const timers = new WeakMap();
      let lastMessage = "";
      let activeSev = "all";
      let activeStatus = "all";

      function legacyCopy(text) {
        const prev = document.activeElement;
        const field = Object.assign(document.createElement("textarea"), { value: text });
        field.setAttribute("readonly", "");
        field.style.cssText = "position:fixed;inset-block-start:0;opacity:0";
        document.body.append(field);
        field.select();
        try {
          return document.execCommand("copy");
        } finally {
          field.remove();
          if (prev && typeof prev.focus === "function") prev.focus({ preventScroll: true });
        }
      }

      function reportCopy(button, ok) {
        const tip = button.nextElementSibling;
        if (!tip) return;
        clearTimeout(timers.get(button));
        button.removeAttribute("data-copied");
        button.removeAttribute("data-failed");
        let msg = ok ? "${escapeHtml(t.copiedFeedback)}" : "${escapeHtml(t.copyFailedFeedback)}";
        if (msg === lastMessage) msg += "\\u00A0";
        lastMessage = msg;
        tip.textContent = "";
        void button.offsetWidth;
        button.setAttribute(ok ? "data-copied" : "data-failed", "");
        requestAnimationFrame(() => { tip.textContent = msg; });
        timers.set(button, setTimeout(() => {
          button.removeAttribute("data-copied");
          button.removeAttribute("data-failed");
          tip.textContent = "";
        }, 2000));
      }

      async function runCopy(button, target) {
        if (!target) return;
        const text = target.matches("input, textarea") ? target.value : target.textContent.trim();
        if (!text) return;
        try {
          if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
            await navigator.clipboard.writeText(text);
            reportCopy(button, true);
          } else if (legacyCopy(text)) {
            reportCopy(button, true);
          } else {
            reportCopy(button, false);
          }
        } catch {
          reportCopy(button, legacyCopy(text));
        }
      }

      document.addEventListener("command", (event) => {
        if (event.command === "--copy") {
          runCopy(event.source, event.target);
        }
      }, true);

      if (!("CommandEvent" in window)) {
        document.addEventListener("click", (event) => {
          if (event.defaultPrevented) return;
          const btn = event.target.closest('button[command="--copy"]');
          if (!btn) return;
          const target = document.getElementById(btn.getAttribute("commandfor") || "");
          if (target) runCopy(btn, target);
        });
      }

      const cards = Array.from(document.querySelectorAll(".finding-card"));
      const emptyAudit = document.getElementById("empty-audit-state");
      const emptyFilter = document.getElementById("empty-filter-state");
      const sevButtons = Array.from(document.querySelectorAll("[data-filter-sev]"));
      const statusButtons = Array.from(document.querySelectorAll("[data-filter-st]"));

      function applyFilters() {
        let shown = 0;
        for (const card of cards) {
          const matchSev = activeSev === "all" || card.dataset.severity === activeSev;
          const matchSt = activeStatus === "all" || card.dataset.status === activeStatus;
          const visible = matchSev && matchSt;
          card.hidden = !visible;
          if (visible) shown += 1;
        }
        if (cards.length === 0) {
          if (emptyAudit) emptyAudit.hidden = false;
          if (emptyFilter) emptyFilter.hidden = true;
        } else {
          if (emptyAudit) emptyAudit.hidden = true;
          if (emptyFilter) emptyFilter.hidden = shown > 0;
        }
      }

      for (const btn of sevButtons) {
        btn.addEventListener("click", () => {
          activeSev = btn.dataset.filterSev || "all";
          for (const b of sevButtons) b.setAttribute("aria-pressed", String(b === btn));
          applyFilters();
        });
      }

      for (const btn of statusButtons) {
        btn.addEventListener("click", () => {
          activeStatus = btn.dataset.filterSt || "all";
          for (const b of statusButtons) b.setAttribute("aria-pressed", String(b === btn));
          applyFilters();
        });
      }

      const resetBtn = document.getElementById("reset-filters-btn");
      if (resetBtn) {
        resetBtn.addEventListener("click", () => {
          activeSev = "all";
          activeStatus = "all";
          for (const b of sevButtons) b.setAttribute("aria-pressed", String(b.dataset.filterSev === "all"));
          for (const b of statusButtons) b.setAttribute("aria-pressed", String(b.dataset.filterSt === "all"));
          applyFilters();
        });
      }

      const bar = document.querySelector('[role="toolbar"]');
      if (bar && !("focusGroup" in HTMLElement.prototype)) {
        const items = Array.from(bar.querySelectorAll("button"));
        items.forEach((b, i) => { b.tabIndex = i === 0 ? 0 : -1; });
        bar.addEventListener("focusin", ({ target }) => {
          if (items.includes(target)) {
            items.forEach((b) => { b.tabIndex = b === target ? 0 : -1; });
          }
        });
        bar.addEventListener("keydown", (event) => {
          const curIdx = items.indexOf(document.activeElement);
          if (curIdx === -1) return;
          let nextIdx = -1;
          if (event.key === "ArrowRight") nextIdx = (curIdx + 1) % items.length;
          else if (event.key === "ArrowLeft") nextIdx = (curIdx - 1 + items.length) % items.length;
          else if (event.key === "Home") nextIdx = 0;
          else if (event.key === "End") nextIdx = items.length - 1;
          if (nextIdx !== -1) {
            event.preventDefault();
            items[nextIdx].focus();
          }
        });
      }
    })();
  </script>
</body>
</html>
`;

  return sanitizeOutputText(rawHtml);
}
