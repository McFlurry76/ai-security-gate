import fs from "node:fs";
import path from "node:path";
import { sanitizeOutputText } from "../normalizer/redact.js";
import { createRunOutputDir, formatRunStamp, getReportsBaseDir, sanitizeProjectName } from "../utils/fs-safe.js";

const SEVERITY_LABEL = {
  critical: "KRITIS",
  high: "TINGGI",
  medium: "SEDANG",
  low: "RENDAH",
  informational: "INFORMASI"
};

const TOOL_STATUS_LABEL = {
  passed: "Selesai",
  timeout: "Melewati batas waktu (gagal tuntas)",
  failed: "Gagal dijalankan",
  missing: "Belum terpasang",
  not_installed: "Tidak terpasang (opsional)",
  blocked_by_guardrail: "Diblokir pagar pengaman URL publik"
};

function renderMarkdownReport({ projectName, runId, dateDisplay, profile, gateResult }) {
  const { gate_status, block_reasons, findings, counts, exceptions } = gateResult;
  const gateText = gate_status === "PASSED" ? "LOLOS" : "DIBLOKIR";
  const reasonText = block_reasons.length > 0 ? ` (${block_reasons.join(" ")})` : "";

  const confirmedOpen = findings.filter(
    (f) => f.verification_status === "confirmed" && f.retest_status !== "fixed_verified" && f.retest_status !== "waived"
  );
  const fixedVerified = findings.filter(
    (f) => f.retest_status === "fixed_verified"
  );
  const needsValidation = findings.filter(
    (f) => f.verification_status === "needs_validation" && f.retest_status !== "fixed_verified"
  );

  const lines = [];
  lines.push(`# Laporan Keamanan AiSG: ${projectName}`);
  lines.push("");
  lines.push(`Tanggal Pemeriksaan: ${dateDisplay}`);
  lines.push(`ID Pemeriksaan: ${runId}`);
  lines.push(`Lokasi Proyek: <target> (${projectName})`);
  if (profile?.targetUrl) {
    lines.push(`Sasaran Uji Hidup: ${profile.targetUrl}`);
  }

  const langs = profile?.languages?.length ? profile.languages.join(", ") : "belum terdeteksi khusus";
  const fws = profile?.frameworks?.length ? `; kerangka: ${profile.frameworks.join(", ")}` : "";
  const domains = profile?.domains?.length ? `; cakupan: ${profile.domains.join(", ")}` : "";
  lines.push(`Profil Terdeteksi: ${langs}${fws}${domains}`);
  if (profile?.notes?.length) {
    for (const note of profile.notes) {
      lines.push(`Catatan Profil: ${note}`);
    }
  }
  lines.push("");
  lines.push("---");
  lines.push("");
  lines.push("## Blok 1: Ringkasan Status");
  lines.push("");
  lines.push(`- **Status Gerbang:** **${gateText}**${reasonText}`);
  lines.push("- **Kelengkapan Alat Pemeriksa:**");
  for (const [tool, status] of Object.entries(gateResult.tools_status || {})) {
    lines.push(`  - ${tool}: ${TOOL_STATUS_LABEL[status] || status}`);
  }
  lines.push("");
  lines.push("| Tingkat Keparahan | Terbukti (Wajib Ditangani) | Perlu Dicek Ulang (Dugaan) | Ditunda Sementara (Pengecualian) |");
  lines.push("| :--- | :---: | :---: | :---: |");
  for (const sev of ["critical", "high", "medium", "low", "informational"]) {
    lines.push(
      `| ${SEVERITY_LABEL[sev]} | ${counts.confirmed[sev] || 0} | ${counts.needs_validation[sev] || 0} | ${counts.waived[sev] || 0} |`
    );
  }
  lines.push("");
  lines.push("---");
  lines.push("");
  lines.push("## Blok 2: Wajib Diperbaiki (Temuan Terbukti)");
  lines.push("");

  if (confirmedOpen.length === 0) {
    lines.push("Tidak ada temuan terbukti yang masih terbuka saat ini.");
    lines.push("");
  } else {
    confirmedOpen.forEach((f, idx) => {
      lines.push(`### ${idx + 1}. [${SEVERITY_LABEL[f.severity]} | TERBUKTI] ${f.title} (\`${f.finding_id}\`)`);
      lines.push(`- **Pemeriksa:** ${f.source_tools.join(", ")}`);
      lines.push(`- **Lokasi:** \`${f.location.file}\` baris ${f.location.start_line} sampai ${f.location.end_line}`);
      lines.push(`- **Apa yang terjadi:** ${f.summary}`);
      lines.push(`- **Dampak nyata:** ${f.impact}`);
      lines.push(`- **Bukti (Disamarkan):** ${f.redacted_evidence}`);
      lines.push(`- **Cara perbaikan:** ${f.remediation}`);
      lines.push(`- **Status tes ulang:** ${f.retest_status === "fixed_verified" ? `Selesai (${f.retest_evidence || "terverifikasi"})` : "Menunggu perbaikan."}`);
      if (f.reference_ids?.length) {
        lines.push(`- **Rujukan:** ${f.reference_ids.join(", ")}`);
      }
      lines.push("");
    });
  }

  if (fixedVerified.length > 0) {
    lines.push("### Temuan Terbukti Sudah Selesai (Terverifikasi Tes Ulang)");
    lines.push("");
    fixedVerified.forEach((f, idx) => {
      lines.push(`- ${idx + 1}. \`${f.finding_id}\` (${SEVERITY_LABEL[f.severity]}): ${f.title} | ${f.retest_evidence || "Terverifikasi bersih pada tes ulang."}`);
    });
    lines.push("");
  }

  lines.push("---");
  lines.push("");
  lines.push("## Blok 3: Perlu Dicek Ulang (Dugaan)");
  lines.push("");
  if (needsValidation.length === 0) {
    lines.push("Tidak ada temuan dugaan tambahan yang menunggu verifikasi.");
    lines.push("");
  } else {
    lines.push("Temuan di bawah ini belum dapat dipastikan hanya dari data yang ada dan perlu verifikasi lanjutan.");
    lines.push("");
    needsValidation.forEach((f, idx) => {
      lines.push(`### ${idx + 1}. [DUGAAN | ${SEVERITY_LABEL[f.severity]}] ${f.title} (\`${f.finding_id}\`)`);
      lines.push(`- **Pemeriksa:** ${f.source_tools.join(", ")}`);
      lines.push(`- **Lokasi:** \`${f.location.file}\` baris ${f.location.start_line}`);
      lines.push(`- **Apa yang perlu dipastikan:** ${f.summary}`);
      lines.push(`- **Langkah pengecekan disarankan:** ${f.remediation}`);
      lines.push("");
    });
  }

  lines.push("---");
  lines.push("");
  lines.push("## Blok 4: Catatan Pengecualian dan Riwayat");
  lines.push("");
  lines.push("### Pengecualian Aktif");
  if (exceptions.active_used.length === 0) {
    lines.push("Tidak ada pengecualian aktif yang diterapkan pada audit ini.");
  } else {
    lines.push("| Kode Temuan | Alasan Penundaan | Disetujui Oleh | Berlaku Hingga |");
    lines.push("| :--- | :--- | :--- | :--- |");
    for (const exc of exceptions.active_used) {
      lines.push(
        `| \`${exc.matched_finding_id}\` (${SEVERITY_LABEL[exc.severity]}) | ${exc.reason} | ${exc.approved_by} | ${exc.expires_at} (sisa ${exc.days_left} hari) |`
      );
    }
  }

  if (exceptions.expired.length > 0) {
    lines.push("");
    lines.push("### Pengecualian Kedaluwarsa (Otomatis Dicabut)");
    for (const exp of exceptions.expired) {
      lines.push(`- \`${exp.finding_id || exp.fingerprint}\`: berakhir pada ${exp.expires_at} (disetujui oleh ${exp.approved_by}).`);
    }
  }

  if (exceptions.invalid.length > 0) {
    lines.push("");
    lines.push("### Catatan Pengecualian Tidak Valid (Diabaikan)");
    for (const inv of exceptions.invalid) {
      lines.push(`- ${inv.reason}`);
    }
  }

  if (gateResult.remediation_summary) {
    const rem = gateResult.remediation_summary;
    const anti = rem.anti_regression || {};
    lines.push("");
    lines.push("### Catatan Perbaikan, Tes Ulang, dan Anti-Regresi");
    lines.push(`- **Waktu verifikasi ulang:** ${rem.checked_at}`);
    lines.push(`- **Temuan terbukti selesai:** ${rem.verified_fixed_count}`);
    lines.push(`- **Temuan belum terbukti bersih:** ${rem.still_open_or_unproven_count}`);
    lines.push(`- **Anti-regresi:** ${anti.ok ? "Aman (tidak ada celah Kritis/Tinggi baru atau kode rusak)" : "DITAHAN (ditemukan masalah baru atau error sesudah perubahan)"}`);
    if (anti.syntax_check) {
      lines.push(`- **Cek keutuhan file:** ${anti.syntax_check.checked_count} file diperiksa, ${anti.syntax_check.errors?.length || 0} bermasalah.`);
    }
    if (anti.functional_test?.note) {
      lines.push(`- **Uji fitur proyek:** ${anti.functional_test.note}`);
    }
    if (rem.decisions && typeof rem.decisions === "object") {
      const decEntries = Object.entries(rem.decisions);
      if (decEntries.length > 0) {
        lines.push(`- **Persetujuan/penolakan perubahan tercatat:** ${decEntries.map(([id, v]) => `${id} (${typeof v === "string" ? v : v.status})`).join(", ")}`);
      }
    }
  }

  lines.push("");
  lines.push("### Catatan Riwayat Audit");
  if (!gateResult.prior_history || gateResult.prior_history.length === 0) {
    lines.push(`- Pemeriksaan pertama untuk proyek \`${projectName}\`.`);
  } else {
    const recent = gateResult.prior_history.slice(-5).reverse();
    for (const h of recent) {
      const st = h.gate_status === "PASSED" ? "LOLOS" : "DIBLOKIR";
      const src = h.source ? ` [${h.source}]` : "";
      const fixedPart = Number.isInteger(h.fixed_verified) ? `, Selesai teruji: ${h.fixed_verified}` : "";
      lines.push(`- ${h.run_id}${src}: Status **${st}** (Kritis terbuka: ${h.critical_open}, Tinggi terbuka: ${h.high_open}${fixedPart})`);
    }
  }

  lines.push("");
  lines.push("---");
  lines.push("");
  lines.push(
    "Catatan Penting: Laporan ini disusun dari hasil pemeriksaan alat pemindai otomatis dan analisis AI pada kode yang tersedia saat pemeriksaan dilakukan. Laporan bersih tidak menjamin aplikasi bebas celah secara mutlak; untuk aplikasi yang menangani uang atau data pribadi dalam jumlah besar, tetap lakukan tinjauan keamanan profesional sebelum ditayangkan ke publik."
  );

  return sanitizeOutputText(lines.join("\n"));
}

function updateProjectHistory(projectPath, summaryEntry, customOutDir) {
  if (customOutDir) {
    return [];
  }
  const slug = sanitizeProjectName(projectPath);
  const projectHistoryDir = path.join(getReportsBaseDir(), slug);
  fs.mkdirSync(projectHistoryDir, { recursive: true, mode: 0o700 });
  const historyPath = path.join(projectHistoryDir, "history.json");

  let existing = [];
  if (fs.existsSync(historyPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(historyPath, "utf8"));
      if (Array.isArray(parsed)) existing = parsed;
    } catch {
      existing = [];
    }
  }

  const prior = [...existing];
  existing.push(summaryEntry);
  fs.writeFileSync(historyPath, JSON.stringify(existing, null, 2), { encoding: "utf8", mode: 0o600 });
  return prior;
}

export function writeAuditReports({
  targetDir = null,
  profile,
  toolsStatus,
  gateResult,
  outDir = null,
  now = new Date()
}) {
  const runId = formatRunStamp(now);
  const dateDisplay = now.toISOString().slice(0, 10);
  const projectKey = targetDir || profile?.projectKey || profile?.projectName || "live-target";
  const projectName = profile?.projectName || (targetDir ? path.basename(path.resolve(targetDir)) : "live-target");
  const outputDir = createRunOutputDir(projectKey, outDir, runId);

  const waivedCount =
    (gateResult.counts.waived?.critical || 0) +
    (gateResult.counts.waived?.high || 0) +
    (gateResult.counts.waived?.medium || 0);

  const summaryEntry = {
    run_id: runId,
    timestamp: now.toISOString(),
    source: profile?.targetUrl ? "scan-live" : (gateResult.remediation_summary ? "verify-fix" : "scan"),
    gate_status: gateResult.gate_status,
    critical_open: gateResult.counts.confirmed.critical || 0,
    high_open: gateResult.counts.confirmed.high || 0,
    medium_open: gateResult.counts.confirmed.medium || 0,
    fixed_verified: gateResult.counts.fixed_verified || 0,
    waived: waivedCount
  };

  const priorHistory = updateProjectHistory(projectKey, summaryEntry, outDir);

  const structuredPayload = {
    schema_version: "1.0",
    run_id: runId,
    generated_at: now.toISOString(),
    project_name: projectName,
    gate_status: gateResult.gate_status,
    block_reasons: gateResult.block_reasons,
    profile,
    tools_status: toolsStatus,
    counts: gateResult.counts,
    exceptions: gateResult.exceptions,
    remediation_summary: gateResult.remediation_summary || null,
    findings: gateResult.findings
  };

  const jsonSafe = sanitizeOutputText(JSON.stringify(structuredPayload, null, 2));
  const mdSafe = renderMarkdownReport({
    projectName,
    runId,
    dateDisplay,
    profile,
    gateResult: { ...gateResult, tools_status: toolsStatus, prior_history: priorHistory }
  });

  const findingsJsonPath = path.join(outputDir, "findings.json");
  const reportMdPath = path.join(outputDir, "REPORT.md");

  fs.writeFileSync(findingsJsonPath, jsonSafe, { encoding: "utf8", mode: 0o600 });
  fs.writeFileSync(reportMdPath, mdSafe, { encoding: "utf8", mode: 0o600 });

  return {
    outputDir,
    findingsJsonPath,
    reportMdPath,
    structuredPayload: JSON.parse(jsonSafe)
  };
}

export function readProjectHistory(targetDir) {
  const slug = sanitizeProjectName(targetDir);
  const historyPath = path.join(getReportsBaseDir(), slug, "history.json");
  if (!fs.existsSync(historyPath)) {
    return { projectSlug: slug, historyPath, entries: [] };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(historyPath, "utf8"));
    return {
      projectSlug: slug,
      historyPath,
      entries: Array.isArray(parsed) ? parsed : []
    };
  } catch {
    return { projectSlug: slug, historyPath, entries: [] };
  }
}

export function formatHistoryMarkdown(targetDir, entries = []) {
  const name = path.basename(path.resolve(targetDir));
  const lines = [];
  lines.push(`# Riwayat Audit Keamanan AiSG: ${name}`);
  lines.push("");
  if (!entries.length) {
    lines.push("Belum ada catatan audit tersimpan untuk proyek ini.");
    return lines.join("\n");
  }
  lines.push("| Waktu / ID Pemeriksaan | Jenis | Status Gerbang | Kritis | Tinggi | Selesai Teruji | Ditunda |");
  lines.push("| :--- | :--- | :---: | :---: | :---: | :---: | :---: |");
  for (const entry of [...entries].reverse()) {
    const st = entry.gate_status === "PASSED" ? "LOLOS" : "DIBLOKIR";
    lines.push(
      `| \`${entry.run_id}\` | ${entry.source || "scan"} | **${st}** | ${entry.critical_open || 0} | ${entry.high_open || 0} | ${entry.fixed_verified || 0} | ${entry.waived || 0} |`
    );
  }
  return lines.join("\n");
}
