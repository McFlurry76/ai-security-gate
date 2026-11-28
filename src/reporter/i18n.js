const TEXTS = {
  en: {
    reportTitle: (name) => `# AiSG Security Report: ${name}`,
    auditDate: "Audit Date",
    runId: "Run ID",
    projectLocation: "Project Location",
    liveTargetUrl: "Live Target URL",
    detectedProfile: "Detected Profile",
    notSpecificallyDetected: "not specifically detected",
    frameworksLabel: "frameworks",
    scopeLabel: "scope",
    profileNote: "Profile Note",
    block1: "## Block 1: Status Summary",
    gateStatusLabel: "Gate Status",
    gatePassed: "PASSED",
    gateBlocked: "BLOCKED",
    progressLabel: "Progress Since Previous Audit",
    progressFirst: "First recorded audit for this project (no previous run to compare).",
    progressCompared: (prevRun, prevGate, curGate, critPrev, critCur, highPrev, highCur, fixedCount) => {
      const gatePart = prevGate === curGate
        ? `Gate remains ${curGate}`
        : `Gate changed ${prevGate} -> ${curGate}`;
      return `Compared to ${prevRun}: ${gatePart}; Open Critical: ${critPrev} -> ${critCur}; Open High: ${highPrev} -> ${highCur}; Verified fixed in this run: ${fixedCount}.`;
    },
    scannerReadiness: "Security Scanner Readiness",
    toolStatus: {
      passed: "Passed",
      timeout: "Timed out (incomplete)",
      failed: "Failed to run",
      missing: "Not installed",
      not_installed: "Not installed (optional)",
      skipped_offline: "Skipped (OSV database unreachable offline)",
      blocked_by_guardrail: "Blocked by public URL guardrail"
    },
    sevHeader: "| Severity | Confirmed (Must Fix) | Needs Review (Unconfirmed) | Waived Temporarily (Exceptions) |",
    sevLabels: {
      critical: "CRITICAL",
      high: "HIGH",
      medium: "MEDIUM",
      low: "LOW",
      informational: "INFO"
    },
    block2: "## Block 2: Must Fix (Confirmed Findings)",
    noConfirmed: "No open confirmed findings remain at this time.",
    confirmedTag: "CONFIRMED",
    scanner: "Scanner",
    location: "Location",
    lines: "lines",
    to: "to",
    whatHappened: "What happened",
    realImpact: "Real impact",
    evidenceRedacted: "Evidence (Redacted)",
    howToFix: "How to fix",
    retestStatus: "Re-test status",
    verifiedFixed: (ev) => `Verified fixed (${ev || "verified"})`,
    waitingForFix: "Waiting for fix.",
    references: "References",
    verifiedFixedHeading: "### Verified Fixed Findings (Confirmed by Re-Test)",
    verifiedCleanDefault: "Verified clean on re-test.",
    block3: "## Block 3: Needs Review (Unconfirmed)",
    noNeedsReview: "No additional unconfirmed findings require manual review.",
    needsReviewIntro: "The items below could not be confirmed with certainty yet and require follow-up review. Critical or High items in this list also keep the gate BLOCKED until verified or dismissed.",
    needsReviewTag: "NEEDS REVIEW",
    line: "line",
    whatNeedsConfirmation: "What needs confirmation",
    suggestedCheck: "Suggested check",
    block4: "## Block 4: Exceptions and Audit History",
    activeExceptions: "### Active Exceptions",
    noActiveExceptions: "No active exceptions applied to this audit.",
    excHeader: "| Finding ID | Deferral Reason | Approved By | Expires On |",
    daysLeft: "days left",
    expiredExceptions: "### Expired Exceptions (Automatically Revoked)",
    expiredLine: (id, exp, by) => `- \`${id}\`: expired on ${exp} (approved by ${by}).`,
    invalidExceptions: "### Invalid Exception Entries (Ignored)",
    remediationNotesHeading: "### Remediation, Re-Test, and Anti-Regression Notes",
    reverifiedAt: "Re-verified at",
    verifiedFixedCount: "Verified fixed count",
    remainingCount: "Remaining open or unproven count",
    antiRegressionCheck: "Anti-regression check",
    antiClean: "Clean (no new Critical/High findings or broken files)",
    antiBlocked: "BLOCKED (new issues or file errors found after edits)",
    syntaxCheckLabel: "Syntax integrity check",
    syntaxLine: (checked, errs, skipped) =>
      `${checked} files checked, ${errs} errors${skipped > 0 ? `, ${skipped} skipped (local checker unavailable)` : ""}.`,
    projectTestLabel: "Project test check",
    recordedDecisionsLabel: "Recorded fix approvals/rejections",
    auditHistoryHeading: "### Audit History",
    firstAuditLine: (name) => `- First recorded audit for project \`${name}\`.`,
    historyLine: (h) => {
      const st = h.gate_status === "PASSED" ? "PASSED" : "BLOCKED";
      const src = h.source ? ` [${h.source}]` : "";
      const fixedPart = Number.isInteger(h.fixed_verified) ? `, Verified fixed: ${h.fixed_verified}` : "";
      return `- ${h.run_id}${src}: Status **${st}** (Open Critical: ${h.critical_open}, Open High: ${h.high_open}${fixedPart})`;
    },
    notice: "Important Notice: This report combines results from automated security tools and AI analysis of the files available during the audit. A passing report lowers risk but does not prove an application is 100% immune to attack; for production apps handling money or sensitive user data, conduct an independent professional security review before launch.",
    historyTitle: (name) => `# AiSG Security Audit History: ${name}`,
    noHistory: "No recorded security audits exist for this project yet.",
    historyTableHeader: "| Timestamp / Run ID | Type | Gate Status | Critical | High | Verified Fixed | Waived |"
  },
  id: {
    reportTitle: (name) => `# Laporan Keamanan AiSG: ${name}`,
    auditDate: "Tanggal Audit",
    runId: "Nomor Sesi",
    projectLocation: "Lokasi Proyek",
    liveTargetUrl: "Alamat Uji Menyala",
    detectedProfile: "Profil Proyek Terdeteksi",
    notSpecificallyDetected: "belum dikenali secara khusus",
    frameworksLabel: "kerangka kerja",
    scopeLabel: "cakupan",
    profileNote: "Catatan Profil",
    block1: "## Blok 1: Ringkasan Status",
    gateStatusLabel: "Status Gerbang",
    gatePassed: "LOLOS",
    gateBlocked: "DIBLOKIR",
    progressLabel: "Perbandingan dari Audit Sebelumnya",
    progressFirst: "Ini adalah audit pertama yang tercatat (belum ada hasil sebelumnya untuk dibandingkan).",
    progressCompared: (prevRun, prevGate, curGate, critPrev, critCur, highPrev, highCur, fixedCount) => {
      const pGate = prevGate === "PASSED" ? "LOLOS" : "DIBLOKIR";
      const cGate = curGate === "PASSED" ? "LOLOS" : "DIBLOKIR";
      const gatePart = prevGate === curGate
        ? `Status gerbang tetap ${cGate}`
        : `Status gerbang berubah ${pGate} -> ${cGate}`;
      return `Dibanding sesi ${prevRun}: ${gatePart}; Kritis terbuka: ${critPrev} -> ${critCur}; Tinggi terbuka: ${highPrev} -> ${highCur}; Terbukti beres pada sesi ini: ${fixedCount}.`;
    },
    scannerReadiness: "Kesiapan Alat Pemeriksa Otomatis",
    toolStatus: {
      passed: "Selesai memeriksa",
      timeout: "Melebihi batas waktu (belum tuntas)",
      failed: "Gagal berjalan",
      missing: "Belum terpasang",
      not_installed: "Belum terpasang (opsional)",
      skipped_offline: "Dilewati (jaringan ke basis data OSV terputus)",
      blocked_by_guardrail: "Ditolak pagar pengaman alamat publik"
    },
    sevHeader: "| Tingkat Bahaya | Terbukti (Wajib Diperbaiki) | Perlu Dicek Ulang (Dugaan) | Ditunda Sementara (Pengecualian) |",
    sevLabels: {
      critical: "KRITIS",
      high: "TINGGI",
      medium: "SEDANG",
      low: "RENDAH",
      informational: "INFORMASI"
    },
    block2: "## Blok 2: Wajib Diperbaiki (Temuan Terbukti)",
    noConfirmed: "Tidak ada temuan terbukti yang masih terbuka saat ini.",
    confirmedTag: "TERBUKTI",
    scanner: "Pemeriksa",
    location: "Lokasi",
    lines: "baris",
    to: "sampai",
    whatHappened: "Apa yang terjadi",
    realImpact: "Dampak nyata",
    evidenceRedacted: "Bukti (Disamarkan)",
    howToFix: "Cara perbaikan",
    retestStatus: "Status tes ulang",
    verifiedFixed: (ev) => `Terbukti beres (${ev || "terverifikasi"})`,
    waitingForFix: "Menunggu perbaikan.",
    references: "Rujukan",
    verifiedFixedHeading: "### Temuan Terbukti Selesai (Hasil Tes Ulang)",
    verifiedCleanDefault: "Terbukti bersih saat dites ulang.",
    block3: "## Blok 3: Perlu Dicek Ulang (Dugaan)",
    noNeedsReview: "Tidak ada dugaan tambahan yang perlu dicek manual.",
    needsReviewIntro: "Daftar di bawah ini belum bisa dipastikan 100% dan perlu pemeriksaan lanjutan. Temuan Kritis atau Tinggi pada daftar ini tetap menahan gerbang sampai dipastikan aman atau diperbaiki.",
    needsReviewTag: "PERLU DICEK",
    line: "baris",
    whatNeedsConfirmation: "Yang perlu dipastikan",
    suggestedCheck: "Saran pengecekan",
    block4: "## Blok 4: Catatan Pengecualian dan Riwayat",
    activeExceptions: "### Pengecualian Aktif",
    noActiveExceptions: "Tidak ada pengecualian aktif pada audit ini.",
    excHeader: "| Nomor Temuan | Alasan Penundaan | Pemberi Izin | Kedaluwarsa |",
    daysLeft: "hari tersisa",
    expiredExceptions: "### Pengecualian Kedaluwarsa (Dicabut Otomatis)",
    expiredLine: (id, exp, by) => `- \`${id}\`: kedaluwarsa pada ${exp} (disetujui oleh ${by}).`,
    invalidExceptions: "### Catatan Pengecualian Tidak Sah (Diabaikan)",
    remediationNotesHeading: "### Catatan Perbaikan, Tes Ulang, dan Anti-Rusak",
    reverifiedAt: "Diuji ulang pada",
    verifiedFixedCount: "Jumlah yang terbukti beres",
    remainingCount: "Jumlah yang masih terbuka atau belum terbukti",
    antiRegressionCheck: "Pemeriksaan anti-rusak",
    antiClean: "Bersih (tidak ada masalah berat baru atau file rusak)",
    antiBlocked: "DIBLOKIR (ditemukan masalah baru atau file rusak setelah edit)",
    syntaxCheckLabel: "Pemeriksaan keutuhan penulisan file",
    syntaxLine: (checked, errs, skipped) =>
      `${checked} file diperiksa, ${errs} gagal baca${skipped > 0 ? `, ${skipped} dilewati (pemeriksa bahasa belum terpasang)` : ""}.`,
    projectTestLabel: "Pengujian aplikasi bawaan",
    recordedDecisionsLabel: "Persetujuan atau penolakan perbaikan tercatat",
    auditHistoryHeading: "### Riwayat Audit",
    firstAuditLine: (name) => `- Audit pertama yang tercatat untuk proyek \`${name}\`.`,
    historyLine: (h) => {
      const st = h.gate_status === "PASSED" ? "LOLOS" : "DIBLOKIR";
      const src = h.source ? ` [${h.source}]` : "";
      const fixedPart = Number.isInteger(h.fixed_verified) ? `, Terbukti beres: ${h.fixed_verified}` : "";
      return `- ${h.run_id}${src}: Status **${st}** (Kritis terbuka: ${h.critical_open}, Tinggi terbuka: ${h.high_open}${fixedPart})`;
    },
    notice: "Catatan Penting: Laporan ini menggabungkan hasil alat pemeriksa otomatis dan analisis AI atas file yang tersedia saat audit. Status lolos menurunkan risiko keamanan, tetapi tidak menjamin aplikasi kebal 100% dari serangan. Untuk aplikasi yang mengelola uang atau data penting pengguna nyata, lakukan peninjauan keamanan profesional sebelum diluncurkan.",
    historyTitle: (name) => `# Riwayat Audit Keamanan AiSG: ${name}`,
    noHistory: "Belum ada catatan riwayat audit keamanan untuk proyek ini.",
    historyTableHeader: "| Waktu / Nomor Sesi | Jenis | Status Gerbang | Kritis | Tinggi | Terbukti Beres | Ditunda |"
  }
};

export function normalizeReportLang(lang) {
  const clean = String(lang || "").trim().toLowerCase();
  return clean === "id" ? "id" : "en";
}

export function getReportTexts(lang = "en") {
  return TEXTS[normalizeReportLang(lang)];
}
