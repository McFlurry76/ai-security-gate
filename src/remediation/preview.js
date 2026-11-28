import fs from "node:fs";
import path from "node:path";
import { sanitizeOutputText } from "../normalizer/redact.js";
import { createRunOutputDir, formatRunStamp } from "../utils/fs-safe.js";
import { evaluateFixPermission, normalizeFixMode } from "./policy.js";

const IMPACT_ON_APP_BY_CATEGORY = {
  secrets: "Kunci atau kata sandi lama di kode akan dipindahkan ke variabel lingkungan server sehingga aplikasi butuh variabel tersebut terisi saat menyala.",
  database: "Cara aplikasi meminta data ke database akan dirapikan agar masukan pengguna terpisah aman; alur pengisian form dan hasil query perlu dicek ulang sesudahnya.",
  ecommerce: "Aturan hitung harga, kupon, stok, atau verifikasi pembayaran akan diperketat di server agar angka dari browser tidak langsung dipercaya.",
  frontend: "Tampilan browser akan dibersihkan dari data sensitif atau rendering HTML mentah sehingga skrip tambahan pihak luar bisa ikut terpengaruh.",
  web: "Pengaturan header keamanan, cookie, atau izin lintas situs akan diperketat untuk browser.",
  backend_api: "Pemeriksaan izin, token masuk, atau validasi alamat dan file di server akan diperketat.",
  dependencies: "Versi pustaka luar yang usang perlu dinaikkan ke versi aman yang mungkin membawa penyesuaian perilaku kecil.",
  infra_devops: "Pengaturan wadah server atau lingkungan akan dibatasi ke hak akses minimal."
};

function readDecisionEntry(decisions, findingId) {
  const raw = decisions?.[findingId];
  if (!raw) return { status: "pending", decided_by: null, note: null, decided_at: null };
  if (typeof raw === "string") {
    const clean = raw === "approved" || raw === "rejected" ? raw : "pending";
    return { status: clean, decided_by: null, note: null, decided_at: null };
  }
  const clean = raw.status === "approved" || raw.status === "rejected" ? raw.status : "pending";
  return {
    status: clean,
    decided_by: raw.decided_by || null,
    note: raw.note || null,
    decided_at: raw.decided_at || null
  };
}

export function buildFixPlan({
  targetDir = null,
  findingsData,
  mode = "balanced",
  decisions = {},
  now = new Date()
}) {
  const cleanMode = normalizeFixMode(mode);
  const allFindings = Array.isArray(findingsData) ? findingsData : (findingsData?.findings || []);
  const openFindings = allFindings.filter(
    (f) => f.verification_status === "confirmed" && f.retest_status !== "fixed_verified" && f.retest_status !== "waived"
  );

  const items = openFindings.map((finding) => {
    const decision = readDecisionEntry(decisions, finding.finding_id);
    const permission = evaluateFixPermission({
      mode: cleanMode,
      finding,
      approved: decision.status === "approved"
    });
    const file = finding.location?.file || "tidak-diketahui";
    const startLine = finding.location?.start_line || 1;
    const endLine = finding.location?.end_line || startLine;

    return {
      finding_id: finding.finding_id,
      fingerprint: finding.fingerprint,
      severity: finding.severity,
      category: finding.category,
      location: { file, start_line: startLine, end_line: endLine },
      apa_yang_bermasalah: sanitizeOutputText(finding.summary || finding.title),
      bagian_akan_diubah: `File ${file} sekitar baris ${startLine} sampai ${endLine}`,
      rencana_perbaikan: sanitizeOutputText(finding.remediation),
      alasan_keamanan: sanitizeOutputText(finding.impact),
      dampak_ke_aplikasi: IMPACT_ON_APP_BY_CATEGORY[finding.category] || "Bagian alur terkait perlu dites ulang agar fungsi aplikasi tetap berjalan normal.",
      izin: permission,
      keputusan: {
        status: decision.status === "pending" && !permission.requiresApproval && permission.allowedToEdit
          ? "auto_allowed"
          : decision.status,
        decided_by: decision.decided_by,
        note: decision.note ? sanitizeOutputText(decision.note) : null,
        decided_at: decision.decided_at || (decision.status !== "pending" ? now.toISOString() : null)
      }
    };
  });

  const summary = {
    total_open: items.length,
    allowed_now: items.filter((i) => i.izin.allowedToEdit && i.keputusan.status !== "rejected").length,
    waiting_approval: items.filter((i) => !i.izin.allowedToEdit && !i.izin.forbidden && i.keputusan.status !== "rejected").length,
    rejected_by_user: items.filter((i) => i.keputusan.status === "rejected").length,
    forbidden_auto_edit: items.filter((i) => i.izin.forbidden).length
  };

  return {
    schema_version: "1.0",
    generated_at: now.toISOString(),
    target_project: targetDir ? path.basename(path.resolve(targetDir)) : (findingsData?.project_name || "proyek"),
    mode: cleanMode,
    summary,
    items
  };
}

export function renderFixPreviewMarkdown(plan) {
  const modeLabels = {
    strict: "Mode Ketat (Minta Izin Semua)",
    balanced: "Mode Seimbang (Area Sensitif Wajib Izin)",
    auto: "Mode Otomatis Penuh"
  };

  const lines = [];
  lines.push(`# Pratinjau Usulan Perbaikan AiSG: ${plan.target_project}`);
  lines.push("");
  lines.push(`Mode Izin Aktif: **${modeLabels[plan.mode] || plan.mode}**`);
  lines.push(`Dibuat Pada: ${plan.generated_at}`);
  lines.push("");
  lines.push(`- Total temuan terbuka untuk ditangani: ${plan.summary.total_open}`);
  lines.push(`- Siap dikerjakan langsung: ${plan.summary.allowed_now}`);
  lines.push(`- Menunggu persetujuan Anda: ${plan.summary.waiting_approval}`);
  lines.push(`- Ditolak/ditunda Anda: ${plan.summary.rejected_by_user}`);
  if (plan.summary.forbidden_auto_edit > 0) {
    lines.push(`- File terlarang diubah otomatis (perlu tindakan manual): ${plan.summary.forbidden_auto_edit}`);
  }
  lines.push("");

  if (plan.items.length === 0) {
    lines.push("Tidak ada temuan terbukti terbuka yang memerlukan rencana perbaikan saat ini.");
    return sanitizeOutputText(lines.join("\n"));
  }

  plan.items.forEach((item, idx) => {
    const statusLabel = item.keputusan.status === "rejected"
      ? "DITOLAK PENGGUNA"
      : item.izin.forbidden
        ? "TERLARANG DIUBAH OTOMATIS"
        : item.izin.allowedToEdit
          ? "BOLEH DIKERJAKAN"
          : "BUTUH IZIN ANDA";

    lines.push(`## ${idx + 1}. \`${item.finding_id}\` [${statusLabel}]`);
    lines.push(`- **Bagian yang akan diubah:** \`${item.location.file}\` baris ${item.location.start_line}-${item.location.end_line}`);
    lines.push(`- **Masalahnya:** ${item.apa_yang_bermasalah}`);
    lines.push(`- **Rencana perbaikan:** ${item.rencana_perbaikan}`);
    lines.push(`- **Alasan keamanan:** ${item.alasan_keamanan}`);
    lines.push(`- **Pengaruh ke aplikasi:** ${item.dampak_ke_aplikasi}`);
    lines.push(`- **Aturan izin:** ${item.izin.reason}`);
    lines.push("");
  });

  return sanitizeOutputText(lines.join("\n"));
}

export function writeFixPlanArtifacts({ targetDir, plan, outDir = null, now = new Date() }) {
  const projectKey = targetDir || plan.target_project || "proyek";
  const outputDir = createRunOutputDir(projectKey, outDir, `plan-${formatRunStamp(now)}`);
  const planJsonPath = path.join(outputDir, "remediation-plan.json");
  const planMdPath = path.join(outputDir, "REMEDIATION-PREVIEW.md");

  fs.writeFileSync(planJsonPath, sanitizeOutputText(JSON.stringify(plan, null, 2)), { encoding: "utf8", mode: 0o600 });
  fs.writeFileSync(planMdPath, renderFixPreviewMarkdown(plan), { encoding: "utf8", mode: 0o600 });

  return { outputDir, planJsonPath, planMdPath };
}
