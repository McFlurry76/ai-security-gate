import fs from "node:fs";
import path from "node:path";
import { resolveInsideRoot } from "../utils/fs-safe.js";

export const FIX_MODES = ["strict", "balanced", "auto"];

const PROTECTED_EXACT_NAMES = new Set([
  ".aisg-exceptions.json",
  ".aisg-live.json"
]);

const SENSITIVE_RULES = [
  {
    reason: "Menyentuh area login, sesi masuk, atau hak akses pengguna",
    pattern: /(^|[/_.-])(auth|login|signin|signup|register|session|token|jwt|oauth|rbac|permission|role|admin|acl|middleware)([/_.-]|$)/i
  },
  {
    reason: "Menyentuh alur harga, keranjang belanja, kupon, dompet, atau pembayaran",
    pattern: /(^|[/_.-])(checkout|payment|pay|webhook|cart|coupon|promo|discount|order|orders|wallet|balance|refund|invoice|stripe|midtrans|xendit|price)([/_.-]|$)/i
  },
  {
    reason: "Menyentuh database, kueri data, skema, atau cadangan data",
    pattern: /(^|[/_.-])(db|database|sql|prisma|drizzle|sequelize|knex|mongoose|migration|schema|query|backup|dump)([/_.-]|$)/i
  },
  {
    reason: "Menyentuh file konfigurasi rahasia atau kredensial layanan",
    pattern: /(^|[/_.-])(\.env|secret|secrets|credential|credentials|apikey|private[_-]?key)([/_.-]|$)/i
  }
];

export function normalizeFixMode(mode) {
  const clean = String(mode || "").trim().toLowerCase();
  return FIX_MODES.includes(clean) ? clean : "balanced";
}

export function isProtectedControlFile(filePath) {
  if (!filePath) return false;
  const posix = String(filePath).split("\\").join("/").replace(/^\/+/, "");
  const base = path.posix.basename(posix);
  const lowerBase = base.toLowerCase();

  if (PROTECTED_EXACT_NAMES.has(lowerBase)) return true;
  if (posix.startsWith("rules/") && /\.(ya?ml)$/i.test(lowerBase)) return true;
  if (lowerBase.startsWith(".env") && !/\.(example|sample|template)$/i.test(lowerBase)) return true;
  if (/\.(pem|key|p12|pfx)$/i.test(lowerBase)) return true;

  return false;
}

export function classifySensitiveArea(finding) {
  const file = String(finding?.location?.file || "").split("\\").join("/");
  const category = String(finding?.category || "").toLowerCase();
  const contextText = `${finding?.title || ""} ${finding?.summary || ""}`;
  const reasons = new Set();

  if (category === "secrets") reasons.add("Berkaitan langsung dengan kunci rahasia atau kredensial");
  if (category === "database") reasons.add("Berkaitan dengan database atau perintah pengambilan data");
  if (category === "ecommerce") reasons.add("Berkaitan dengan alur belanja, harga, pesanan, atau pembayaran");

  for (const rule of SENSITIVE_RULES) {
    if (rule.pattern.test(file) || rule.pattern.test(contextText)) {
      reasons.add(rule.reason);
    }
  }

  return {
    sensitive: reasons.size > 0,
    reasons: [...reasons]
  };
}

export function evaluateFixPermission({ mode = "balanced", finding, approved = false }) {
  const cleanMode = normalizeFixMode(mode);
  const file = finding?.location?.file || "";
  const sensitivity = classifySensitiveArea(finding);

  if (isProtectedControlFile(file)) {
    return {
      mode: cleanMode,
      allowedToEdit: false,
      forbidden: true,
      sensitive: true,
      sensitiveReasons: sensitivity.reasons,
      requiresApproval: true,
      reason: "File kendali keamanan AiSG atau file rahasia dilarang diubah otomatis; tangani langsung oleh pemilik proyek."
    };
  }

  if (cleanMode === "strict") {
    if (approved) {
      return {
        mode: cleanMode,
        allowedToEdit: true,
        forbidden: false,
        sensitive: sensitivity.sensitive,
        sensitiveReasons: sensitivity.reasons,
        requiresApproval: true,
        reason: "Mode Ketat: disetujui oleh pemilik proyek untuk diubah."
      };
    }
    return {
      mode: cleanMode,
      allowedToEdit: false,
      forbidden: false,
      sensitive: sensitivity.sensitive,
      sensitiveReasons: sensitivity.reasons,
      requiresApproval: true,
      reason: "Mode Ketat: menunggu persetujuan Anda sebelum satu baris kode pun boleh diubah."
    };
  }

  if (cleanMode === "balanced") {
    if (sensitivity.sensitive && !approved) {
      return {
        mode: cleanMode,
        allowedToEdit: false,
        forbidden: false,
        sensitive: true,
        sensitiveReasons: sensitivity.reasons,
        requiresApproval: true,
        reason: `Mode Seimbang: menyentuh area sensitif (${sensitivity.reasons[0]}), wajib menunggu persetujuan Anda.`
      };
    }
    return {
      mode: cleanMode,
      allowedToEdit: true,
      forbidden: false,
      sensitive: sensitivity.sensitive,
      sensitiveReasons: sensitivity.reasons,
      requiresApproval: sensitivity.sensitive,
      reason: sensitivity.sensitive
        ? "Mode Seimbang: area sensitif sudah mendapat persetujuan pemilik proyek."
        : "Mode Seimbang: perubahan kecil berisiko rendah diizinkan dan wajib dites ulang setelahnya."
    };
  }

  return {
    mode: "auto",
    allowedToEdit: true,
    forbidden: false,
    sensitive: sensitivity.sensitive,
    sensitiveReasons: sensitivity.reasons,
    requiresApproval: false,
    reason: "Mode Otomatis Penuh: diizinkan menerapkan perbaikan langsung diikuti tes ulang wajib."
  };
}

/**
 * Menerapkan suntingan terstruktur ke file target dengan pemeriksaan kebijakan per temuan.
 */
export function applyApprovedEdits({
  targetDir,
  planItems = [],
  edits = [],
  mode = "balanced",
  decisions = {},
  now = new Date()
}) {
  const rootReal = fs.realpathSync(path.resolve(targetDir));
  const itemById = new Map((planItems || []).map((item) => [item.finding_id, item]));
  const results = [];

  for (const edit of edits || []) {
    const findingId = edit.finding_id;
    const planItem = itemById.get(findingId);
    const decisionEntry = decisions?.[findingId];
    const isApproved = decisionEntry === "approved" || decisionEntry?.status === "approved";

    const pseudoFinding = planItem
      ? {
          finding_id: planItem.finding_id,
          category: planItem.category,
          title: planItem.title || planItem.apa_yang_bermasalah,
          summary: planItem.apa_yang_bermasalah,
          location: { file: edit.file || planItem.location?.file }
        }
      : {
          finding_id: findingId || "UNKNOWN",
          category: edit.category || "backend_api",
          title: edit.title || "",
          summary: "",
          location: { file: edit.file || "" }
        };

    const perm = evaluateFixPermission({ mode, finding: pseudoFinding, approved: isApproved });
    if (!perm.allowedToEdit) {
      results.push({
        finding_id: findingId,
        file: pseudoFinding.location.file,
        applied: false,
        blocked: true,
        reason: perm.reason,
        timestamp: now.toISOString()
      });
      continue;
    }

    const absFile = path.resolve(rootReal, pseudoFinding.location.file);
    if (!fs.existsSync(absFile)) {
      results.push({
        finding_id: findingId,
        file: pseudoFinding.location.file,
        applied: false,
        blocked: false,
        reason: "File target tidak ditemukan.",
        timestamp: now.toISOString()
      });
      continue;
    }

    const safeCheck = resolveInsideRoot(rootReal, absFile);
    if (!safeCheck.safe) {
      results.push({
        finding_id: findingId,
        file: pseudoFinding.location.file,
        applied: false,
        blocked: true,
        reason: "Jalur file keluar dari folder proyek target.",
        timestamp: now.toISOString()
      });
      continue;
    }

    const current = fs.readFileSync(safeCheck.resolvedPath, "utf8");
    if (typeof edit.target === "string" && typeof edit.replacement === "string") {
      if (!current.includes(edit.target)) {
        results.push({
          finding_id: findingId,
          file: pseudoFinding.location.file,
          applied: false,
          blocked: false,
          reason: "Bagian teks kode sasaran tidak cocok dengan isi file saat ini.",
          timestamp: now.toISOString()
        });
        continue;
      }
      const next = current.replace(edit.target, edit.replacement);
      fs.writeFileSync(safeCheck.resolvedPath, next, "utf8");
    } else if (typeof edit.newContent === "string") {
      fs.writeFileSync(safeCheck.resolvedPath, edit.newContent, "utf8");
    } else {
      results.push({
        finding_id: findingId,
        file: pseudoFinding.location.file,
        applied: false,
        blocked: false,
        reason: "Data suntingan belum menyertakan teks pengganti.",
        timestamp: now.toISOString()
      });
      continue;
    }

    results.push({
      finding_id: findingId,
      file: pseudoFinding.location.file,
      applied: true,
      blocked: false,
      mode: perm.mode,
      reason: perm.reason,
      timestamp: now.toISOString()
    });
  }

  return results;
}
