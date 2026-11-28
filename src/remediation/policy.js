import fs from "node:fs";
import path from "node:path";
import { resolveInsideRoot } from "../utils/fs-safe.js";

export const FIX_MODES = ["strict", "balanced", "auto"];

const PROTECTED_EXACT_NAMES = new Set([
  ".aisg-exceptions.json",
  ".aisg-live.json",
  "appveyor.yml",
  ".appveyor.yml"
]);

const SENSITIVE_RULES = [
  {
    reason: "Touches user login, active session, or access control",
    pattern: /(^|[/_.-])(auth|login|signin|signup|register|session|token|jwt|oauth|rbac|permission|role|admin|acl|middleware)([/_.-]|$)/i
  },
  {
    reason: "Touches pricing, shopping cart, coupons, wallet balances, or payments",
    pattern: /(^|[/_.-])(checkout|payment|pay|webhook|cart|coupon|promo|discount|order|orders|wallet|balance|refund|invoice|stripe|midtrans|xendit|price)([/_.-]|$)/i
  },
  {
    reason: "Touches database queries, schemas, migrations, or backups",
    pattern: /(^|[/_.-])(db|database|sql|prisma|drizzle|sequelize|knex|mongoose|migration|schema|query|backup|dump)([/_.-]|$)/i
  },
  {
    reason: "Touches secret configuration or service credentials",
    pattern: /(^|[/_.-])(\.env|secret|secrets|credential|credentials|apikey|private[_-]?key)([/_.-]|$)/i
  }
];

export function normalizeFixMode(mode) {
  const clean = String(mode || "").trim().toLowerCase();
  return FIX_MODES.includes(clean) ? clean : "balanced";
}

export function isProtectedControlFile(filePath) {
  if (!filePath) return false;
  const posix = String(filePath).split("\\").join("/").replace(/^(?:\.\/|\/)+/, "");
  const lowerPosix = posix.toLowerCase();
  const base = path.posix.basename(posix);
  const lowerBase = base.toLowerCase();

  if (PROTECTED_EXACT_NAMES.has(lowerBase)) return true;
  if (lowerBase === "codeowners") return true;
  if (/^\.github\/workflows\/[^/]+\.ya?ml$/i.test(lowerPosix)) return true;
  if (lowerPosix.startsWith("rules/") && /\.(ya?ml)$/i.test(lowerBase)) return true;
  if (lowerBase.startsWith(".env") && !/\.(example|sample|template)$/i.test(lowerBase)) return true;
  if (/\.(pem|key|p12|pfx)$/i.test(lowerBase)) return true;

  return false;
}

export function classifySensitiveArea(finding) {
  const file = String(finding?.location?.file || "").split("\\").join("/");
  const category = String(finding?.category || "").toLowerCase();
  const contextText = `${finding?.title || ""} ${finding?.summary || ""}`;
  const reasons = new Set();

  if (category === "secrets") reasons.add("Directly involves secret keys or credentials");
  if (category === "database") reasons.add("Involves database connections or data queries");
  if (category === "ecommerce") reasons.add("Involves shopping, pricing, order, or payment flows");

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
      reason: "AiSG security control files and raw secret files cannot be edited automatically; handle them directly as the project owner."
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
        reason: "Strict Mode: approved by the project owner for editing."
      };
    }
    return {
      mode: cleanMode,
      allowedToEdit: false,
      forbidden: false,
      sensitive: sensitivity.sensitive,
      sensitiveReasons: sensitivity.reasons,
      requiresApproval: true,
      reason: "Strict Mode: waiting for your explicit approval before any line of code can be modified."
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
        reason: `Balanced Mode: touches a sensitive area (${sensitivity.reasons[0]}), so your approval is required first.`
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
        ? "Balanced Mode: sensitive area edit has been approved by the project owner."
        : "Balanced Mode: small, low-risk fix is allowed and must be re-tested afterward."
    };
  }

  return {
    mode: "auto",
    allowedToEdit: true,
    forbidden: false,
    sensitive: sensitivity.sensitive,
    sensitiveReasons: sensitivity.reasons,
    requiresApproval: false,
    reason: "Full Auto Mode: direct fix edits are allowed, followed by mandatory re-testing."
  };
}

/**
 * Applies structured edits to target files while enforcing per-finding permission rules.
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
          title: planItem.title || planItem.issue_summary,
          summary: planItem.issue_summary,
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
        reason: "Target file not found.",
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
        reason: "File path escapes the target project directory.",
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
          reason: "Target code snippet does not match the current file content.",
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
        reason: "Edit payload did not provide replacement text.",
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
