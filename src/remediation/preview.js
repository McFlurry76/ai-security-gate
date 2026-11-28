import fs from "node:fs";
import path from "node:path";
import { sanitizeOutputText } from "../normalizer/redact.js";
import { createRunOutputDir, formatRunStamp } from "../utils/fs-safe.js";
import { evaluateFixPermission, normalizeFixMode } from "./policy.js";

const IMPACT_ON_APP_BY_CATEGORY = {
  secrets: "Hardcoded keys or passwords will move into server environment variables, so those variables must be configured before starting the app.",
  database: "Database queries will be separated from raw user input; check form submissions and query results afterward.",
  ecommerce: "Pricing, coupon, inventory, or payment verification rules will run strictly on the server instead of trusting browser values.",
  frontend: "Browser views will avoid raw HTML rendering or exposed data, which could affect inline scripts if any exist.",
  web: "Security headers, cookies, or cross-origin settings will be tightened for browser clients.",
  backend_api: "Server authorization checks, token verification, or URL and file validation will be tightened.",
  dependencies: "Outdated third-party libraries will be upgraded to patched versions, which may require small behavior checks.",
  infra_devops: "Container or server settings will be restricted to minimal required permissions.",
  ai_features: "AI prompts, model output handling, API keys, or tool permissions will be isolated on the server, so check AI feature responses and rate limits afterward."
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
    const file = finding.location?.file || "unknown";
    const startLine = finding.location?.start_line || 1;
    const endLine = finding.location?.end_line || startLine;

    return {
      finding_id: finding.finding_id,
      fingerprint: finding.fingerprint,
      severity: finding.severity,
      category: finding.category,
      location: { file, start_line: startLine, end_line: endLine },
      issue_summary: sanitizeOutputText(finding.summary || finding.title),
      target_area: `File ${file} around lines ${startLine} to ${endLine}`,
      proposed_fix: sanitizeOutputText(finding.remediation),
      security_reason: sanitizeOutputText(finding.impact),
      app_impact: IMPACT_ON_APP_BY_CATEGORY[finding.category] || "The related workflow should be re-tested to confirm the app keeps working properly.",
      permission: permission,
      decision: {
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
    allowed_now: items.filter((i) => i.permission.allowedToEdit && i.decision.status !== "rejected").length,
    waiting_approval: items.filter((i) => !i.permission.allowedToEdit && !i.permission.forbidden && i.decision.status !== "rejected").length,
    rejected_by_user: items.filter((i) => i.decision.status === "rejected").length,
    forbidden_auto_edit: items.filter((i) => i.permission.forbidden).length
  };

  return {
    schema_version: "1.0",
    generated_at: now.toISOString(),
    target_project: targetDir ? path.basename(path.resolve(targetDir)) : (findingsData?.project_name || "project"),
    mode: cleanMode,
    summary,
    items
  };
}

export function renderFixPreviewMarkdown(plan) {
  const modeLabels = {
    strict: "Strict Mode (Require Approval for Every Change)",
    balanced: "Balanced Mode (Require Approval for Sensitive Areas)",
    auto: "Full Auto Mode"
  };

  const lines = [];
  lines.push(`# AiSG Remediation Preview: ${plan.target_project}`);
  lines.push("");
  lines.push(`Active Permission Mode: **${modeLabels[plan.mode] || plan.mode}**`);
  lines.push(`Generated At: ${plan.generated_at}`);
  lines.push("");
  lines.push(`- Total open findings to address: ${plan.summary.total_open}`);
  lines.push(`- Ready to apply automatically: ${plan.summary.allowed_now}`);
  lines.push(`- Waiting for your approval: ${plan.summary.waiting_approval}`);
  lines.push(`- Rejected or deferred by you: ${plan.summary.rejected_by_user}`);
  if (plan.summary.forbidden_auto_edit > 0) {
    lines.push(`- Forbidden automatic edits (manual action required): ${plan.summary.forbidden_auto_edit}`);
  }
  lines.push("");

  if (plan.items.length === 0) {
    lines.push("No open confirmed findings require a remediation plan right now.");
    return sanitizeOutputText(lines.join("\n"));
  }

  plan.items.forEach((item, idx) => {
    const statusLabel = item.decision.status === "rejected"
      ? "REJECTED BY USER"
      : item.permission.forbidden
        ? "FORBIDDEN AUTO-EDIT"
        : item.permission.allowedToEdit
          ? "ALLOWED"
          : "APPROVAL REQUIRED";

    lines.push(`## ${idx + 1}. \`${item.finding_id}\` [${statusLabel}]`);
    lines.push(`- **Target area:** \`${item.location.file}\` lines ${item.location.start_line}-${item.location.end_line}`);
    lines.push(`- **Issue:** ${item.issue_summary}`);
    lines.push(`- **Proposed fix:** ${item.proposed_fix}`);
    lines.push(`- **Security reason:** ${item.security_reason}`);
    lines.push(`- **Impact on the app:** ${item.app_impact}`);
    lines.push(`- **Permission rule:** ${item.permission.reason}`);
    lines.push("");
  });

  return sanitizeOutputText(lines.join("\n"));
}

export function writeFixPlanArtifacts({ targetDir, plan, outDir = null, now = new Date() }) {
  const projectKey = targetDir || plan.target_project || "project";
  const outputDir = createRunOutputDir(projectKey, outDir, `plan-${formatRunStamp(now)}`);
  const planJsonPath = path.join(outputDir, "remediation-plan.json");
  const planMdPath = path.join(outputDir, "REMEDIATION-PREVIEW.md");

  fs.writeFileSync(planJsonPath, sanitizeOutputText(JSON.stringify(plan, null, 2)), { encoding: "utf8", mode: 0o600 });
  fs.writeFileSync(planMdPath, renderFixPreviewMarkdown(plan), { encoding: "utf8", mode: 0o600 });

  return { outputDir, planJsonPath, planMdPath };
}
