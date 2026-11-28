import fs from "node:fs";
import path from "node:path";
import { sanitizeOutputText } from "../normalizer/redact.js";
import { createRunOutputDir, formatRunStamp, getReportsBaseDir, sanitizeProjectName } from "../utils/fs-safe.js";

const SEVERITY_LABEL = {
  critical: "CRITICAL",
  high: "HIGH",
  medium: "MEDIUM",
  low: "LOW",
  informational: "INFO"
};

const TOOL_STATUS_LABEL = {
  passed: "Passed",
  timeout: "Timed out (incomplete)",
  failed: "Failed to run",
  missing: "Not installed",
  not_installed: "Not installed (optional)",
  skipped_offline: "Skipped (OSV database unreachable offline)",
  blocked_by_guardrail: "Blocked by public URL guardrail"
};

function renderMarkdownReport({ projectName, runId, dateDisplay, profile, gateResult }) {
  const { gate_status, block_reasons, findings, counts, exceptions } = gateResult;
  const gateText = gate_status === "PASSED" ? "PASSED" : "BLOCKED";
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
  lines.push(`# AiSG Security Report: ${projectName}`);
  lines.push("");
  lines.push(`Audit Date: ${dateDisplay}`);
  lines.push(`Run ID: ${runId}`);
  lines.push(`Project Location: <target> (${projectName})`);
  if (profile?.targetUrl) {
    lines.push(`Live Target URL: ${profile.targetUrl}`);
  }

  const langs = profile?.languages?.length ? profile.languages.join(", ") : "not specifically detected";
  const fws = profile?.frameworks?.length ? `; frameworks: ${profile.frameworks.join(", ")}` : "";
  const domains = profile?.domains?.length ? `; scope: ${profile.domains.join(", ")}` : "";
  lines.push(`Detected Profile: ${langs}${fws}${domains}`);
  if (profile?.notes?.length) {
    for (const note of profile.notes) {
      lines.push(`Profile Note: ${note}`);
    }
  }
  lines.push("");
  lines.push("---");
  lines.push("");
  lines.push("## Block 1: Status Summary");
  lines.push("");
  lines.push(`- **Gate Status:** **${gateText}**${reasonText}`);
  lines.push("- **Security Scanner Readiness:**");
  for (const [tool, status] of Object.entries(gateResult.tools_status || {})) {
    const errNote = gateResult.tools_errors?.[tool] ? ` (${gateResult.tools_errors[tool]})` : "";
    lines.push(`  - ${tool}: ${TOOL_STATUS_LABEL[status] || status}${errNote}`);
  }
  lines.push("");
  lines.push("| Severity | Confirmed (Must Fix) | Needs Review (Unconfirmed) | Waived Temporarily (Exceptions) |");
  lines.push("| :--- | :---: | :---: | :---: |");
  for (const sev of ["critical", "high", "medium", "low", "informational"]) {
    lines.push(
      `| ${SEVERITY_LABEL[sev]} | ${counts.confirmed[sev] || 0} | ${counts.needs_validation[sev] || 0} | ${counts.waived[sev] || 0} |`
    );
  }
  lines.push("");
  lines.push("---");
  lines.push("");
  lines.push("## Block 2: Must Fix (Confirmed Findings)");
  lines.push("");

  if (confirmedOpen.length === 0) {
    lines.push("No open confirmed findings remain at this time.");
    lines.push("");
  } else {
    confirmedOpen.forEach((f, idx) => {
      lines.push(`### ${idx + 1}. [${SEVERITY_LABEL[f.severity]} | CONFIRMED] ${f.title} (\`${f.finding_id}\`)`);
      lines.push(`- **Scanner:** ${f.source_tools.join(", ")}`);
      lines.push(`- **Location:** \`${f.location.file}\` lines ${f.location.start_line} to ${f.location.end_line}`);
      lines.push(`- **What happened:** ${f.summary}`);
      lines.push(`- **Real impact:** ${f.impact}`);
      lines.push(`- **Evidence (Redacted):** ${f.redacted_evidence}`);
      lines.push(`- **How to fix:** ${f.remediation}`);
      lines.push(`- **Re-test status:** ${f.retest_status === "fixed_verified" ? `Verified fixed (${f.retest_evidence || "verified"})` : "Waiting for fix."}`);
      if (f.reference_ids?.length) {
        lines.push(`- **References:** ${f.reference_ids.join(", ")}`);
      }
      lines.push("");
    });
  }

  if (fixedVerified.length > 0) {
    lines.push("### Verified Fixed Findings (Confirmed by Re-Test)");
    lines.push("");
    fixedVerified.forEach((f, idx) => {
      lines.push(`- ${idx + 1}. \`${f.finding_id}\` (${SEVERITY_LABEL[f.severity]}): ${f.title} | ${f.retest_evidence || "Verified clean on re-test."}`);
    });
    lines.push("");
  }

  lines.push("---");
  lines.push("");
  lines.push("## Block 3: Needs Review (Unconfirmed)");
  lines.push("");
  if (needsValidation.length === 0) {
    lines.push("No additional unconfirmed findings require manual review.");
    lines.push("");
  } else {
    lines.push("The items below could not be confirmed with certainty yet and require follow-up review. Critical or High items in this list also keep the gate BLOCKED until verified or dismissed.");
    lines.push("");
    needsValidation.forEach((f, idx) => {
      lines.push(`### ${idx + 1}. [NEEDS REVIEW | ${SEVERITY_LABEL[f.severity]}] ${f.title} (\`${f.finding_id}\`)`);
      lines.push(`- **Scanner:** ${f.source_tools.join(", ")}`);
      lines.push(`- **Location:** \`${f.location.file}\` line ${f.location.start_line}`);
      lines.push(`- **What needs confirmation:** ${f.summary}`);
      lines.push(`- **Suggested check:** ${f.remediation}`);
      lines.push("");
    });
  }

  lines.push("---");
  lines.push("");
  lines.push("## Block 4: Exceptions and Audit History");
  lines.push("");
  lines.push("### Active Exceptions");
  if (exceptions.active_used.length === 0) {
    lines.push("No active exceptions applied to this audit.");
  } else {
    lines.push("| Finding ID | Deferral Reason | Approved By | Expires On |");
    lines.push("| :--- | :--- | :--- | :--- |");
    for (const exc of exceptions.active_used) {
      lines.push(
        `| \`${exc.matched_finding_id}\` (${SEVERITY_LABEL[exc.severity]}) | ${exc.reason} | ${exc.approved_by} | ${exc.expires_at} (${exc.days_left} days left) |`
      );
    }
  }

  if (exceptions.expired.length > 0) {
    lines.push("");
    lines.push("### Expired Exceptions (Automatically Revoked)");
    for (const exp of exceptions.expired) {
      lines.push(`- \`${exp.finding_id || exp.fingerprint}\`: expired on ${exp.expires_at} (approved by ${exp.approved_by}).`);
    }
  }

  if (exceptions.invalid.length > 0) {
    lines.push("");
    lines.push("### Invalid Exception Entries (Ignored)");
    for (const inv of exceptions.invalid) {
      lines.push(`- ${inv.reason}`);
    }
  }

  if (gateResult.remediation_summary) {
    const rem = gateResult.remediation_summary;
    const anti = rem.anti_regression || {};
    lines.push("");
    lines.push("### Remediation, Re-Test, and Anti-Regression Notes");
    lines.push(`- **Re-verified at:** ${rem.checked_at}`);
    lines.push(`- **Verified fixed count:** ${rem.verified_fixed_count}`);
    lines.push(`- **Remaining open or unproven count:** ${rem.still_open_or_unproven_count}`);
    lines.push(`- **Anti-regression check:** ${anti.ok ? "Clean (no new Critical/High findings or broken files)" : "BLOCKED (new issues or file errors found after edits)"}`);
    if (anti.syntax_check) {
      lines.push(`- **Syntax integrity check:** ${anti.syntax_check.checked_count} files checked, ${anti.syntax_check.errors?.length || 0} errors.`);
    }
    if (anti.functional_test?.note) {
      lines.push(`- **Project test check:** ${anti.functional_test.note}`);
    }
    if (rem.decisions && typeof rem.decisions === "object") {
      const decEntries = Object.entries(rem.decisions);
      if (decEntries.length > 0) {
        lines.push(`- **Recorded fix approvals/rejections:** ${decEntries.map(([id, v]) => `${id} (${typeof v === "string" ? v : v.status})`).join(", ")}`);
      }
    }
  }

  lines.push("");
  lines.push("### Audit History");
  if (!gateResult.prior_history || gateResult.prior_history.length === 0) {
    lines.push(`- First recorded audit for project \`${projectName}\`.`);
  } else {
    const recent = gateResult.prior_history.slice(-5).reverse();
    for (const h of recent) {
      const st = h.gate_status === "PASSED" ? "PASSED" : "BLOCKED";
      const src = h.source ? ` [${h.source}]` : "";
      const fixedPart = Number.isInteger(h.fixed_verified) ? `, Verified fixed: ${h.fixed_verified}` : "";
      lines.push(`- ${h.run_id}${src}: Status **${st}** (Open Critical: ${h.critical_open}, Open High: ${h.high_open}${fixedPart})`);
    }
  }

  lines.push("");
  lines.push("---");
  lines.push("");
  lines.push(
    "Important Notice: This report combines results from automated security tools and AI analysis of the files available during the audit. A passing report lowers risk but does not prove an application is 100% immune to attack; for production apps handling money or sensitive user data, conduct an independent professional security review before launch."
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
    ...(gateResult.tools_errors && Object.keys(gateResult.tools_errors).length > 0
      ? { tools_errors: gateResult.tools_errors }
      : {}),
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
  lines.push(`# AiSG Security Audit History: ${name}`);
  lines.push("");
  if (!entries.length) {
    lines.push("No recorded security audits exist for this project yet.");
    return lines.join("\n");
  }
  lines.push("| Timestamp / Run ID | Type | Gate Status | Critical | High | Verified Fixed | Waived |");
  lines.push("| :--- | :--- | :---: | :---: | :---: | :---: | :---: |");
  for (const entry of [...entries].reverse()) {
    const st = entry.gate_status === "PASSED" ? "PASSED" : "BLOCKED";
    lines.push(
      `| \`${entry.run_id}\` | ${entry.source || "scan"} | **${st}** | ${entry.critical_open || 0} | ${entry.high_open || 0} | ${entry.fixed_verified || 0} | ${entry.waived || 0} |`
    );
  }
  return lines.join("\n");
}
