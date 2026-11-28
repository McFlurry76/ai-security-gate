import fs from "node:fs";
import path from "node:path";
import { sanitizeOutputText } from "../normalizer/redact.js";
import { createRunOutputDir, formatRunStamp, getReportsBaseDir, sanitizeProjectName } from "../utils/fs-safe.js";
import { renderHtmlReport } from "./html-report.js";
import { getReportTexts, normalizeReportLang } from "./i18n.js";

/**
 * Computes plain-language progress comparing the current audit summary against the previous recorded run.
 */
export function computeProgressFromPrevious(priorHistory = [], currentSummary, lang = "en") {
  const t = getReportTexts(lang);
  if (!Array.isArray(priorHistory) || priorHistory.length === 0) {
    return {
      has_previous: false,
      summary_text: t.progressFirst
    };
  }

  const prev = priorHistory[priorHistory.length - 1];
  const critPrev = Number(prev.critical_open || 0);
  const highPrev = Number(prev.high_open || 0);
  const critCur = Number(currentSummary.critical_open || 0);
  const highCur = Number(currentSummary.high_open || 0);
  const fixedCur = Number(currentSummary.fixed_verified || 0);

  return {
    has_previous: true,
    previous_run_id: prev.run_id,
    previous_gate_status: prev.gate_status,
    current_gate_status: currentSummary.gate_status,
    critical_delta: critCur - critPrev,
    high_delta: highCur - highPrev,
    summary_text: t.progressCompared(
      prev.run_id,
      prev.gate_status,
      currentSummary.gate_status,
      critPrev,
      critCur,
      highPrev,
      highCur,
      fixedCur
    )
  };
}

function renderMarkdownReport({ projectName, runId, dateDisplay, profile, gateResult, progress, lang = "en" }) {
  const t = getReportTexts(lang);
  const { gate_status, block_reasons, findings, counts, exceptions } = gateResult;
  const gateText = gate_status === "PASSED" ? t.gatePassed : t.gateBlocked;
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
  lines.push(t.reportTitle(projectName));
  lines.push("");
  lines.push(`${t.auditDate}: ${dateDisplay}`);
  lines.push(`${t.runId}: ${runId}`);
  lines.push(`${t.projectLocation}: <target> (${projectName})`);
  if (profile?.targetUrl) {
    lines.push(`${t.liveTargetUrl}: ${profile.targetUrl}`);
  }

  const langs = profile?.languages?.length ? profile.languages.join(", ") : t.notSpecificallyDetected;
  const fws = profile?.frameworks?.length ? `; ${t.frameworksLabel}: ${profile.frameworks.join(", ")}` : "";
  const domains = profile?.domains?.length ? `; ${t.scopeLabel}: ${profile.domains.join(", ")}` : "";
  lines.push(`${t.detectedProfile}: ${langs}${fws}${domains}`);
  if (profile?.notes?.length) {
    for (const note of profile.notes) {
      lines.push(`${t.profileNote}: ${note}`);
    }
  }
  lines.push("");
  lines.push("---");
  lines.push("");
  lines.push(t.block1);
  lines.push("");
  lines.push(`- **${t.gateStatusLabel}:** **${gateText}**${reasonText}`);
  lines.push(`- **${t.progressLabel}:** ${progress?.summary_text || t.progressFirst}`);
  lines.push(`- **${t.scannerReadiness}:**`);
  for (const [tool, status] of Object.entries(gateResult.tools_status || {})) {
    const errNote = gateResult.tools_errors?.[tool] ? ` (${gateResult.tools_errors[tool]})` : "";
    lines.push(`  - ${tool}: ${t.toolStatus[status] || status}${errNote}`);
  }
  lines.push("");
  lines.push(t.sevHeader);
  lines.push("| :--- | :---: | :---: | :---: |");
  for (const sev of ["critical", "high", "medium", "low", "informational"]) {
    lines.push(
      `| ${t.sevLabels[sev]} | ${counts.confirmed[sev] || 0} | ${counts.needs_validation[sev] || 0} | ${counts.waived[sev] || 0} |`
    );
  }
  lines.push("");
  lines.push("---");
  lines.push("");
  lines.push(t.block2);
  lines.push("");

  if (confirmedOpen.length === 0) {
    lines.push(t.noConfirmed);
    lines.push("");
  } else {
    confirmedOpen.forEach((f, idx) => {
      lines.push(`### ${idx + 1}. [${t.sevLabels[f.severity]} | ${t.confirmedTag}] ${f.title} (\`${f.finding_id}\`)`);
      lines.push(`- **${t.scanner}:** ${f.source_tools.join(", ")}`);
      lines.push(`- **${t.location}:** \`${f.location.file}\` ${t.lines} ${f.location.start_line} ${t.to} ${f.location.end_line}`);
      lines.push(`- **${t.whatHappened}:** ${f.summary}`);
      lines.push(`- **${t.realImpact}:** ${f.impact}`);
      lines.push(`- **${t.evidenceRedacted}:** ${f.redacted_evidence}`);
      lines.push(`- **${t.howToFix}:** ${f.remediation}`);
      lines.push(`- **${t.retestStatus}:** ${f.retest_status === "fixed_verified" ? t.verifiedFixed(f.retest_evidence) : t.waitingForFix}`);
      if (f.reference_ids?.length) {
        lines.push(`- **${t.references}:** ${f.reference_ids.join(", ")}`);
      }
      lines.push("");
    });
  }

  if (fixedVerified.length > 0) {
    lines.push(t.verifiedFixedHeading);
    lines.push("");
    fixedVerified.forEach((f, idx) => {
      lines.push(`- ${idx + 1}. \`${f.finding_id}\` (${t.sevLabels[f.severity]}): ${f.title} | ${f.retest_evidence || t.verifiedCleanDefault}`);
    });
    lines.push("");
  }

  lines.push("---");
  lines.push("");
  lines.push(t.block3);
  lines.push("");
  if (needsValidation.length === 0) {
    lines.push(t.noNeedsReview);
    lines.push("");
  } else {
    lines.push(t.needsReviewIntro);
    lines.push("");
    needsValidation.forEach((f, idx) => {
      lines.push(`### ${idx + 1}. [${t.needsReviewTag} | ${t.sevLabels[f.severity]}] ${f.title} (\`${f.finding_id}\`)`);
      lines.push(`- **${t.scanner}:** ${f.source_tools.join(", ")}`);
      lines.push(`- **${t.location}:** \`${f.location.file}\` ${t.line} ${f.location.start_line}`);
      lines.push(`- **${t.whatNeedsConfirmation}:** ${f.summary}`);
      lines.push(`- **${t.suggestedCheck}:** ${f.remediation}`);
      lines.push("");
    });
  }

  lines.push("---");
  lines.push("");
  lines.push(t.block4);
  lines.push("");
  lines.push(t.activeExceptions);
  if (exceptions.active_used.length === 0) {
    lines.push(t.noActiveExceptions);
  } else {
    lines.push(t.excHeader);
    lines.push("| :--- | :--- | :--- | :--- |");
    for (const exc of exceptions.active_used) {
      lines.push(
        `| \`${exc.matched_finding_id}\` (${t.sevLabels[exc.severity]}) | ${exc.reason} | ${exc.approved_by} | ${exc.expires_at} (${exc.days_left} ${t.daysLeft}) |`
      );
    }
  }

  if (exceptions.expired.length > 0) {
    lines.push("");
    lines.push(t.expiredExceptions);
    for (const exp of exceptions.expired) {
      lines.push(t.expiredLine(exp.finding_id || exp.fingerprint, exp.expires_at, exp.approved_by));
    }
  }

  if (exceptions.invalid.length > 0) {
    lines.push("");
    lines.push(t.invalidExceptions);
    for (const inv of exceptions.invalid) {
      lines.push(`- ${inv.reason}`);
    }
  }

  if (gateResult.remediation_summary) {
    const rem = gateResult.remediation_summary;
    const anti = rem.anti_regression || {};
    lines.push("");
    lines.push(t.remediationNotesHeading);
    lines.push(`- **${t.reverifiedAt}:** ${rem.checked_at}`);
    lines.push(`- **${t.verifiedFixedCount}:** ${rem.verified_fixed_count}`);
    lines.push(`- **${t.remainingCount}:** ${rem.still_open_or_unproven_count}`);
    lines.push(`- **${t.antiRegressionCheck}:** ${anti.ok ? t.antiClean : t.antiBlocked}`);
    if (anti.syntax_check) {
      lines.push(
        `- **${t.syntaxCheckLabel}:** ${t.syntaxLine(
          anti.syntax_check.checked_count,
          anti.syntax_check.errors?.length || 0,
          anti.syntax_check.skipped_count || 0
        )}`
      );
    }
    if (anti.functional_test?.note) {
      lines.push(`- **${t.projectTestLabel}:** ${anti.functional_test.note}`);
    }
    if (rem.decisions && typeof rem.decisions === "object") {
      const decEntries = Object.entries(rem.decisions);
      if (decEntries.length > 0) {
        lines.push(`- **${t.recordedDecisionsLabel}:** ${decEntries.map(([id, v]) => `${id} (${typeof v === "string" ? v : v.status})`).join(", ")}`);
      }
    }
  }

  lines.push("");
  lines.push(t.auditHistoryHeading);
  if (!gateResult.prior_history || gateResult.prior_history.length === 0) {
    lines.push(t.firstAuditLine(projectName));
  } else {
    const recent = gateResult.prior_history.slice(-5).reverse();
    for (const h of recent) {
      lines.push(t.historyLine(h));
    }
  }

  lines.push("");
  lines.push("---");
  lines.push("");
  lines.push(t.notice);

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
  now = new Date(),
  lang = "en"
}) {
  const cleanLang = normalizeReportLang(lang);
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

  const writtenPrior = updateProjectHistory(projectKey, summaryEntry, outDir);
  const priorHistory = Array.isArray(gateResult.prior_history) ? gateResult.prior_history : writtenPrior;
  const progress = computeProgressFromPrevious(priorHistory, summaryEntry, cleanLang);

  const structuredPayload = {
    schema_version: "1.0",
    run_id: runId,
    generated_at: now.toISOString(),
    report_lang: cleanLang,
    project_name: projectName,
    gate_status: gateResult.gate_status,
    block_reasons: gateResult.block_reasons,
    progress_from_previous: progress,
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
    gateResult: { ...gateResult, tools_status: toolsStatus, prior_history: priorHistory },
    progress,
    lang: cleanLang
  });
  const htmlSafe = renderHtmlReport({
    structuredPayload: JSON.parse(jsonSafe),
    priorHistory,
    progressText: progress.summary_text,
    lang: cleanLang
  });

  const findingsJsonPath = path.join(outputDir, "findings.json");
  const reportMdPath = path.join(outputDir, "REPORT.md");
  const reportHtmlPath = path.join(outputDir, "REPORT.html");

  fs.writeFileSync(findingsJsonPath, jsonSafe, { encoding: "utf8", mode: 0o600 });
  fs.writeFileSync(reportMdPath, mdSafe, { encoding: "utf8", mode: 0o600 });
  fs.writeFileSync(reportHtmlPath, htmlSafe, { encoding: "utf8", mode: 0o600 });

  return {
    outputDir,
    findingsJsonPath,
    reportMdPath,
    reportHtmlPath,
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

export function formatHistoryMarkdown(targetDir, entries = [], lang = "en") {
  const t = getReportTexts(lang);
  const name = path.basename(path.resolve(targetDir));
  const lines = [];
  lines.push(t.historyTitle(name));
  lines.push("");
  if (!entries.length) {
    lines.push(t.noHistory);
    return lines.join("\n");
  }
  lines.push(t.historyTableHeader);
  lines.push("| :--- | :--- | :---: | :---: | :---: | :---: | :---: |");
  for (const entry of [...entries].reverse()) {
    const st = entry.gate_status === "PASSED" ? t.gatePassed : t.gateBlocked;
    lines.push(
      `| \`${entry.run_id}\` | ${entry.source || "scan"} | **${st}** | ${entry.critical_open || 0} | ${entry.high_open || 0} | ${entry.fixed_verified || 0} | ${entry.waived || 0} |`
    );
  }
  return lines.join("\n");
}
