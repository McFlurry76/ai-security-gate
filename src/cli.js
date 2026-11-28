import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { pathToFileURL } from "node:url";
import { detectProject } from "./detector/detect-project.js";
import { evaluateGate } from "./gate/evaluate.js";
import { buildValidatedExceptionEntry, saveExceptionEntry } from "./gate/exceptions.js";
import { normalizeAllFindings } from "./normalizer/normalize.js";
import { buildFixPlan, renderFixPreviewMarkdown, writeFixPlanArtifacts } from "./remediation/preview.js";
import { verifyFixesAndRetest } from "./remediation/retest.js";
import { appendGithubStepSummary } from "./reporter/github-summary.js";
import { normalizeReportLang } from "./reporter/i18n.js";
import { formatHistoryMarkdown, readProjectHistory, writeAuditReports } from "./reporter/report.js";
import { DEFAULT_RULES_DIR } from "./scanners/opengrep.js";
import { runStaticSecuritySuite } from "./scanners/suite.js";
import { runZapScanner } from "./scanners/zap.js";
import { initGithubActionsWorkflow, installPlugins, listSupportedClients } from "./setup/install-plugin.js";
import { checkTools, runOptionalSetup, runSetup } from "./setup/tools.js";
import { findLatestReportFile } from "./utils/fs-safe.js";

function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith("--")) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i += 1;
      }
    } else {
      positionals.push(token);
    }
  }
  return { command: positionals[0] || "help", positionals: positionals.slice(1), flags };
}

function loadAiFindings(aiFilePath) {
  if (!aiFilePath) return [];
  const abs = path.resolve(aiFilePath);
  const parsed = JSON.parse(fs.readFileSync(abs, "utf8"));
  if (Array.isArray(parsed)) return parsed;
  if (Array.isArray(parsed?.findings)) return parsed.findings;
  return [];
}

function printHelp() {
  console.log(`AiSG (AI Security Gate) v1.0.0

Usage:
  aisg check-tools [--sast-engine opengrep|semgrep] [--json]
  aisg setup [--yes] [--dry-run] [--include-optional] [--tools osv-scanner,zap] [--sast-engine opengrep|semgrep]
  aisg install-plugin [--client <names|detected|all>] [--scope global|project] [--target-dir <project-folder>] [--profile <name>] [--list-clients] [--target <plugin-folder>] [--yes] [--dry-run] [--json]
  aisg init-ci <project-folder> [--force] [--yes] [--dry-run] [--json]
  aisg scan <project-folder> [--ai-findings <file.json>] [--out <folder>] [--rules <folder>] [--sast-engine opengrep|semgrep] [--skip-osv] [--github-summary] [--lang en|id] [--date YYYY-MM-DD] [--json]
  aisg scan-live <local-or-staging-url> [--target <project-folder>] [--mode quick|full] [--auth-header "<header>"] [--confirm-staging] [--zap-api <url>] [--out <folder>] [--lang en|id] [--date YYYY-MM-DD] [--json]
  aisg fix-plan <project-folder> [--findings <findings.json>] [--fix-mode strict|balanced|auto] [--decisions <file.json>] [--out <folder>] [--json]
  aisg verify-fix <project-folder> [--findings <findings.json>] [--target-url <url>] [--mode quick|full] [--auth-header "<header>"] [--confirm-staging] [--zap-api <url>] [--endpoint-checks <file.json>] [--allow-project-test] [--github-summary] [--out <folder>] [--lang en|id] [--date YYYY-MM-DD] [--json]
  aisg waive <project-folder> [--finding <id-or-number>] [--reason "<text>"] [--approved-by "<name>"] [--days <1-30>] [--findings <findings.json>] [--date YYYY-MM-DD] [--yes] [--dry-run] [--json]
  aisg history <project-folder> [--lang en|id] [--json]
  aisg gate [<project-folder>] [--findings <findings.json>] [--date YYYY-MM-DD] [--out <folder>] [--lang en|id] [--json]
  aisg report [<project-folder>] [--findings <findings.json>] [--target <project-folder>] [--out <folder>] [--lang en|id] [--date YYYY-MM-DD]
`);
}

async function handleCheckTools(flags) {
  const sastEngine = flags["sast-engine"] === "semgrep" ? "semgrep" : "opengrep";
  const res = checkTools({ sastEngine });
  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    if (res.complete) {
      console.log(`All required tools are ready (code engine: ${res.sastEngine}, gitleaks, trivy).`);
      for (const [id, info] of Object.entries(res.tools)) {
        console.log(`- ${id}: ${info.version} (${info.path})`);
      }
    } else {
      console.log(`Missing required tools: ${res.missing.join(", ")}`);
      for (const id of res.missing) {
        console.log(`- ${id}: ${res.tools[id].installHint}`);
      }
    }
    console.log("Optional tools (dependency database and live testing):");
    for (const [id, info] of Object.entries(res.optionalTools || {})) {
      if (info.installed) {
        console.log(`- ${id}: ${info.version} (${info.path})`);
      } else {
        console.log(`- ${id}: not installed (${info.installHint})`);
      }
    }
  }
  process.exitCode = res.complete ? 0 : 1;
}

async function handleSetup(flags) {
  const sastEngine = flags["sast-engine"] === "semgrep" ? "semgrep" : "opengrep";
  const res = await runSetup({
    sastEngine,
    yes: Boolean(flags.yes),
    dryRun: Boolean(flags["dry-run"])
  });

  let optionalRes = null;
  if (flags["include-optional"] || flags["include-tahap3"] || typeof flags.tools === "string") {
    const toolIds = typeof flags.tools === "string"
      ? flags.tools.split(",").map((s) => s.trim()).filter(Boolean)
      : ["osv-scanner", "zap"];
    optionalRes = await runOptionalSetup({
      toolIds,
      yes: Boolean(flags.yes),
      dryRun: Boolean(flags["dry-run"])
    });
  }

  if (flags.json) {
    console.log(JSON.stringify(optionalRes ? { ...res, optional: optionalRes } : res, null, 2));
  } else {
    if (res.alreadyComplete) {
      console.log("All required tools are already installed.");
    } else if (res.dryRun || res.requiresApproval) {
      console.log("Planned required tool installation steps:");
      for (const step of res.plannedSteps || []) {
        console.log(`- ${step.id}: ${step.command}`);
      }
      if (res.message) console.log(res.message);
    } else if (res.ok) {
      console.log("All required tools were installed successfully.");
    } else {
      console.log(res.message || "Some required tools could not be installed automatically.");
    }

    if (optionalRes) {
      if (optionalRes.alreadyComplete) {
        console.log("Requested optional tools are already installed.");
      } else if (optionalRes.dryRun || optionalRes.requiresApproval) {
        console.log("Planned optional tool installation steps:");
        for (const step of optionalRes.plannedSteps || []) {
          console.log(`- ${step.id}: ${step.command}`);
        }
        if (optionalRes.message) console.log(optionalRes.message);
      } else if (optionalRes.ok) {
        console.log("Requested optional tools were installed successfully.");
      } else {
        console.log(optionalRes.message || "Some optional tools could not be installed automatically.");
      }
    }
  }

  const mandatoryOk = Boolean(res.ok || res.alreadyComplete);
  const optionalOk = optionalRes ? Boolean(optionalRes.ok || optionalRes.alreadyComplete) : true;
  process.exitCode = mandatoryOk && optionalOk ? 0 : 1;
}

async function handleScan(positionals, flags) {
  const targetDir = path.resolve(positionals[0] || ".");
  if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
    console.error(`Target project directory not found: ${targetDir}`);
    process.exitCode = 1;
    return;
  }

  const sastEngine = flags["sast-engine"] === "semgrep" ? "semgrep" : "opengrep";
  const toolCheck = checkTools({ sastEngine, optionalToolIds: ["osv-scanner"] });
  if (!toolCheck.complete) {
    const errPayload = {
      gate_status: "BLOCKED",
      error: "Required security tools are missing",
      missing_tools: toolCheck.missing,
      tools: toolCheck.tools
    };
    if (flags.json) {
      console.log(JSON.stringify(errPayload, null, 2));
    } else {
      console.error(`Audit aborted: required security tools missing (${toolCheck.missing.join(", ")}).`);
      console.error("Run `aisg setup` (with your approval) or install them manually first.");
    }
    process.exitCode = 1;
    return;
  }

  const profile = detectProject(targetDir);
  const aiFindings = loadAiFindings(flags["ai-findings"]);
  const rulesDir = flags.rules ? path.resolve(flags.rules) : DEFAULT_RULES_DIR;
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "aisg-scan-"));

  try {
    const suite = await runStaticSecuritySuite({
      toolCheck,
      targetDir,
      tempDir,
      rulesDir,
      skipOsv: Boolean(flags["skip-osv"])
    });

    const toolsStatus = suite.toolsStatus;
    const toolsErrors = suite.toolsErrors || {};

    const findings = normalizeAllFindings({
      targetDir,
      sastResult: suite.sastRes,
      gitleaksResult: suite.gitleaksRes,
      trivyResult: suite.trivyRes,
      osvResult: suite.osvRes,
      aiFindings
    });

    const gateResult = evaluateGate({
      targetDir,
      findings,
      toolsStatus,
      today: typeof flags.date === "string" ? flags.date : null
    });
    gateResult.tools_errors = toolsErrors;

    const lang = normalizeReportLang(flags.lang);
    const written = writeAuditReports({
      targetDir,
      profile,
      toolsStatus,
      gateResult,
      outDir: typeof flags.out === "string" ? flags.out : null,
      lang
    });

    if (flags["github-summary"] || process.env.GITHUB_STEP_SUMMARY) {
      appendGithubStepSummary({ reportMdPath: written.reportMdPath });
    }

    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            gate_status: gateResult.gate_status,
            block_reasons: gateResult.block_reasons,
            progress_from_previous: written.structuredPayload.progress_from_previous,
            counts: gateResult.counts,
            tools_status: toolsStatus,
            ...(Object.keys(toolsErrors).length > 0 ? { tools_errors: toolsErrors } : {}),
            findings_json: written.findingsJsonPath,
            report_md: written.reportMdPath,
            report_html: written.reportHtmlPath
          },
          null,
          2
        )
      );
    } else {
      const label = gateResult.gate_status === "PASSED" ? "PASSED" : "BLOCKED";
      console.log(`AiSG Gate Status: ${label}`);
      if (written.structuredPayload.progress_from_previous?.summary_text) {
        console.log(`- Progress: ${written.structuredPayload.progress_from_previous.summary_text}`);
      }
      if (gateResult.block_reasons.length > 0) {
        for (const r of gateResult.block_reasons) {
          console.log(`- Reason: ${r}`);
        }
      }
      for (const [toolName, errMsg] of Object.entries(toolsErrors)) {
        console.log(`- Tool Note (${toolName}): ${errMsg}`);
      }
      console.log(`JSON Findings: ${written.findingsJsonPath}`);
      console.log(`Human Report (4 Blocks): ${written.reportMdPath}`);
      console.log(`Visual Report (Browser): ${written.reportHtmlPath}`);
    }

    process.exitCode = gateResult.gate_status === "PASSED" ? 0 : 2;
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 });
  }
}

async function handleScanLive(positionals, flags) {
  const targetUrl = positionals[0];
  if (!targetUrl) {
    console.error("You must provide a local or staging URL, for example: aisg scan-live http://127.0.0.1:3000");
    process.exitCode = 1;
    return;
  }

  const targetDir = flags.target ? path.resolve(flags.target) : null;
  if (targetDir && (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory())) {
    console.error(`Target project directory not found: ${targetDir}`);
    process.exitCode = 1;
    return;
  }

  const mode = flags.mode === "full" ? "full" : "quick";
  const toolCheck = checkTools({ skipVersionProbe: Boolean(flags["zap-api"]) });
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "aisg-live-"));

  try {
    const zapRes = await runZapScanner({
      targetUrl,
      targetDir,
      mode,
      authHeader: typeof flags["auth-header"] === "string" ? flags["auth-header"] : null,
      confirmStaging: Boolean(flags["confirm-staging"]),
      zapBinary: toolCheck.optionalTools?.zap?.path || null,
      dockerBinary: toolCheck.optionalTools?.docker?.path || null,
      zapApiUrl: typeof flags["zap-api"] === "string" ? flags["zap-api"] : null,
      tempDir
    });

    if (zapRes.status === "blocked_by_guardrail") {
      if (flags.json) {
        console.log(
          JSON.stringify(
            {
              gate_status: "BLOCKED",
              blocked_by_guardrail: true,
              error: zapRes.error,
              block_reasons: [zapRes.error]
            },
            null,
            2
          )
        );
      } else {
        console.error(`Live test blocked by safety guardrail: ${zapRes.error}`);
      }
      process.exitCode = 2;
      return;
    }

    let profile;
    if (targetDir) {
      profile = { ...detectProject(targetDir), targetUrl };
    } else {
      const parsedUrl = new URL(targetUrl);
      const slugKey = `live-${parsedUrl.hostname}-${parsedUrl.port || (parsedUrl.protocol === "https:" ? "443" : "80")}`;
      profile = {
        projectKey: slugKey,
        projectName: `${parsedUrl.hostname}${parsedUrl.port ? `:${parsedUrl.port}` : ""}`,
        targetUrl,
        languages: [],
        frameworks: [],
        domains: ["web"]
      };
    }

    const toolsStatus = { zap: zapRes.status };
    const findings = normalizeAllFindings({
      targetDir,
      targetUrl,
      zapResult: zapRes
    });

    const gateResult = evaluateGate({
      targetDir,
      findings,
      toolsStatus,
      today: typeof flags.date === "string" ? flags.date : null,
      requireZap: true
    });

    const lang = normalizeReportLang(flags.lang);
    const written = writeAuditReports({
      targetDir,
      profile,
      toolsStatus,
      gateResult,
      outDir: typeof flags.out === "string" ? flags.out : null,
      lang
    });

    if (flags["github-summary"] || process.env.GITHUB_STEP_SUMMARY) {
      appendGithubStepSummary({ reportMdPath: written.reportMdPath });
    }

    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            gate_status: gateResult.gate_status,
            mode,
            target_url: targetUrl,
            block_reasons: gateResult.block_reasons,
            progress_from_previous: written.structuredPayload.progress_from_previous,
            counts: gateResult.counts,
            tools_status: toolsStatus,
            findings_json: written.findingsJsonPath,
            report_md: written.reportMdPath,
            report_html: written.reportHtmlPath
          },
          null,
          2
        )
      );
    } else {
      const label = gateResult.gate_status === "PASSED" ? "PASSED" : "BLOCKED";
      console.log(`AiSG Live Test Status (${mode}): ${label}`);
      if (zapRes.error) console.log(`- ZAP Note: ${zapRes.error}`);
      for (const r of gateResult.block_reasons) {
        console.log(`- Reason: ${r}`);
      }
      console.log(`JSON Findings: ${written.findingsJsonPath}`);
      console.log(`Human Report (4 Blocks): ${written.reportMdPath}`);
      console.log(`Visual Report (Browser): ${written.reportHtmlPath}`);
    }

    process.exitCode = gateResult.gate_status === "PASSED" ? 0 : 2;
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 });
  }
}

async function handleGateOrReport(command, positionals, flags) {
  const targetDir = path.resolve(positionals[0] || flags.target || ".");
  const findingsFile = typeof flags.findings === "string"
    ? path.resolve(flags.findings)
    : findLatestReportFile(targetDir, "findings.json");
  if (!findingsFile || !fs.existsSync(findingsFile)) {
    console.error("You must provide a valid --findings <findings.json> path or run `aisg scan` first.");
    process.exitCode = 1;
    return;
  }

  const prevData = JSON.parse(fs.readFileSync(findingsFile, "utf8"));
  const gateResult = evaluateGate({
    targetDir,
    findings: prevData.findings || [],
    toolsStatus: prevData.tools_status || {},
    today: typeof flags.date === "string" ? flags.date : null
  });

  if (command === "report" || flags.out) {
    const written = writeAuditReports({
      targetDir,
      profile: prevData.profile || detectProject(targetDir),
      toolsStatus: prevData.tools_status || {},
      gateResult,
      outDir: typeof flags.out === "string" ? flags.out : null,
      lang: normalizeReportLang(flags.lang)
    });
    if (flags.json) {
      console.log(JSON.stringify({ gate_status: gateResult.gate_status, report_md: written.reportMdPath, report_html: written.reportHtmlPath, findings_json: written.findingsJsonPath }, null, 2));
    } else {
      console.log(`AiSG Gate Status: ${gateResult.gate_status === "PASSED" ? "PASSED" : "BLOCKED"}`);
      console.log(`Updated report saved at: ${written.reportMdPath}`);
      console.log(`Visual report saved at: ${written.reportHtmlPath}`);
    }
  } else if (flags.json) {
    console.log(JSON.stringify({ gate_status: gateResult.gate_status, block_reasons: gateResult.block_reasons, counts: gateResult.counts, exceptions: gateResult.exceptions }, null, 2));
  } else {
    console.log(`AiSG Gate Status: ${gateResult.gate_status === "PASSED" ? "PASSED" : "BLOCKED"}`);
    for (const r of gateResult.block_reasons) {
      console.log(`- ${r}`);
    }
  }

  process.exitCode = gateResult.gate_status === "PASSED" ? 0 : 2;
}

async function handleFixPlan(positionals, flags) {
  const targetDir = path.resolve(positionals[0] || flags.target || ".");
  if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
    console.error(`Target project directory not found: ${targetDir}`);
    process.exitCode = 1;
    return;
  }

  const findingsFile = flags.findings
    ? path.resolve(flags.findings)
    : findLatestReportFile(targetDir, "findings.json");
  if (!findingsFile || !fs.existsSync(findingsFile)) {
    console.error("No findings.json found for this project yet. Run `aisg scan` first.");
    process.exitCode = 1;
    return;
  }

  const prevData = JSON.parse(fs.readFileSync(findingsFile, "utf8"));
  const decisions = flags.decisions && fs.existsSync(path.resolve(flags.decisions))
    ? JSON.parse(fs.readFileSync(path.resolve(flags.decisions), "utf8"))
    : {};

  const plan = buildFixPlan({
    targetDir,
    findingsData: prevData,
    mode: typeof flags["fix-mode"] === "string" ? flags["fix-mode"] : "balanced",
    decisions
  });

  const written = writeFixPlanArtifacts({
    targetDir,
    plan,
    outDir: typeof flags.out === "string" ? flags.out : null
  });

  if (flags.json) {
    console.log(
      JSON.stringify(
        {
          mode: plan.mode,
          summary: plan.summary,
          plan_json: written.planJsonPath,
          preview_md: written.planMdPath,
          items: plan.items
        },
        null,
        2
      )
    );
  } else {
    console.log(renderFixPreviewMarkdown(plan));
    console.log(`Remediation plan saved at: ${written.planMdPath}`);
  }
  process.exitCode = 0;
}

async function handleVerifyFix(positionals, flags) {
  const targetDir = path.resolve(positionals[0] || flags.target || ".");
  if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
    console.error(`Target project directory not found: ${targetDir}`);
    process.exitCode = 1;
    return;
  }

  const findingsFile = flags.findings
    ? path.resolve(flags.findings)
    : findLatestReportFile(targetDir, "findings.json");
  if (!findingsFile || !fs.existsSync(findingsFile)) {
    console.error("No pre-fix findings.json found for this project yet. Run `aisg scan` first.");
    process.exitCode = 1;
    return;
  }

  const prevData = JSON.parse(fs.readFileSync(findingsFile, "utf8"));
  const endpointChecks = flags["endpoint-checks"] && fs.existsSync(path.resolve(flags["endpoint-checks"]))
    ? JSON.parse(fs.readFileSync(path.resolve(flags["endpoint-checks"]), "utf8"))
    : [];
  const decisions = flags.decisions && fs.existsSync(path.resolve(flags.decisions))
    ? JSON.parse(fs.readFileSync(path.resolve(flags.decisions), "utf8"))
    : null;

  const res = await verifyFixesAndRetest({
    targetDir,
    previousFindingsData: prevData,
    sastEngine: flags["sast-engine"] === "semgrep" ? "semgrep" : "opengrep",
    rulesDir: flags.rules ? path.resolve(flags.rules) : DEFAULT_RULES_DIR,
    skipOsv: Boolean(flags["skip-osv"]),
    targetUrl: typeof flags["target-url"] === "string" ? flags["target-url"] : null,
    liveMode: flags.mode === "full" ? "full" : "quick",
    authHeader: typeof flags["auth-header"] === "string" ? flags["auth-header"] : null,
    confirmStaging: Boolean(flags["confirm-staging"]),
    zapApiUrl: typeof flags["zap-api"] === "string" ? flags["zap-api"] : null,
    endpointChecks: Array.isArray(endpointChecks) ? endpointChecks : [],
    allowProjectTestScript: Boolean(flags["allow-project-test"]),
    remediationDecisions: decisions,
    outDir: typeof flags.out === "string" ? flags.out : null,
    lang: normalizeReportLang(flags.lang),
    today: typeof flags.date === "string" ? flags.date : null
  });

  if (flags["github-summary"] || process.env.GITHUB_STEP_SUMMARY) {
    appendGithubStepSummary({ reportMdPath: res.report_md });
  }

  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    console.log(`AiSG Re-Test Result: ${res.gate_status === "PASSED" ? "PASSED" : "BLOCKED"}`);
    console.log(`- Verified fixed: ${res.verified_fixed.length}`);
    console.log(`- Remaining open or unproven: ${res.unproven_or_remaining.length}`);
    console.log(`- Anti-regression clean: ${res.anti_regression.ok ? "Yes" : "No"}`);
    for (const r of res.block_reasons) {
      console.log(`- Block Reason: ${r}`);
    }
    console.log(`Updated report saved at: ${res.report_md}`);
    console.log(`Visual report saved at: ${res.report_html}`);
  }
  process.exitCode = res.gate_status === "PASSED" ? 0 : 2;
}

function askLine(rl, promptText) {
  return new Promise((resolve) => rl.question(promptText, (ans) => resolve(ans.trim())));
}

async function handleWaive(positionals, flags) {
  const targetDir = path.resolve(positionals[0] || flags.target || ".");
  if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
    console.error(`Target project directory not found: ${targetDir}`);
    process.exitCode = 1;
    return;
  }

  const findingsFile = flags.findings
    ? path.resolve(flags.findings)
    : findLatestReportFile(targetDir, "findings.json");
  const openFindings = [];
  if (findingsFile && fs.existsSync(findingsFile)) {
    const parsed = JSON.parse(fs.readFileSync(findingsFile, "utf8"));
    for (const f of parsed.findings || []) {
      if (f.verification_status !== "rejected" && f.retest_status !== "fixed_verified" && f.retest_status !== "waived") {
        openFindings.push(f);
      }
    }
  }

  let findingRef = typeof flags.finding === "string" ? flags.finding.trim() : "";
  let reason = typeof flags.reason === "string" ? flags.reason.trim() : "";
  let approvedBy = typeof flags["approved-by"] === "string"
    ? flags["approved-by"].trim()
    : (typeof flags.approver === "string" ? flags.approver.trim() : "");
  let daysRaw = typeof flags.days === "string" ? flags.days.trim() : "";

  if ((!findingRef || !reason || !approvedBy || !daysRaw) && process.stdin.isTTY) {
    if (openFindings.length > 0) {
      console.log("Open findings eligible for temporary exception:");
      openFindings.forEach((f, idx) => {
        console.log(`${idx + 1}. ${f.finding_id} [${String(f.severity || "").toUpperCase()}] ${f.title} (${f.location?.file || "unknown"}:${f.location?.start_line || 1})`);
      });
    }
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    try {
      if (!findingRef) findingRef = await askLine(rl, "Select finding number or ID (e.g. 1 or AISG-OPENGREP-001): ");
      if (!reason) reason = await askLine(rl, "Deferral reason: ");
      if (!approvedBy) approvedBy = await askLine(rl, "Approved by (your name): ");
      if (!daysRaw) daysRaw = await askLine(rl, "Deferral duration in days (1 to 30 max): ");
    } finally {
      rl.close();
    }
  }

  let selectedId = findingRef;
  let selectedFp = null;
  if (/^\d+$/.test(findingRef)) {
    const idx = Number.parseInt(findingRef, 10) - 1;
    if (idx < 0 || idx >= openFindings.length) {
      const msg = "Selected finding number does not match any open finding in the latest audit report.";
      if (flags.json) console.log(JSON.stringify({ ok: false, error: msg }, null, 2));
      else console.error(msg);
      process.exitCode = 1;
      return;
    }
    selectedId = openFindings[idx].finding_id;
    selectedFp = openFindings[idx].fingerprint || null;
  } else {
    const matched = openFindings.find((f) => f.finding_id === findingRef || f.fingerprint === findingRef);
    if (matched) {
      selectedId = matched.finding_id;
      selectedFp = matched.fingerprint || null;
    }
  }

  const today = typeof flags.date === "string" ? flags.date : null;
  const validated = buildValidatedExceptionEntry({
    findingId: selectedId || null,
    fingerprint: selectedFp,
    reason,
    approvedBy,
    days: Number(daysRaw),
    today
  });
  if (!validated.ok) {
    if (flags.json) console.log(JSON.stringify({ ok: false, error: validated.error }, null, 2));
    else console.error(validated.error);
    process.exitCode = 1;
    return;
  }

  const saved = await saveExceptionEntry({
    targetDir,
    entry: validated.entry,
    today,
    yes: Boolean(flags.yes),
    dryRun: Boolean(flags["dry-run"])
  });

  if (flags.json) {
    console.log(JSON.stringify(saved, null, 2));
  } else {
    console.log(saved.message || saved.error);
  }
  process.exitCode = saved.ok ? 0 : 1;
}

async function handleHistory(positionals, flags) {
  const targetDir = path.resolve(positionals[0] || flags.target || ".");
  const hist = readProjectHistory(targetDir);
  if (flags.json) {
    console.log(JSON.stringify(hist, null, 2));
  } else {
    console.log(formatHistoryMarkdown(targetDir, hist.entries, normalizeReportLang(flags.lang)));
  }
  process.exitCode = 0;
}

async function handleInstallPlugin(positionals, flags) {
  if (flags["list-clients"]) {
    const projectDir = typeof flags["target-dir"] === "string"
      ? flags["target-dir"]
      : (positionals[0] || process.cwd());
    const clients = listSupportedClients({ projectDir });
    if (flags.json) {
      console.log(JSON.stringify({ ok: true, clients }, null, 2));
    } else {
      console.log("Supported AI clients for AiSG install-plugin:");
      for (const client of clients) {
        const status = client.detected ? "detected" : "not detected";
        const projectSupport = client.supportsProjectScope ? "global+project" : "global-only";
        console.log(`- ${client.id.padEnd(18)} ${client.name.padEnd(24)} [${client.tier}, ${projectSupport}] (${status})`);
      }
    }
    process.exitCode = 0;
    return;
  }

  const res = await installPlugins({
    client: typeof flags.client === "string" ? flags.client : undefined,
    scope: typeof flags.scope === "string" ? flags.scope : undefined,
    projectDir: typeof flags["target-dir"] === "string" ? flags["target-dir"] : positionals[0],
    targetDir: typeof flags.target === "string" ? flags.target : undefined,
    profile: typeof flags.profile === "string" ? flags.profile : undefined,
    yes: Boolean(flags.yes),
    dryRun: Boolean(flags["dry-run"])
  });
  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    console.log(res.message);
  }
  process.exitCode = res.ok ? 0 : 1;
}

async function handleInitCi(positionals, flags) {
  const targetDir = path.resolve(positionals[0] || flags.target || ".");
  const res = await initGithubActionsWorkflow({
    targetDir,
    force: Boolean(flags.force),
    yes: Boolean(flags.yes),
    dryRun: Boolean(flags["dry-run"])
  });
  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    console.log(res.message);
  }
  process.exitCode = res.ok ? 0 : 1;
}

export async function main(argv = process.argv.slice(2)) {
  const { command, positionals, flags } = parseArgs(argv);
  if (command === "check-tools") return handleCheckTools(flags);
  if (command === "setup") return handleSetup(flags);
  if (command === "install-plugin") return handleInstallPlugin(positionals, flags);
  if (command === "init-ci") return handleInitCi(positionals, flags);
  if (command === "scan") return handleScan(positionals, flags);
  if (command === "scan-live") return handleScanLive(positionals, flags);
  if (command === "fix-plan") return handleFixPlan(positionals, flags);
  if (command === "verify-fix") return handleVerifyFix(positionals, flags);
  if (command === "waive" || command === "init-exception") return handleWaive(positionals, flags);
  if (command === "history") return handleHistory(positionals, flags);
  if (command === "gate" || command === "report") return handleGateOrReport(command, positionals, flags);
  printHelp();
  process.exitCode = command === "help" ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main();
}
