import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { detectProject } from "./detector/detect-project.js";
import { evaluateGate } from "./gate/evaluate.js";
import { normalizeAllFindings } from "./normalizer/normalize.js";
import { buildFixPlan, renderFixPreviewMarkdown, writeFixPlanArtifacts } from "./remediation/preview.js";
import { verifyFixesAndRetest } from "./remediation/retest.js";
import { appendGithubStepSummary } from "./reporter/github-summary.js";
import { formatHistoryMarkdown, readProjectHistory, writeAuditReports } from "./reporter/report.js";
import { DEFAULT_RULES_DIR } from "./scanners/opengrep.js";
import { runStaticSecuritySuite } from "./scanners/suite.js";
import { runZapScanner } from "./scanners/zap.js";
import { initGithubActionsWorkflow, installPluginToAntigravity } from "./setup/install-plugin.js";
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

Penggunaan:
  aisg check-tools [--sast-engine opengrep|semgrep] [--json]
  aisg setup [--yes] [--dry-run] [--include-tahap3] [--tools osv-scanner,zap] [--sast-engine opengrep|semgrep]
  aisg install-plugin [--target <folder-plugin>] [--yes] [--dry-run] [--json]
  aisg init-ci <folder-proyek> [--force] [--yes] [--dry-run] [--json]
  aisg scan <folder-proyek> [--ai-findings <file.json>] [--out <folder>] [--rules <folder>] [--sast-engine opengrep|semgrep] [--skip-osv] [--github-summary] [--date YYYY-MM-DD] [--json]
  aisg scan-live <url-lokal-atau-staging> [--target <folder-proyek>] [--mode quick|full] [--auth-header "<header>"] [--confirm-staging] [--zap-api <url>] [--out <folder>] [--date YYYY-MM-DD] [--json]
  aisg fix-plan <folder-proyek> [--findings <findings.json>] [--fix-mode strict|balanced|auto] [--decisions <file.json>] [--out <folder>] [--json]
  aisg verify-fix <folder-proyek> [--findings <findings.json>] [--target-url <url>] [--mode quick|full] [--auth-header "<header>"] [--confirm-staging] [--zap-api <url>] [--endpoint-checks <file.json>] [--allow-project-test] [--github-summary] [--out <folder>] [--date YYYY-MM-DD] [--json]
  aisg history <folder-proyek> [--json]
  aisg gate <folder-proyek> --findings <findings.json> [--date YYYY-MM-DD] [--out <folder>] [--json]
  aisg report --findings <findings.json> [--target <folder-proyek>] [--out <folder>] [--date YYYY-MM-DD]
`);
}

async function handleCheckTools(flags) {
  const sastEngine = flags["sast-engine"] === "semgrep" ? "semgrep" : "opengrep";
  const res = checkTools({ sastEngine });
  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    if (res.complete) {
      console.log(`Semua alat wajib lengkap (mesin kode: ${res.sastEngine}, gitleaks, trivy).`);
      for (const [id, info] of Object.entries(res.tools)) {
        console.log(`- ${id}: ${info.version} (${info.path})`);
      }
    } else {
      console.log(`Alat wajib belum lengkap. Alat yang belum ada: ${res.missing.join(", ")}`);
      for (const id of res.missing) {
        console.log(`- ${id}: ${res.tools[id].installHint}`);
      }
    }
    console.log("Alat tambahan (opsional Tahap 3):");
    for (const [id, info] of Object.entries(res.optionalTools || {})) {
      if (info.installed) {
        console.log(`- ${id}: ${info.version} (${info.path})`);
      } else {
        console.log(`- ${id}: belum terpasang (${info.installHint})`);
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
  if (flags["include-tahap3"] || typeof flags.tools === "string") {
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
      console.log("Seluruh alat wajib sudah terpasang lengkap.");
    } else if (res.dryRun || res.requiresApproval) {
      console.log("Rencana pemasangan alat wajib:");
      for (const step of res.plannedSteps || []) {
        console.log(`- ${step.id}: ${step.command}`);
      }
      if (res.message) console.log(res.message);
    } else if (res.ok) {
      console.log("Seluruh alat wajib berhasil disiapkan.");
    } else {
      console.log(res.message || "Sebagian alat wajib belum berhasil dipasang.");
    }

    if (optionalRes) {
      if (optionalRes.alreadyComplete) {
        console.log("Alat tambahan yang diminta sudah terpasang.");
      } else if (optionalRes.dryRun || optionalRes.requiresApproval) {
        console.log("Rencana pemasangan alat tambahan (opsional):");
        for (const step of optionalRes.plannedSteps || []) {
          console.log(`- ${step.id}: ${step.command}`);
        }
        if (optionalRes.message) console.log(optionalRes.message);
      } else if (optionalRes.ok) {
        console.log("Alat tambahan berhasil disiapkan.");
      } else {
        console.log(optionalRes.message || "Sebagian alat tambahan belum berhasil dipasang.");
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
    console.error(`Folder proyek tidak ditemukan: ${targetDir}`);
    process.exitCode = 1;
    return;
  }

  const sastEngine = flags["sast-engine"] === "semgrep" ? "semgrep" : "opengrep";
  const toolCheck = checkTools({ sastEngine, optionalToolIds: ["osv-scanner"] });
  if (!toolCheck.complete) {
    const errPayload = {
      gate_status: "BLOCKED",
      error: "Alat wajib belum lengkap",
      missing_tools: toolCheck.missing,
      tools: toolCheck.tools
    };
    if (flags.json) {
      console.log(JSON.stringify(errPayload, null, 2));
    } else {
      console.error(`Audit dibatalkan: alat wajib belum lengkap (${toolCheck.missing.join(", ")}).`);
      console.error("Jalankan `aisg setup` (dengan persetujuan Anda) atau pasang manual terlebih dahulu.");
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

    const written = writeAuditReports({
      targetDir,
      profile,
      toolsStatus,
      gateResult,
      outDir: typeof flags.out === "string" ? flags.out : null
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
            counts: gateResult.counts,
            tools_status: toolsStatus,
            findings_json: written.findingsJsonPath,
            report_md: written.reportMdPath
          },
          null,
          2
        )
      );
    } else {
      const label = gateResult.gate_status === "PASSED" ? "LOLOS" : "DIBLOKIR";
      console.log(`Status Gerbang AiSG: ${label}`);
      if (gateResult.block_reasons.length > 0) {
        for (const r of gateResult.block_reasons) {
          console.log(`- Alasan: ${r}`);
        }
      }
      console.log(`Laporan JSON: ${written.findingsJsonPath}`);
      console.log(`Laporan Manusia (4 Blok): ${written.reportMdPath}`);
    }

    process.exitCode = gateResult.gate_status === "PASSED" ? 0 : 2;
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 });
  }
}

async function handleScanLive(positionals, flags) {
  const targetUrl = positionals[0];
  if (!targetUrl) {
    console.error("Wajib menyertakan URL lokal atau staging, misalnya: aisg scan-live http://127.0.0.1:3000");
    process.exitCode = 1;
    return;
  }

  const targetDir = flags.target ? path.resolve(flags.target) : null;
  if (targetDir && (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory())) {
    console.error(`Folder proyek target tidak ditemukan: ${targetDir}`);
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
        console.error(`Uji hidup diblokir pagar pengaman: ${zapRes.error}`);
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

    const written = writeAuditReports({
      targetDir,
      profile,
      toolsStatus,
      gateResult,
      outDir: typeof flags.out === "string" ? flags.out : null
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
            counts: gateResult.counts,
            tools_status: toolsStatus,
            findings_json: written.findingsJsonPath,
            report_md: written.reportMdPath
          },
          null,
          2
        )
      );
    } else {
      const label = gateResult.gate_status === "PASSED" ? "LOLOS" : "DIBLOKIR";
      console.log(`Status Uji Hidup AiSG (${mode}): ${label}`);
      if (zapRes.error) console.log(`- Catatan ZAP: ${zapRes.error}`);
      for (const r of gateResult.block_reasons) {
        console.log(`- Alasan: ${r}`);
      }
      console.log(`Laporan JSON: ${written.findingsJsonPath}`);
      console.log(`Laporan Manusia (4 Blok): ${written.reportMdPath}`);
    }

    process.exitCode = gateResult.gate_status === "PASSED" ? 0 : 2;
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 });
  }
}

async function handleGateOrReport(command, positionals, flags) {
  const findingsFile = flags.findings;
  if (!findingsFile || !fs.existsSync(path.resolve(findingsFile))) {
    console.error("Wajib menyertakan --findings <file-findings.json> yang valid.");
    process.exitCode = 1;
    return;
  }

  const prevData = JSON.parse(fs.readFileSync(path.resolve(findingsFile), "utf8"));
  const targetDir = path.resolve(positionals[0] || flags.target || ".");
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
      outDir: typeof flags.out === "string" ? flags.out : null
    });
    if (flags.json) {
      console.log(JSON.stringify({ gate_status: gateResult.gate_status, report_md: written.reportMdPath, findings_json: written.findingsJsonPath }, null, 2));
    } else {
      console.log(`Status Gerbang AiSG: ${gateResult.gate_status === "PASSED" ? "LOLOS" : "DIBLOKIR"}`);
      console.log(`Laporan diperbarui di: ${written.reportMdPath}`);
    }
  } else if (flags.json) {
    console.log(JSON.stringify({ gate_status: gateResult.gate_status, block_reasons: gateResult.block_reasons, counts: gateResult.counts, exceptions: gateResult.exceptions }, null, 2));
  } else {
    console.log(`Status Gerbang AiSG: ${gateResult.gate_status === "PASSED" ? "LOLOS" : "DIBLOKIR"}`);
    for (const r of gateResult.block_reasons) {
      console.log(`- ${r}`);
    }
  }

  process.exitCode = gateResult.gate_status === "PASSED" ? 0 : 2;
}

async function handleFixPlan(positionals, flags) {
  const targetDir = path.resolve(positionals[0] || flags.target || ".");
  if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
    console.error(`Folder proyek tidak ditemukan: ${targetDir}`);
    process.exitCode = 1;
    return;
  }

  const findingsFile = flags.findings
    ? path.resolve(flags.findings)
    : findLatestReportFile(targetDir, "findings.json");
  if (!findingsFile || !fs.existsSync(findingsFile)) {
    console.error("Belum ada findings.json untuk proyek ini. Jalankan `aisg scan` terlebih dahulu.");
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
    console.log(`Rencana perbaikan disimpan di: ${written.planMdPath}`);
  }
  process.exitCode = 0;
}

async function handleVerifyFix(positionals, flags) {
  const targetDir = path.resolve(positionals[0] || flags.target || ".");
  if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
    console.error(`Folder proyek tidak ditemukan: ${targetDir}`);
    process.exitCode = 1;
    return;
  }

  const findingsFile = flags.findings
    ? path.resolve(flags.findings)
    : findLatestReportFile(targetDir, "findings.json");
  if (!findingsFile || !fs.existsSync(findingsFile)) {
    console.error("Belum ada findings.json sebelum perbaikan. Jalankan `aisg scan` terlebih dahulu.");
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
    today: typeof flags.date === "string" ? flags.date : null
  });

  if (flags["github-summary"] || process.env.GITHUB_STEP_SUMMARY) {
    appendGithubStepSummary({ reportMdPath: res.report_md });
  }

  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    console.log(`Hasil Tes Ulang AiSG: ${res.gate_status === "PASSED" ? "LOLOS" : "DIBLOKIR"}`);
    console.log(`- Terbukti selesai: ${res.verified_fixed.length}`);
    console.log(`- Belum terbukti / masih terbuka: ${res.unproven_or_remaining.length}`);
    console.log(`- Anti-regresi aman: ${res.anti_regression.ok ? "Ya" : "Tidak"}`);
    for (const r of res.block_reasons) {
      console.log(`- Alasan Blokir: ${r}`);
    }
    console.log(`Laporan diperbarui di: ${res.report_md}`);
  }
  process.exitCode = res.gate_status === "PASSED" ? 0 : 2;
}

async function handleHistory(positionals, flags) {
  const targetDir = path.resolve(positionals[0] || flags.target || ".");
  const hist = readProjectHistory(targetDir);
  if (flags.json) {
    console.log(JSON.stringify(hist, null, 2));
  } else {
    console.log(formatHistoryMarkdown(targetDir, hist.entries));
  }
  process.exitCode = 0;
}

async function handleInstallPlugin(flags) {
  const res = await installPluginToAntigravity({
    targetDir: typeof flags.target === "string" ? flags.target : undefined,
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
  if (command === "install-plugin") return handleInstallPlugin(flags);
  if (command === "init-ci") return handleInitCi(positionals, flags);
  if (command === "scan") return handleScan(positionals, flags);
  if (command === "scan-live") return handleScanLive(positionals, flags);
  if (command === "fix-plan") return handleFixPlan(positionals, flags);
  if (command === "verify-fix") return handleVerifyFix(positionals, flags);
  if (command === "history") return handleHistory(positionals, flags);
  if (command === "gate" || command === "report") return handleGateOrReport(command, positionals, flags);
  printHelp();
  process.exitCode = command === "help" ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main();
}
