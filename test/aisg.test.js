import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { detectProject } from "../src/detector/detect-project.js";
import { evaluateGate } from "../src/gate/evaluate.js";
import { loadExceptions } from "../src/gate/exceptions.js";
import { normalizeAllFindings } from "../src/normalizer/normalize.js";
import { describeRedactedSecret, findPotentialUnredactedSecrets, sanitizeOutputText } from "../src/normalizer/redact.js";
import { writeAuditReports } from "../src/reporter/report.js";
import { checkTools, locateToolBinary, runSetup } from "../src/setup/tools.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const FIXTURE_DIR = path.join(PROJECT_ROOT, "fixtures", "toko-uji");

function makeTempDir(prefix = "aisg-test-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("checkTools blocks when required tools are missing and detects Opengrep fallback path on Windows", () => {
  const fakeHome = makeTempDir("aisg-home-");
  try {
    const cliDir = path.join(fakeHome, ".opengrep", "cli", "v2.1.0");
    fs.mkdirSync(cliDir, { recursive: true });
    const fakeOgExe = path.join(cliDir, "opengrep.exe");
    fs.writeFileSync(fakeOgExe, "stub");

    const foundOg = locateToolBinary("opengrep", {
      platform: "win32",
      homeDir: fakeHome
    });
    assert.equal(foundOg, fakeOgExe);

    const status = checkTools({
      platform: "win32",
      homeDir: fakeHome,
      skipVersionProbe: true,
      overrides: {
        opengrep: fakeOgExe,
        gitleaks: path.join(fakeHome, "missing-gitleaks.exe"),
        trivy: path.join(fakeHome, "missing-trivy.exe")
      }
    });
    assert.equal(status.complete, false);
    assert.deepEqual(status.missing, ["gitleaks", "trivy"]);
  } finally {
    fs.rmSync(fakeHome, { recursive: true, force: true });
  }
});

test("runSetup refuses installation without explicit user approval", async () => {
  const fakeHome = makeTempDir("aisg-setup-");
  try {
    const res = await runSetup({
      platform: "win32",
      homeDir: fakeHome,
      overrides: {
        opengrep: path.join(fakeHome, "nope1.exe"),
        gitleaks: path.join(fakeHome, "nope2.exe"),
        trivy: path.join(fakeHome, "nope3.exe")
      },
      confirmFn: async () => false
    });
    assert.equal(res.ok, false);
    assert.equal(res.declined, true);

    const dry = await runSetup({
      platform: "win32",
      homeDir: fakeHome,
      dryRun: true,
      overrides: {
        opengrep: path.join(fakeHome, "nope1.exe"),
        gitleaks: path.join(fakeHome, "nope2.exe"),
        trivy: path.join(fakeHome, "nope3.exe")
      }
    });
    assert.equal(dry.dryRun, true);
    assert.equal(dry.plannedSteps.length, 3);
  } finally {
    fs.rmSync(fakeHome, { recursive: true, force: true });
  }
});

test("detectProject identifies stack/domains passively, skips ignored folders, and falls back on unknown projects", () => {
  const profile = detectProject(FIXTURE_DIR);
  assert.equal(profile.profileKnown, true);
  assert.ok(profile.languages.includes("javascript"));
  assert.ok(profile.frameworks.includes("Express"));
  assert.ok(profile.domains.includes("ecommerce"));
  assert.ok(profile.domains.includes("database"));
  assert.ok(profile.domains.includes("infra_devops"));

  const unknownDir = makeTempDir("aisg-unknown-");
  try {
    fs.mkdirSync(path.join(unknownDir, "node_modules", "ignoredpkg"), { recursive: true });
    fs.writeFileSync(path.join(unknownDir, "node_modules", "ignoredpkg", "index.js"), "console.log(1)");
    fs.writeFileSync(path.join(unknownDir, "notes.txt"), "hello world");

    const unknownProfile = detectProject(unknownDir);
    assert.equal(unknownProfile.profileKnown, false);
    assert.deepEqual(unknownProfile.domains, ["general_baseline"]);
    assert.ok(unknownProfile.skipped.dirs >= 1);
    assert.ok(unknownProfile.notes.length >= 1);
  } finally {
    fs.rmSync(unknownDir, { recursive: true, force: true });
  }
});

test("redaction helper hides raw credentials and sanitizeOutputText masks leaks", () => {
  const fakeStripe = "sk_live_" + "AbCdEf1234567890XyZ";
  const desc = describeRedactedSecret(fakeStripe, "Stripe API Key");
  assert.ok(!desc.includes(fakeStripe));
  assert.ok(desc.includes("sk_l..."));

  const dirtyText = `Leaked token: ${fakeStripe} and db postgres://admin:supersecret@localhost:5432/shop`;
  const cleanText = sanitizeOutputText(dirtyText);
  assert.ok(!cleanText.includes(fakeStripe));
  assert.ok(!cleanText.includes("supersecret"));
  assert.equal(findPotentialUnredactedSecrets(cleanText).length, 0);
});

test("normalizeAllFindings enforces Guardrail 1 (Independent Verifier required for Critical/High) and deduplicates", () => {
  const rawGitleaks = [
    {
      File: path.join(FIXTURE_DIR, "src", "config", "payment.js"),
      StartLine: 4,
      EndLine: 4,
      RuleID: "generic-api-key",
      Description: "Generic API Key",
      Secret: "tok_uji_secret_" + "9a8b7c6d5e4f3210987654321fedcba0"
    },
    {
      File: path.join(FIXTURE_DIR, "src", "config", "payment.js"),
      StartLine: 4,
      EndLine: 4,
      RuleID: "generic-api-key",
      Description: "Generic API Key",
      Secret: "tok_uji_secret_" + "9a8b7c6d5e4f3210987654321fedcba0"
    }
  ];

  const aiCandidates = [
    {
      title: "Order IDOR without Independent Verifier",
      category: "ecommerce",
      severity: "critical",
      verification_status: "confirmed",
      source_tools: ["ai_hunter"],
      location: { file: "src/routes/orders.js", start_line: 4, end_line: 8 }
    },
    {
      title: "Order IDOR confirmed by Independent Verifier",
      category: "ecommerce",
      severity: "critical",
      verification_status: "confirmed",
      source_tools: ["ai_hunter", "ai_verifier"],
      location: { file: "src/routes/orders.js", start_line: 10, end_line: 12 }
    },
    {
      title: "Suspected flaw without line number",
      category: "web",
      severity: "high",
      verification_status: "confirmed",
      source_tools: ["ai_hunter", "ai_verifier"],
      location: { file: "src/routes/orders.js" }
    }
  ];

  const normalized = normalizeAllFindings({
    targetDir: FIXTURE_DIR,
    gitleaksResult: { rawFindings: rawGitleaks },
    sastResult: { tool: "opengrep", rawFindings: [] },
    trivyResult: { rawResults: [] },
    aiFindings: aiCandidates
  });

  // Duplicate gitleaks finding merged into 1.
  assert.equal(normalized.filter((f) => f.source_tools.includes("gitleaks")).length, 1);

  const unverifiedCrit = normalized.find((f) => f.title === "Order IDOR without Independent Verifier");
  assert.equal(unverifiedCrit.verification_status, "needs_validation");

  const verifiedCrit = normalized.find((f) => f.title === "Order IDOR confirmed by Independent Verifier");
  assert.equal(verifiedCrit.verification_status, "confirmed");

  const noLine = normalized.find((f) => f.title === "Suspected flaw without line number");
  assert.equal(noLine.verification_status, "needs_validation");
});

test("gate blocks active critical/high, honors valid exceptions, blocks when expired, and blocks on failed tool", () => {
  const projDir = makeTempDir("aisg-gate-");
  try {
    const baseFindings = [
      {
        finding_id: "AISG-AI-001",
        fingerprint: "ecommerce:orders:idor",
        title: "Order IDOR exposure",
        category: "ecommerce",
        severity: "critical",
        verification_status: "confirmed",
        source_tools: ["ai_hunter", "ai_verifier"],
        location: { file: "src/routes/orders.js", start_line: 4, end_line: 10 },
        summary: "Missing ownership check.",
        impact: "Order records leaked.",
        redacted_evidence: "orders.js:4",
        remediation: "Verify userId ownership.",
        retest_status: "pending",
        retest_evidence: null,
        reference_ids: ["CWE-639"]
      }
    ];

    const toolsOk = { opengrep: "passed", gitleaks: "passed", trivy: "passed" };

    // 1. No exception -> BLOCKED
    const blocked = evaluateGate({ targetDir: projDir, findings: baseFindings, toolsStatus: toolsOk, today: "2026-11-28" });
    assert.equal(blocked.gate_status, "BLOCKED");

    // 2. Valid non-expired exception -> PASSED
    fs.writeFileSync(
      path.join(projDir, ".aisg-exceptions.json"),
      JSON.stringify({
        exceptions: [
          {
            finding_id: "AISG-AI-001",
            reason: "Temporary internal test environment",
            approved_by: "Project Owner",
            expires_at: "2026-12-10"
          }
        ]
      })
    );
    const passed = evaluateGate({ targetDir: projDir, findings: baseFindings, toolsStatus: toolsOk, today: "2026-11-28" });
    assert.equal(passed.gate_status, "PASSED");
    assert.equal(passed.findings[0].retest_status, "waived");

    // 3. Past expires_at -> automatically BLOCKED again
    const expired = evaluateGate({ targetDir: projDir, findings: baseFindings, toolsStatus: toolsOk, today: "2026-12-11" });
    assert.equal(expired.gate_status, "BLOCKED");
    assert.equal(expired.exceptions.expired.length, 1);

    // 4. Required tool timeout -> BLOCKED even with no confirmed findings
    const toolTimeout = evaluateGate({
      targetDir: projDir,
      findings: [],
      toolsStatus: { opengrep: "passed", gitleaks: "timeout", trivy: "passed" },
      today: "2026-11-28"
    });
    assert.equal(toolTimeout.gate_status, "BLOCKED");
  } finally {
    fs.rmSync(projDir, { recursive: true, force: true });
  }
});

test("loadExceptions rejects missing fields and invalid calendar dates", () => {
  const dir = makeTempDir("aisg-exc-");
  try {
    fs.writeFileSync(
      path.join(dir, ".aisg-exceptions.json"),
      JSON.stringify({
        exceptions: [
          { finding_id: "AISG-1", reason: "", approved_by: "Alex", expires_at: "2026-12-10" },
          { finding_id: "AISG-2", reason: "Deferral note", approved_by: "Alex", expires_at: "2026-02-30" }
        ]
      })
    );
    const res = loadExceptions(dir, { today: "2026-11-28" });
    assert.equal(res.active.length, 0);
    assert.equal(res.invalid.length, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("writeAuditReports creates 4-block REPORT.md and findings.json in central folder outside project", () => {
  const fakeReportsBase = makeTempDir("aisg-reports-");
  const prevEnv = process.env.AISG_REPORTS_DIR;
  process.env.AISG_REPORTS_DIR = fakeReportsBase;

  try {
    const profile = detectProject(FIXTURE_DIR);
    const toolsStatus = { opengrep: "passed", gitleaks: "passed", trivy: "passed" };
    const findings = normalizeAllFindings({
      targetDir: FIXTURE_DIR,
      gitleaksResult: {
        rawFindings: [
          {
            File: path.join(FIXTURE_DIR, "src", "config", "payment.js"),
            StartLine: 4,
            RuleID: "stripe-access-token",
            Description: "Stripe key",
            Secret: "sk_live_" + "SuperSecretExample123456"
          }
        ]
      },
      sastResult: { tool: "opengrep", rawFindings: [] },
      trivyResult: { rawResults: [] },
      aiFindings: []
    });

    const gateResult = evaluateGate({ targetDir: FIXTURE_DIR, findings, toolsStatus, today: "2026-11-28" });
    const written = writeAuditReports({
      targetDir: FIXTURE_DIR,
      profile,
      toolsStatus,
      gateResult,
      now: new Date("2026-11-28T06:30:00.000Z")
    });

    assert.ok(written.outputDir.startsWith(fakeReportsBase));
    assert.equal(fs.existsSync(path.join(FIXTURE_DIR, ".aisg")), false);

    const md = fs.readFileSync(written.reportMdPath, "utf8");
    const jsonRaw = fs.readFileSync(written.findingsJsonPath, "utf8");

    assert.ok(md.includes("## Block 1: Status Summary"));
    assert.ok(md.includes("## Block 2: Must Fix (Confirmed Findings)"));
    assert.ok(md.includes("## Block 3: Needs Review (Unconfirmed)"));
    assert.ok(md.includes("## Block 4: Exceptions and Audit History"));
    assert.ok(md.includes("**BLOCKED**"));

    assert.equal(findPotentialUnredactedSecrets(md).length, 0);
    assert.equal(findPotentialUnredactedSecrets(jsonRaw).length, 0);
  } finally {
    if (prevEnv === undefined) {
      delete process.env.AISG_REPORTS_DIR;
    } else {
      process.env.AISG_REPORTS_DIR = prevEnv;
    }
    fs.rmSync(fakeReportsBase, { recursive: true, force: true });
  }
});

test("CLI check-tools, setup --dry-run, and gate work cleanly end-to-end", () => {
  const cliPath = path.join(PROJECT_ROOT, "src", "cli.js");
  const dry = spawnSync(process.execPath, [cliPath, "setup", "--dry-run", "--json"], {
    encoding: "utf8",
    windowsHide: true
  });
  assert.ok([0, 1].includes(dry.status));
  const dryParsed = JSON.parse(dry.stdout);
  assert.ok("ok" in dryParsed);

  const tmp = makeTempDir("aisg-cli-");
  try {
    const fPath = path.join(tmp, "findings.json");
    fs.writeFileSync(
      fPath,
      JSON.stringify({
        tools_status: { opengrep: "passed", gitleaks: "passed", trivy: "passed" },
        findings: [
          {
            finding_id: "AISG-AI-001",
            fingerprint: "test:1",
            title: "Sample test flaw",
            category: "ecommerce",
            severity: "high",
            verification_status: "confirmed",
            source_tools: ["ai_hunter", "ai_verifier"],
            location: { file: "a.js", start_line: 1, end_line: 1 },
            summary: "Sample summary.",
            impact: "Sample impact.",
            redacted_evidence: "Sample evidence.",
            remediation: "Sample remediation.",
            retest_status: "pending",
            retest_evidence: null,
            reference_ids: []
          }
        ]
      })
    );

    const gateRes = spawnSync(
      process.execPath,
      [cliPath, "gate", tmp, "--findings", fPath, "--json"],
      { encoding: "utf8", windowsHide: true }
    );
    assert.equal(gateRes.status, 2);
    const gateParsed = JSON.parse(gateRes.stdout);
    assert.equal(gateParsed.gate_status, "BLOCKED");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("installed Opengrep validates all custom rules cleanly and catches fixture flaws", () => {
  const status = checkTools();
  if (!status.complete) {
    return;
  }
  const validate = spawnSync(
    status.tools.opengrep.path,
    ["scan", "--validate", "--config", path.join(PROJECT_ROOT, "rules")],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(validate.status, 0, validate.stderr);

  const tmpOut = makeTempDir("aisg-live-out-");
  const prevEnv = process.env.AISG_REPORTS_DIR;
  process.env.AISG_REPORTS_DIR = tmpOut;
  try {
    const cliPath = path.join(PROJECT_ROOT, "src", "cli.js");
    const scanRes = spawnSync(
      process.execPath,
      [cliPath, "scan", FIXTURE_DIR, "--json"],
      { encoding: "utf8", windowsHide: true, timeout: 120000 }
    );
    assert.equal(scanRes.status, 2);
    const parsed = JSON.parse(scanRes.stdout);
    assert.equal(parsed.gate_status, "BLOCKED");
    const reportData = JSON.parse(fs.readFileSync(parsed.findings_json, "utf8"));
    assert.equal(reportData.tools_status.opengrep, "passed");
    assert.equal(reportData.tools_status.gitleaks, "passed");
    assert.equal(reportData.tools_status.trivy, "passed");
    assert.ok(["passed", "skipped_offline", "not_installed"].includes(reportData.tools_status["osv-scanner"]));
    assert.ok(reportData.findings.some((f) => f.source_tools.includes("opengrep")));
    assert.ok(reportData.findings.some((f) => f.source_tools.includes("gitleaks")));
    assert.ok(reportData.findings.some((f) => f.source_tools.includes("trivy")));
  } finally {
    if (prevEnv === undefined) {
      delete process.env.AISG_REPORTS_DIR;
    } else {
      process.env.AISG_REPORTS_DIR = prevEnv;
    }
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});
