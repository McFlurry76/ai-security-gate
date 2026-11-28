import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { detectProject } from "../src/detector/detect-project.js";
import { evaluateGate } from "../src/gate/evaluate.js";
import { buildValidatedExceptionEntry, loadExceptions, saveExceptionEntry } from "../src/gate/exceptions.js";
import { handleRpcMessage } from "../src/mcp/server.js";
import { findPotentialUnredactedSecrets } from "../src/normalizer/redact.js";
import { formatHistoryMarkdown, writeAuditReports } from "../src/reporter/report.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(PROJECT_ROOT, "src", "cli.js");
const FIXTURE_DIR = path.join(PROJECT_ROOT, "fixtures", "toko-uji");

function makeTempDir(prefix = "aisg-t12-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("writeAuditReports computes progress comparison, supports Indonesian reports, and generates offline-safe REPORT.html", async () => {
  const reportsDir = makeTempDir("aisg-t12-rep-");
  const prevEnv = process.env.AISG_REPORTS_DIR;
  process.env.AISG_REPORTS_DIR = reportsDir;

  try {
    const profile = detectProject(FIXTURE_DIR);
    const toolsStatus = { opengrep: "passed", gitleaks: "passed", trivy: "passed" };
    const fakeSecret = "AIza" + "SyDummyKeyTest1234567890AbCdEfGhIjK";

    const firstFindings = [
      {
        finding_id: "AISG-OPENGREP-001",
        fingerprint: "database:orders:sqli",
        title: "SQL concatenation in orders query",
        category: "database",
        severity: "critical",
        verification_status: "confirmed",
        source_tools: ["opengrep"],
        location: { file: "src/routes/orders.js", start_line: 7, end_line: 9 },
        summary: `Unsafe query with leaked ${fakeSecret}`,
        impact: "Attackers can read customer orders.",
        redacted_evidence: `orders.js:7 ${fakeSecret}`,
        remediation: "Use parameterized queries.",
        retest_status: "pending",
        retest_evidence: null,
        reference_ids: ["CWE-89"]
      }
    ];

    const firstGate = evaluateGate({ targetDir: FIXTURE_DIR, findings: firstFindings, toolsStatus, today: "2026-11-28" });
    const firstWrite = writeAuditReports({
      targetDir: FIXTURE_DIR,
      profile,
      toolsStatus,
      gateResult: firstGate,
      now: new Date("2026-11-28T08:00:00.000Z"),
      lang: "en"
    });

    assert.equal(firstWrite.structuredPayload.progress_from_previous.has_previous, false);
    assert.ok(fs.existsSync(firstWrite.reportHtmlPath));
    const firstMd = fs.readFileSync(firstWrite.reportMdPath, "utf8");
    const firstHtml = fs.readFileSync(firstWrite.reportHtmlPath, "utf8");
    assert.ok(firstMd.includes("Progress Since Previous Audit"));
    assert.ok(!firstHtml.includes(fakeSecret));
    assert.equal(findPotentialUnredactedSecrets(firstHtml).length, 0);
    assert.ok(!firstHtml.includes("https://fonts.googleapis.com"), "REPORT.html must stay 100% offline");
    assert.ok(!firstHtml.includes("cdn.jsdelivr"), "REPORT.html must not load external CDNs");
    assert.ok(firstHtml.includes("#D92D20") || firstHtml.includes("#d92d20"));
    assert.ok(firstHtml.includes("#14181D"));

    // Second run with fixed finding and Indonesian report language.
    const secondFindings = [
      { ...firstFindings[0], retest_status: "fixed_verified", retest_evidence: "Clean re-scan" }
    ];
    const secondGate = evaluateGate({ targetDir: FIXTURE_DIR, findings: secondFindings, toolsStatus, today: "2026-11-28" });
    const secondWrite = writeAuditReports({
      targetDir: FIXTURE_DIR,
      profile,
      toolsStatus,
      gateResult: secondGate,
      now: new Date("2026-11-28T09:00:00.000Z"),
      lang: "id"
    });

    assert.equal(secondWrite.structuredPayload.progress_from_previous.has_previous, true);
    assert.equal(secondWrite.structuredPayload.progress_from_previous.critical_delta, -1);

    const idMd = fs.readFileSync(secondWrite.reportMdPath, "utf8");
    const idHtml = fs.readFileSync(secondWrite.reportHtmlPath, "utf8");
    assert.ok(idMd.includes("## Blok 1: Ringkasan Status"));
    assert.ok(idMd.includes("**LOLOS**"));
    assert.ok(idMd.includes("Perbandingan dari Audit Sebelumnya"));
    assert.ok(idMd.includes("1 -> 0"));
    assert.ok(idHtml.includes("<html lang=\"id\">"));
    assert.ok(idHtml.includes("LOLOS"));
    assert.ok(idHtml.includes("Perbandingan dari Audit Sebelumnya"));
    assert.equal(findPotentialUnredactedSecrets(idMd).length, 0);
    assert.equal(findPotentialUnredactedSecrets(idHtml).length, 0);
    assert.equal(idMd.includes("\u2014"), false);
    assert.equal(idHtml.includes("\u2014"), false);

    const histId = formatHistoryMarkdown(FIXTURE_DIR, [{
      run_id: "2026-11-28T09-00-00-000Z",
      source: "scan",
      gate_status: "PASSED",
      critical_open: 0,
      high_open: 0,
      fixed_verified: 1,
      waived: 0
    }], "id");
    assert.ok(histId.includes("Riwayat Audit Keamanan AiSG"));
    assert.ok(histId.includes("**LOLOS**"));

    const mcpHistId = await handleRpcMessage({
      jsonrpc: "2.0",
      id: 120,
      method: "tools/call",
      params: { name: "aisg_history", arguments: { targetDir: FIXTURE_DIR, lang: "id" } }
    });
    const mcpHistPayload = JSON.parse(mcpHistId.result.content[0].text);
    assert.ok(mcpHistPayload.summary_markdown.includes("Riwayat Audit Keamanan AiSG"));
  } finally {
    if (prevEnv === undefined) delete process.env.AISG_REPORTS_DIR;
    else process.env.AISG_REPORTS_DIR = prevEnv;
    fs.rmSync(reportsDir, { recursive: true, force: true });
  }
});

test("waive helper and CLI command enforce 1-30 day bounds, require approval, and update .aisg-exceptions.json safely", async () => {
  const projDir = makeTempDir("aisg-t12-waive-");
  const reportsDir = makeTempDir("aisg-t12-wrep-");
  const prevEnv = process.env.AISG_REPORTS_DIR;
  process.env.AISG_REPORTS_DIR = reportsDir;

  try {
    // 1. Reject > 30 days and <= 0 days cleanly.
    const over30 = buildValidatedExceptionEntry({
      findingId: "AISG-OPENGREP-001",
      reason: "Need more time",
      approvedBy: "Owner",
      days: 45,
      today: "2026-11-28"
    });
    assert.equal(over30.ok, false);
    assert.ok(over30.error.includes("30"));

    const zeroDays = buildValidatedExceptionEntry({
      findingId: "AISG-OPENGREP-001",
      reason: "Invalid zero",
      approvedBy: "Owner",
      days: 0,
      today: "2026-11-28"
    });
    assert.equal(zeroDays.ok, false);

    // 2. Valid 14-day entry builds exact ISO date and asks approval before writing.
    const validEntry = buildValidatedExceptionEntry({
      findingId: "AISG-OPENGREP-001",
      fingerprint: "fp:sample:1",
      reason: "Scheduled sprint fix",
      approvedBy: "Project Owner",
      days: 14,
      today: "2026-11-28"
    });
    assert.equal(validEntry.ok, true);
    assert.equal(validEntry.entry.expires_at, "2026-12-12");

    const declined = await saveExceptionEntry({
      targetDir: projDir,
      entry: validEntry.entry,
      today: "2026-11-28",
      confirmFn: async () => false
    });
    assert.equal(declined.ok, false);
    assert.equal(declined.declined, true);
    assert.equal(fs.existsSync(path.join(projDir, ".aisg-exceptions.json")), false);

    // 3. CLI waive using latest findings.json (selecting item #1 by number) requires --yes or declines.
    const written = writeAuditReports({
      targetDir: projDir,
      profile: { projectName: path.basename(projDir), languages: ["javascript"], domains: ["web"] },
      toolsStatus: { opengrep: "passed", gitleaks: "passed", trivy: "passed" },
      gateResult: {
        gate_status: "BLOCKED",
        block_reasons: ["1 High confirmed finding remains open."],
        findings: [
          {
            finding_id: "AISG-OPENGREP-001",
            fingerprint: "web:cookie:1",
            title: "Insecure cookie flag",
            category: "web",
            severity: "high",
            verification_status: "confirmed",
            source_tools: ["opengrep"],
            location: { file: "src/app.js", start_line: 3, end_line: 3 },
            summary: "Cookie missing httpOnly.",
            impact: "Session risk.",
            redacted_evidence: "app.js:3",
            remediation: "Enable httpOnly: true.",
            retest_status: "pending"
          }
        ],
        counts: {
          confirmed: { critical: 0, high: 1, medium: 0, low: 0, informational: 0 },
          needs_validation: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 },
          waived: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 },
          fixed_verified: 0,
          rejected: 0
        },
        exceptions: { active_used: [], active_unmatched: [], expired: [], invalid: [] }
      }
    });
    assert.ok(fs.existsSync(written.findingsJsonPath));

    const overCli = spawnSync(
      process.execPath,
      [CLI_PATH, "waive", projDir, "--finding", "1", "--reason", "Wait", "--approved-by", "Owner", "--days", "60", "--date", "2026-11-28", "--yes", "--json"],
      { encoding: "utf8", windowsHide: true }
    );
    assert.equal(overCli.status, 1);

    const okCli = spawnSync(
      process.execPath,
      [CLI_PATH, "waive", projDir, "--finding", "1", "--reason", "Scheduled patch", "--approved-by", "Owner", "--days", "10", "--date", "2026-11-28", "--yes", "--json"],
      { encoding: "utf8", windowsHide: true }
    );
    assert.equal(okCli.status, 0, okCli.stderr);
    const loaded = loadExceptions(projDir, { today: "2026-11-28" });
    assert.equal(loaded.active.length, 1);
    assert.equal(loaded.active[0].finding_id, "AISG-OPENGREP-001");
    assert.equal(loaded.active[0].expires_at, "2026-12-08");
  } finally {
    if (prevEnv === undefined) delete process.env.AISG_REPORTS_DIR;
    else process.env.AISG_REPORTS_DIR = prevEnv;
    fs.rmSync(projDir, { recursive: true, force: true });
    fs.rmSync(reportsDir, { recursive: true, force: true });
  }
});
