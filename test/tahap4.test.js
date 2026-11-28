import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { applyApprovedEdits, evaluateFixPermission } from "../src/remediation/policy.js";
import { buildFixPlan, renderFixPreviewMarkdown, writeFixPlanArtifacts } from "../src/remediation/preview.js";
import { runAntiRegressionChecks } from "../src/remediation/regression.js";
import { verifyFixesAndRetest } from "../src/remediation/retest.js";
import { handleRpcMessage } from "../src/mcp/server.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(PROJECT_ROOT, "src", "cli.js");
const FIXTURE_DIR = path.join(PROJECT_ROOT, "fixtures", "toko-uji");

function makeTempDir(prefix = "aisg-t4-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runCliAsync(args, envOverrides = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      env: { ...process.env, ...envOverrides },
      encoding: "utf8",
      windowsHide: true
    });
    let stdout = "";
    let stderr = "";
    child.stdout?.on("data", (c) => { stdout += c.toString("utf8"); });
    child.stderr?.on("data", (c) => { stderr += c.toString("utf8"); });
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

test("3-mode remediation policy blocks strict and balanced sensitive edits until approved and forbids protected files", () => {
  const workDir = makeTempDir("aisg-policy-");
  try {
    fs.mkdirSync(path.join(workDir, "src", "routes"), { recursive: true });
    fs.mkdirSync(path.join(workDir, "src", "views"), { recursive: true });
    const ordersPath = path.join(workDir, "src", "routes", "orders.js");
    const bannerPath = path.join(workDir, "src", "views", "banner.js");
    const excPath = path.join(workDir, ".aisg-exceptions.json");

    const origOrders = "const q = `SELECT * FROM orders WHERE id = '${req.params.id}'`;\n";
    const origBanner = "el.innerHTML = '<span>Halo</span>';\n";
    fs.writeFileSync(ordersPath, origOrders);
    fs.writeFileSync(bannerPath, origBanner);
    fs.writeFileSync(excPath, JSON.stringify({ exceptions: [] }));

    const sensitiveFinding = {
      finding_id: "AISG-OPENGREP-001",
      fingerprint: "database:src/routes/orders.js:1:sql",
      category: "database",
      severity: "high",
      verification_status: "confirmed",
      summary: "Query pesanan rentan SQL injection",
      impact: "Data pesanan bisa bocor.",
      remediation: "Gunakan parameter terpisah.",
      location: { file: "src/routes/orders.js", start_line: 1, end_line: 1 }
    };

    const nonSensitiveFinding = {
      finding_id: "AISG-OPENGREP-002",
      fingerprint: "web:src/views/banner.js:1:xss",
      category: "web",
      severity: "medium",
      verification_status: "confirmed",
      summary: "Penggunaan innerHTML pada banner statis",
      impact: "Risiko manipulasi tampilan.",
      remediation: "Gunakan textContent.",
      location: { file: "src/views/banner.js", start_line: 1, end_line: 1 }
    };

    const protectedFinding = {
      finding_id: "AISG-SEC-999",
      category: "backend_api",
      severity: "low",
      verification_status: "confirmed",
      location: { file: ".aisg-exceptions.json", start_line: 1, end_line: 1 }
    };

    // Protected files are forbidden even in auto mode.
    const protAuto = evaluateFixPermission({ mode: "auto", finding: protectedFinding, approved: true });
    assert.equal(protAuto.allowedToEdit, false);
    assert.equal(protAuto.forbidden, true);

    // Strict mode blocks both non-sensitive and sensitive until approved; leaves files untouched.
    const strictPlan = buildFixPlan({
      targetDir: workDir,
      findingsData: [sensitiveFinding, nonSensitiveFinding],
      mode: "strict"
    });
    const strictApplied = applyApprovedEdits({
      targetDir: workDir,
      planItems: strictPlan.items,
      mode: "strict",
      decisions: {},
      edits: [
        { finding_id: "AISG-OPENGREP-002", target: "innerHTML", replacement: "textContent" }
      ]
    });
    assert.equal(strictApplied[0].applied, false);
    assert.equal(strictApplied[0].blocked, true);
    assert.equal(fs.readFileSync(bannerPath, "utf8"), origBanner);

    // Balanced mode blocks sensitive orders.js without approval, allows non-sensitive banner.js.
    const balancedPlan = buildFixPlan({
      targetDir: workDir,
      findingsData: [sensitiveFinding, nonSensitiveFinding],
      mode: "balanced"
    });
    const balancedAttempt = applyApprovedEdits({
      targetDir: workDir,
      planItems: balancedPlan.items,
      mode: "balanced",
      decisions: {},
      edits: [
        { finding_id: "AISG-OPENGREP-001", target: "SELECT *", replacement: "SELECT id" },
        { finding_id: "AISG-OPENGREP-002", target: "el.innerHTML = '<span>Halo</span>';", replacement: "el.textContent = 'Halo';" }
      ]
    });
    assert.equal(balancedAttempt[0].applied, false);
    assert.equal(balancedAttempt[0].blocked, true);
    assert.equal(fs.readFileSync(ordersPath, "utf8"), origOrders);
    assert.equal(balancedAttempt[1].applied, true);
    assert.ok(fs.readFileSync(bannerPath, "utf8").includes("textContent"));

    // Explicit approval unlocks balanced sensitive edit.
    const approvedAttempt = applyApprovedEdits({
      targetDir: workDir,
      planItems: balancedPlan.items,
      mode: "balanced",
      decisions: { "AISG-OPENGREP-001": { status: "approved", decided_by: "Pemilik Proyek" } },
      edits: [
        { finding_id: "AISG-OPENGREP-001", target: origOrders, replacement: "const q = 'SELECT * FROM orders WHERE id = ?';\n" }
      ]
    });
    assert.equal(approvedAttempt[0].applied, true);
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});

test("fix preview writes redacted human plan and tracks approval/rejection decisions", () => {
  const tmp = makeTempDir("aisg-preview-");
  try {
    const rawSecret = "sk_live_dummy_" + "abcdefgh1234567890";
    const plan = buildFixPlan({
      targetDir: FIXTURE_DIR,
      mode: "balanced",
      decisions: {
        "AISG-GITLEAKS-001": { status: "approved", decided_by: "Pemilik", note: "Setuju pindahkan ke env" },
        "AISG-OPENGREP-001": { status: "rejected", decided_by: "Pemilik", note: "Ditunda" }
      },
      findingsData: [
        {
          finding_id: "AISG-GITLEAKS-001",
          fingerprint: "secrets:payment.js:1",
          category: "secrets",
          severity: "critical",
          verification_status: "confirmed",
          summary: `Kunci bocor ${rawSecret}`,
          impact: "Penyalahgunaan pembayaran.",
          remediation: "Pindahkan ke process.env.STRIPE_SECRET_KEY.",
          location: { file: "src/config/payment.js", start_line: 1, end_line: 1 }
        },
        {
          finding_id: "AISG-OPENGREP-001",
          fingerprint: "database:orders.js:4",
          category: "database",
          severity: "high",
          verification_status: "confirmed",
          summary: "SQL injection pada pesanan",
          impact: "Kebocoran seluruh pesanan.",
          remediation: "Pakai parameterized query.",
          location: { file: "src/routes/orders.js", start_line: 4, end_line: 6 }
        }
      ]
    });

    assert.equal(plan.summary.total_open, 2);
    assert.equal(plan.summary.rejected_by_user, 1);

    const written = writeFixPlanArtifacts({ targetDir: FIXTURE_DIR, plan, outDir: tmp });
    const previewMd = renderFixPreviewMarkdown(plan);
    assert.ok(!previewMd.includes(rawSecret));
    assert.ok(previewMd.includes("DITOLAK PENGGUNA"));
    assert.ok(fs.existsSync(written.planJsonPath));
    assert.ok(fs.existsSync(written.planMdPath));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("verifyFixesAndRetest rejects unproven claims and marks verified fixed only after clean real re-scan", async () => {
  const workDir = makeTempDir("aisg-retest-proj-");
  const reportsDir = makeTempDir("aisg-retest-rep-");
  const prevReports = process.env.AISG_REPORTS_DIR;
  process.env.AISG_REPORTS_DIR = reportsDir;

  // Local test endpoint simulating IDOR fixed (returns 403) and still-broken check (returns 200).
  const checkServer = http.createServer((req, res) => {
    if (req.url === "/api/orders/other-user") {
      res.writeHead(403);
      res.end(JSON.stringify({ error: "Dilarang mengakses pesanan orang lain" }));
      return;
    }
    res.writeHead(200);
    res.end(JSON.stringify({ ok: true }));
  });
  await new Promise((resolve) => checkServer.listen(0, "127.0.0.1", resolve));
  const checkUrl = `http://127.0.0.1:${checkServer.address().port}`;

  try {
    fs.mkdirSync(path.join(workDir, "src"), { recursive: true });
    fs.writeFileSync(
      path.join(workDir, "package.json"),
      JSON.stringify({ name: "uji-perbaikan", version: "1.0.0" })
    );
    const ordersFile = path.join(workDir, "src", "orders.js");
    fs.writeFileSync(
      ordersFile,
      "function getOrder(db, req) {\n  return db.query(`SELECT * FROM orders WHERE id = '${req.params.id}'`);\n}\n"
    );

    // 1. Initial CLI scan captures real Opengrep SQLi finding.
    const scan1 = await runCliAsync(["scan", workDir, "--skip-osv", "--json"]);
    assert.equal(scan1.status, 2);
    const parsedScan1 = JSON.parse(scan1.stdout);
    const scan1Json = JSON.parse(fs.readFileSync(parsedScan1.findings_json, "utf8"));
    const sqliFinding = scan1Json.findings.find((f) => f.source_tools.includes("opengrep"));
    assert.ok(sqliFinding);

    // Add a fake pre-claimed AI finding without endpoint proof (Guardrail 6 test).
    const fakePreClaimedFindings = [
      ...scan1Json.findings,
      {
        finding_id: "AISG-AI-001",
        fingerprint: "ai:ecommerce:idor:src/orders.js:1",
        title: "Celah IDOR pesanan",
        category: "ecommerce",
        severity: "critical",
        verification_status: "confirmed",
        source_tools: ["ai_hunter", "ai_verifier"],
        location: { file: "src/orders.js", start_line: 1, end_line: 1 },
        summary: "Belum cek kepemilikan akun.",
        impact: "Data pesanan terbuka.",
        redacted_evidence: "orders.js:1",
        remediation: "Cek userId pemilik.",
        retest_status: "fixed_verified",
        retest_evidence: "Klaim sepihak tanpa bukti tes ulang."
      }
    ];

    // 2. Retest BEFORE fixing code + no endpoint proof -> still BLOCKED, fake fixed_verified rejected.
    const failedRetest = await verifyFixesAndRetest({
      targetDir: workDir,
      previousFindingsData: { findings: fakePreClaimedFindings },
      skipOsv: true
    });
    assert.equal(failedRetest.gate_status, "BLOCKED");
    const rejectedAiClaim = failedRetest.unproven_or_remaining.find((f) => f.finding_id === "AISG-AI-001");
    assert.ok(rejectedAiClaim);
    assert.equal(rejectedAiClaim.retest_status, "pending");

    // 3. Apply fix to orders.js cleanly and run verifyFixesAndRetest with real endpoint check.
    fs.writeFileSync(
      ordersFile,
      "function getOrder(db, req) {\n  return db.query('SELECT * FROM orders WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]);\n}\n"
    );

    const passedRetest = await verifyFixesAndRetest({
      targetDir: workDir,
      previousFindingsData: { findings: fakePreClaimedFindings },
      skipOsv: true,
      changedFiles: ["src/orders.js"],
      endpointChecks: [
        {
          finding_id: "AISG-AI-001",
          url: `${checkUrl}/api/orders/other-user`,
          expectedStatus: 403
        }
      ],
      remediationDecisions: {
        [sqliFinding.finding_id]: { status: "approved" }
      }
    });

    assert.equal(passedRetest.gate_status, "PASSED");
    assert.equal(passedRetest.verified_fixed.length, 2);
    assert.equal(passedRetest.anti_regression.ok, true);
    const md = fs.readFileSync(passedRetest.report_md, "utf8");
    assert.ok(md.includes("Temuan Terbukti Sudah Selesai (Terverifikasi Tes Ulang)"));
    assert.ok(md.includes("Catatan Perbaikan, Tes Ulang, dan Anti-Regresi"));
  } finally {
    await new Promise((resolve) => checkServer.close(resolve));
    if (prevReports === undefined) delete process.env.AISG_REPORTS_DIR;
    else process.env.AISG_REPORTS_DIR = prevReports;
    fs.rmSync(workDir, { recursive: true, force: true });
    fs.rmSync(reportsDir, { recursive: true, force: true });
  }
});

test("anti-regression blocks new Critical/High findings and broken JS syntax without executing target code", async () => {
  const workDir = makeTempDir("aisg-antireg-");
  try {
    fs.mkdirSync(path.join(workDir, "src"), { recursive: true });
    const badFile = path.join(workDir, "src", "broken.js");
    fs.writeFileSync(badFile, "function brokenFunc( { return 123; }\n");

    const regCheck = await runAntiRegressionChecks({
      targetDir: workDir,
      changedFiles: ["src/broken.js"],
      previousFindings: [
        { fingerprint: "old:fp:1", location: { file: "src/old.js" } }
      ],
      freshFindings: [
        {
          finding_id: "AISG-OPENGREP-099",
          fingerprint: "new:fp:eval",
          severity: "high",
          verification_status: "confirmed",
          location: { file: "src/broken.js" }
        }
      ]
    });

    assert.equal(regCheck.ok, false);
    assert.equal(regCheck.syntax_check.ok, false);
    assert.equal(regCheck.syntax_check.errors.length, 1);
    assert.equal(regCheck.security_regression.ok, false);
    assert.equal(regCheck.security_regression.blocking_new_count, 1);
    assert.equal(regCheck.functional_test.executed, false);
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});

test("CLI fix-plan / verify-fix and MCP aisg_fix_plan / aisg_verify_fix work cleanly", async () => {
  const workDir = makeTempDir("aisg-t4-cli-");
  const reportsDir = makeTempDir("aisg-t4-clirep-");
  const prevReports = process.env.AISG_REPORTS_DIR;
  process.env.AISG_REPORTS_DIR = reportsDir;

  try {
    fs.mkdirSync(path.join(workDir, "src"), { recursive: true });
    fs.writeFileSync(path.join(workDir, "package.json"), JSON.stringify({ name: "toko-t4", version: "1.0.0" }));
    const payFile = path.join(workDir, "src", "checkout.js");
    fs.writeFileSync(payFile, "const db = (q) => q;\nfunction run(req) { return db.query(`SELECT * FROM pay WHERE id = '${req.params.id}'`); }\n");

    const scanRes = await runCliAsync(["scan", workDir, "--skip-osv", "--json"], { AISG_REPORTS_DIR: reportsDir });
    assert.equal(scanRes.status, 2);

    const planCli = await runCliAsync(["fix-plan", workDir, "--fix-mode", "strict", "--json"], { AISG_REPORTS_DIR: reportsDir });
    assert.equal(planCli.status, 0);
    const planParsed = JSON.parse(planCli.stdout);
    assert.equal(planParsed.mode, "strict");
    assert.ok(planParsed.summary.waiting_approval >= 1);

    // Fix code and test MCP aisg_fix_plan + aisg_verify_fix directly.
    const mcpPlanRes = await handleRpcMessage({
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "aisg_fix_plan", arguments: { targetDir: workDir, fixMode: "balanced" } }
    });
    const mcpPlanData = JSON.parse(mcpPlanRes.result.content[0].text);
    assert.equal(mcpPlanData.mode, "balanced");

    fs.writeFileSync(payFile, "function run(req) { return db.query('SELECT * FROM pay WHERE id = $1', [req.params.id]); }\n");

    const mcpVerifyRes = await handleRpcMessage({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: {
        name: "aisg_verify_fix",
        arguments: { targetDir: workDir, changedFiles: ["src/checkout.js"] }
      }
    });
    const mcpVerifyData = JSON.parse(mcpVerifyRes.result.content[0].text);
    assert.equal(mcpVerifyData.gate_status, "PASSED");
    assert.equal(mcpVerifyData.anti_regression.ok, true);
  } finally {
    if (prevReports === undefined) delete process.env.AISG_REPORTS_DIR;
    else process.env.AISG_REPORTS_DIR = prevReports;
    fs.rmSync(workDir, { recursive: true, force: true });
    fs.rmSync(reportsDir, { recursive: true, force: true });
  }
});
