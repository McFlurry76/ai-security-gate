import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { startTokoUjiServer } from "../fixtures/toko-uji/src/server.js";
import { toDockerTargetUrl, validateLiveTarget } from "../src/dast/target-guard.js";
import { evaluateGate } from "../src/gate/evaluate.js";
import { normalizeAllFindings } from "../src/normalizer/normalize.js";
import { runSastScanner } from "../src/scanners/opengrep.js";
import { runOsvScanner } from "../src/scanners/osv.js";
import { runZapScanner } from "../src/scanners/zap.js";
import { checkTools } from "../src/setup/tools.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(PROJECT_ROOT, "src", "cli.js");
const MCP_SERVER_PATH = path.join(PROJECT_ROOT, "src", "mcp", "server.js");
const FIXTURE_DIR = path.join(PROJECT_ROOT, "fixtures", "toko-uji");

function makeTempDir(prefix = "aisg-t3-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runCliAsync(args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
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

function startMockZapServer(targetUrl) {
  const recordedCalls = [];
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    recordedCalls.push({
      pathname: reqUrl.pathname,
      search: Object.fromEntries(reqUrl.searchParams.entries())
    });

    res.setHeader("Content-Type", "application/json");
    if (reqUrl.pathname === "/JSON/core/view/version/") {
      res.end(JSON.stringify({ version: "2.15.0" }));
      return;
    }
    if (reqUrl.pathname === "/JSON/replacer/action/addRule/") {
      res.end(JSON.stringify({ Result: "OK" }));
      return;
    }
    if (reqUrl.pathname === "/JSON/spider/action/scan/") {
      res.end(JSON.stringify({ scan: "1" }));
      return;
    }
    if (reqUrl.pathname === "/JSON/spider/view/status/") {
      res.end(JSON.stringify({ status: "100" }));
      return;
    }
    if (reqUrl.pathname === "/JSON/pscan/view/recordsToScan/") {
      res.end(JSON.stringify({ recordsToScan: "0" }));
      return;
    }
    if (reqUrl.pathname === "/JSON/ascan/action/scan/") {
      res.end(JSON.stringify({ scan: "2" }));
      return;
    }
    if (reqUrl.pathname === "/JSON/ascan/view/status/") {
      res.end(JSON.stringify({ status: "100" }));
      return;
    }
    if (reqUrl.pathname === "/JSON/core/view/alerts/") {
      res.end(
        JSON.stringify({
          alerts: [
            {
              pluginId: "10098",
              name: "Cross-Domain Misconfiguration",
              riskcode: "3",
              description: "<p>Server allows arbitrary request origins with credentials enabled.</p>",
              solution: "<p>Restrict Access-Control-Allow-Origin to trusted domains only.</p>",
              cweid: "942",
              url: `${targetUrl}/api/orders/101`,
              param: "Origin"
            },
            {
              pluginId: "10020",
              name: "Missing Anti-clickjacking Header",
              riskcode: "2",
              description: "X-Frame-Options or CSP frame-ancestors header is missing.",
              solution: "Add Content-Security-Policy frame-ancestors 'none'.",
              cweid: "1021",
              url: `${targetUrl}/`,
              param: ""
            }
          ]
        })
      );
      return;
    }

    res.statusCode = 404;
    res.end(JSON.stringify({ error: "Not mocked" }));
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        recordedCalls,
        close: () => new Promise((r) => server.close(() => r()))
      });
    });
  });
}

test("target guard blocks public domains/IPs and requires explicit confirmation for registered staging", () => {
  const dir = makeTempDir("aisg-guard-");
  try {
    assert.equal(validateLiveTarget("https://example.com").allowed, false);
    assert.equal(validateLiveTarget("https://8.8.8.8/api").allowed, false);
    assert.equal(validateLiveTarget("http://user:pass@localhost:3000").allowed, false);
    assert.equal(validateLiveTarget("ftp://127.0.0.1:3000").allowed, false);

    assert.equal(validateLiveTarget("http://127.0.0.1:3000").allowed, true);
    assert.equal(validateLiveTarget("http://localhost:8080/health").allowed, true);
    assert.equal(validateLiveTarget("http://[::1]:3000").allowed, true);
    assert.equal(toDockerTargetUrl("http://127.0.0.1:3000/api"), "http://host.docker.internal:3000/api");

    fs.writeFileSync(
      path.join(dir, ".aisg-live.json"),
      JSON.stringify({
        approved_by: "Test Owner",
        staging_hosts: ["staging.toko-uji.internal"]
      })
    );

    const noConfirm = validateLiveTarget("https://staging.toko-uji.internal", { targetDir: dir, confirmStaging: false });
    assert.equal(noConfirm.allowed, false);

    const withConfirm = validateLiveTarget("https://staging.toko-uji.internal", { targetDir: dir, confirmStaging: true });
    assert.equal(withConfirm.allowed, true);
    assert.equal(withConfirm.targetType, "registered_staging");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("runZapScanner blocks public URLs immediately and runs dual quick/full modes against local fixture", async () => {
  const tmp = makeTempDir("aisg-zap-");
  const server = await startTokoUjiServer();
  const mockZap = await startMockZapServer(server.url);

  try {
    // Public URL hard-blocked before any scan.
    const blockedRes = await runZapScanner({
      targetUrl: "https://example.com",
      zapApiUrl: mockZap.url,
      tempDir: tmp
    });
    assert.equal(blockedRes.status, "blocked_by_guardrail");
    assert.equal(mockZap.recordedCalls.length, 0);

    // Quick mode: spider + pscan, no ascan, no replacer auth rule.
    const quickRes = await runZapScanner({
      targetUrl: server.url,
      mode: "quick",
      zapApiUrl: mockZap.url,
      tempDir: tmp
    });
    assert.equal(quickRes.status, "passed");
    assert.equal(quickRes.rawAlerts.length, 2);
    assert.ok(mockZap.recordedCalls.some((c) => c.pathname === "/JSON/spider/action/scan/"));
    assert.ok(!mockZap.recordedCalls.some((c) => c.pathname === "/JSON/ascan/action/scan/"));
    assert.ok(!mockZap.recordedCalls.some((c) => c.pathname === "/JSON/replacer/action/addRule/"));

    mockZap.recordedCalls.length = 0;

    // CLI scan-live full mode with test auth header and output report.
    const outDir = path.join(tmp, "out-live");
    const cliRun = await runCliAsync([
      "scan-live",
      server.url,
      "--target",
      FIXTURE_DIR,
      "--mode",
      "full",
      "--auth-header",
      "Authorization: Bearer test-stage3-token",
      "--zap-api",
      mockZap.url,
      "--out",
      outDir,
      "--json"
    ]);
    assert.equal(cliRun.status, 2);
    const parsed = JSON.parse(cliRun.stdout);
    assert.equal(parsed.gate_status, "BLOCKED");
    assert.equal(parsed.tools_status.zap, "passed");
    assert.ok(mockZap.recordedCalls.some((c) => c.pathname === "/JSON/ascan/action/scan/"));
    const authCall = mockZap.recordedCalls.find((c) => c.pathname === "/JSON/replacer/action/addRule/");
    assert.ok(authCall);
    assert.equal(authCall.search.matchString, "Authorization");
    assert.equal(authCall.search.replacement, "Bearer test-stage3-token");

    const findingsJson = JSON.parse(fs.readFileSync(parsed.findings_json, "utf8"));
    assert.ok(findingsJson.findings.some((f) => f.finding_id.startsWith("AISG-ZAP-")));
    const md = fs.readFileSync(parsed.report_md, "utf8");
    assert.ok(md.includes("## Block 1: Status Summary"));
    assert.ok(md.includes("## Block 2: Must Fix (Confirmed Findings)"));
    assert.ok(md.includes("## Block 3: Needs Review (Unconfirmed)"));
    assert.ok(md.includes("## Block 4: Exceptions and Audit History"));
    assert.ok(!md.includes("<p>"));
  } finally {
    await mockZap.close();
    await server.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("OSV-Scanner stays optional when missing or offline, works across Windows drives, excludes ignored dirs, and deduplicates with Trivy", async () => {
  const tmp = makeTempDir("aisg-osv-");
  const fakeIgnoredRepo = makeTempDir("aisg-osv-ignore-");
  try {
    const missingRes = await runOsvScanner({
      binaryPath: null,
      targetDir: FIXTURE_DIR,
      tempDir: tmp
    });
    assert.equal(missingRes.status, "not_installed");

    const gateMissing = evaluateGate({
      targetDir: tmp,
      findings: [],
      toolsStatus: {
        opengrep: "passed",
        gitleaks: "passed",
        trivy: "passed",
        "osv-scanner": "not_installed"
      }
    });
    assert.equal(gateMissing.gate_status, "PASSED");

    const gateOffline = evaluateGate({
      targetDir: tmp,
      findings: [],
      toolsStatus: {
        opengrep: "passed",
        gitleaks: "passed",
        trivy: "passed",
        "osv-scanner": "skipped_offline"
      }
    });
    assert.equal(gateOffline.gate_status, "PASSED");

    const toolCheck = checkTools({ optionalToolIds: ["osv-scanner"], skipVersionProbe: true });
    if (toolCheck.optionalTools?.["osv-scanner"]?.installed) {
      const osvBin = toolCheck.optionalTools["osv-scanner"].path;

      // Cross-drive/temp-cwd scan of FIXTURE_DIR must never fail with exit 127 path error.
      const realFixtureScan = await runOsvScanner({
        binaryPath: osvBin,
        targetDir: FIXTURE_DIR,
        tempDir: tmp
      });
      assert.ok(
        realFixtureScan.status === "passed" || realFixtureScan.status === "skipped_offline",
        `Unexpected OSV-Scanner status: ${realFixtureScan.status} (${realFixtureScan.error || ""})`
      );
      if (realFixtureScan.status === "passed") {
        assert.ok(realFixtureScan.rawResults.length >= 1);
      }

      // Files inside ignored directories like node_modules must be excluded cleanly without path errors.
      fs.mkdirSync(path.join(fakeIgnoredRepo, "node_modules", "ignored-pkg"), { recursive: true });
      fs.writeFileSync(
        path.join(fakeIgnoredRepo, "node_modules", "ignored-pkg", "package-lock.json"),
        JSON.stringify({
          name: "ignored-pkg",
          version: "1.0.0",
          lockfileVersion: 3,
          packages: {
            "": { name: "ignored-pkg", version: "1.0.0" },
            "node_modules/lodash": { version: "4.17.15" }
          }
        })
      );
      const ignoreTemp = makeTempDir("aisg-osv-ig-out-");
      try {
        const ignoreRes = await runOsvScanner({
          binaryPath: osvBin,
          targetDir: fakeIgnoredRepo,
          tempDir: ignoreTemp
        });
        assert.equal(ignoreRes.status, "passed");
        assert.equal(ignoreRes.rawResults.length, 0);
      } finally {
        fs.rmSync(ignoreTemp, { recursive: true, force: true });
      }
    }

    const trivyMock = {
      rawResults: [
        {
          Target: "package-lock.json",
          Vulnerabilities: [
            {
              PkgName: "minimist",
              InstalledVersion: "1.2.5",
              FixedVersion: "1.2.6",
              VulnerabilityID: "CVE-2021-44906",
              Severity: "CRITICAL",
              Title: "Prototype pollution in minimist"
            }
          ]
        }
      ]
    };

    const osvMock = {
      rawResults: [
        {
          source: { path: path.join(FIXTURE_DIR, "package-lock.json") },
          packages: [
            {
              package: { name: "minimist", version: "1.2.5" },
              vulnerabilities: [
                {
                  id: "GHSA-xvch-5gv4-984h",
                  aliases: ["CVE-2021-44906"],
                  database_specific: { severity: "CRITICAL" },
                  affected: [{ ranges: [{ events: [{ fixed: "1.2.6" }] }] }]
                },
                {
                  id: "GHSA-osv-extra-0001",
                  aliases: [],
                  database_specific: { severity: "HIGH" },
                  summary: "Additional finding from OSV only"
                }
              ]
            }
          ]
        }
      ]
    };

    const normalized = normalizeAllFindings({
      targetDir: FIXTURE_DIR,
      trivyResult: trivyMock,
      osvResult: osvMock
    });

    const mergedMinimist = normalized.find((f) => f.reference_ids.includes("CVE-2021-44906"));
    assert.ok(mergedMinimist);
    assert.deepEqual(mergedMinimist.source_tools, ["trivy", "osv-scanner"]);
    assert.ok(mergedMinimist.reference_ids.includes("GHSA-xvch-5gv4-984h"));

    const osvOnly = normalized.find((f) => f.reference_ids.includes("GHSA-osv-extra-0001"));
    assert.ok(osvOnly);
    assert.ok(osvOnly.finding_id.startsWith("AISG-OSV-"));
    assert.deepEqual(osvOnly.source_tools, ["osv-scanner"]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(fakeIgnoredRepo, { recursive: true, force: true });
  }
});

test("advanced-tahap3.yaml detects webhook, race condition, public env leak, sessionStorage, and cookie flags", async () => {
  const toolCheck = checkTools();
  assert.equal(toolCheck.complete, true);

  const tmp = makeTempDir("aisg-adv-rules-");
  const scanOut = makeTempDir("aisg-adv-out-");
  try {
    fs.writeFileSync(
      path.join(tmp, ".env.local"),
      "NEXT_PUBLIC_STRIPE_WEBHOOK_SECRET=" + "whsec_example_dummy_value_for_test_123456\n"
    );
    fs.writeFileSync(
      path.join(tmp, "app.js"),
      `
function setupRoutes(app, db) {
  app.post("/api/webhook/pay", async (req, res) => {
    if (req.body.payment_status === "paid") {
      await db.markPaid(req.body.orderId);
    }
    res.json({ ok: true });
  });

  app.post("/api/wallet/spend", async (req, res) => {
    const wallet = await db.getWallet(req.userId);
    if (wallet.balance >= req.body.amount) {
      await db.createOrder(req.userId, req.body.amount);
      wallet.balance -= req.body.amount;
    }
    res.cookie("session", "abc", { httpOnly: true, secure: false });
    res.json({ ok: true });
  });
}

function saveClientToken(t) {
  sessionStorage.setItem("accessToken", t);
}
`
    );

    const res = await runSastScanner({
      binaryPath: toolCheck.tools.opengrep.path,
      engine: "opengrep",
      targetDir: tmp,
      tempDir: scanOut,
      rulesDir: path.join(PROJECT_ROOT, "rules")
    });
    assert.equal(res.status, "passed");

    const hitIds = new Set(res.rawFindings.map((r) => String(r.check_id).split(".").pop()));
    for (const expectedId of [
      "aisg-js-webhook-unverified-status",
      "aisg-js-sessionstorage-token",
      "aisg-js-cookie-insecure-flags",
      "aisg-frontend-public-env-secret",
      "aisg-js-race-condition-balance-check"
    ]) {
      assert.ok(hitIds.has(expectedId), `Expected rule ${expectedId} to trigger`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(scanOut, { recursive: true, force: true });
  }
});

test("MCP stdio server serves initialize, tools/list, and guarded tool calls cleanly", async () => {
  const reportsDir = makeTempDir("aisg-mcp-reports-");
  const child = spawn(process.execPath, [MCP_SERVER_PATH], {
    env: { ...process.env, AISG_REPORTS_DIR: reportsDir },
    stdio: ["pipe", "pipe", "pipe"],
    windowsHide: true
  });

  const responses = new Map();
  let stdoutBuf = "";
  let stderrBuf = "";
  const waiters = new Map();

  child.stdout.on("data", (chunk) => {
    stdoutBuf += chunk.toString("utf8");
    let nlIdx;
    while ((nlIdx = stdoutBuf.indexOf("\n")) !== -1) {
      const line = stdoutBuf.slice(0, nlIdx).trim();
      stdoutBuf = stdoutBuf.slice(nlIdx + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined && msg.id !== null) {
        responses.set(msg.id, msg);
        const resolve = waiters.get(msg.id);
        if (resolve) {
          waiters.delete(msg.id);
          resolve(msg);
        }
      }
    }
  });

  child.stderr.on("data", (chunk) => {
    stderrBuf += chunk.toString("utf8");
  });

  function sendRpc(obj) {
    child.stdin.write(`${JSON.stringify(obj)}\n`);
    if (obj.id === undefined) return null;
    if (responses.has(obj.id)) return Promise.resolve(responses.get(obj.id));
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`Timeout waiting for MCP response id=${obj.id}`)), 30_000);
      waiters.set(obj.id, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
    });
  }

  try {
    const initRes = await sendRpc({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2024-11-05", clientInfo: { name: "test", version: "1.0" }, capabilities: {} }
    });
    assert.equal(initRes.result.serverInfo.name, "aisg");

    sendRpc({ jsonrpc: "2.0", method: "notifications/initialized" });

    const listRes = await sendRpc({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    const names = listRes.result.tools.map((t) => t.name);
    assert.deepEqual(names, [
      "aisg_check_tools",
      "aisg_scan",
      "aisg_scan_live",
      "aisg_check_gate",
      "aisg_read_report",
      "aisg_fix_plan",
      "aisg_verify_fix",
      "aisg_history"
    ]);

    const toolsRes = await sendRpc({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "aisg_check_tools", arguments: {} }
    });
    const toolsData = JSON.parse(toolsRes.result.content[0].text);
    assert.equal(toolsData.complete, true);
    assert.ok(toolsData.optionalTools?.["osv-scanner"]);

    const guardRes = await sendRpc({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "aisg_scan_live", arguments: { targetUrl: "https://example.com" } }
    });
    const guardData = JSON.parse(guardRes.result.content[0].text);
    assert.equal(guardData.blocked_by_guardrail, true);
    assert.equal(guardData.gate_status, "BLOCKED");

    const scanRes = await sendRpc({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "aisg_scan", arguments: { targetDir: FIXTURE_DIR } }
    });
    const scanData = JSON.parse(scanRes.result.content[0].text);
    assert.equal(scanData.gate_status, "BLOCKED");

    const gateRes = await sendRpc({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "aisg_check_gate", arguments: { targetDir: FIXTURE_DIR } }
    });
    const gateData = JSON.parse(gateRes.result.content[0].text);
    assert.equal(gateData.gate_status, "BLOCKED");

    const readRes = await sendRpc({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: { name: "aisg_read_report", arguments: { targetDir: FIXTURE_DIR } }
    });
    const readData = JSON.parse(readRes.result.content[0].text);
    assert.ok(readData.report_markdown.includes("## Block 1: Status Summary"));
    const rawFixtureSecret = "sk_live_tokouji_" + "1234567890abcdef1234";
    assert.ok(!readData.report_markdown.includes(rawFixtureSecret));
    assert.equal(stderrBuf.trim(), "");
  } finally {
    child.stdin.end();
    await new Promise((resolve) => child.once("close", resolve));
    fs.rmSync(reportsDir, { recursive: true, force: true });
  }
});
