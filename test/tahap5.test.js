import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { handleRpcMessage } from "../src/mcp/server.js";
import { findPotentialUnredactedSecrets } from "../src/normalizer/redact.js";
import { readProjectHistory } from "../src/reporter/report.js";
import { initGithubActionsWorkflow, installPluginToAntigravity } from "../src/setup/install-plugin.js";
import { PINNED_TOOL_RELEASES, verifyBufferSha256 } from "../src/setup/pinned-releases.js";
import { installOpengrepWindows } from "../src/setup/tools.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(PROJECT_ROOT, "src", "cli.js");

function makeTempDir(prefix = "aisg-t5-") {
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

test("GitHub Actions workflow template uses pinned CLI releases with SHA-256 verification and enforces merge gate", async () => {
  const wfPath = path.join(PROJECT_ROOT, "templates", "github-actions", "aisg-gate.yml");
  assert.equal(fs.existsSync(wfPath), true);
  const yml = fs.readFileSync(wfPath, "utf8");

  assert.ok(yml.includes("pull_request:"));
  assert.ok(yml.includes("opengrep"));
  assert.ok(yml.includes("gitleaks"));
  assert.ok(yml.includes("trivy"));
  assert.ok(yml.includes("--github-summary"));
  assert.ok(yml.includes("actions/upload-artifact@v4"));
  assert.ok(yml.includes("sha256sum -c -"));
  assert.ok(!yml.includes("releases/latest"));
  assert.ok(!yml.includes("gitleaks-action"));
  assert.ok(!yml.includes("opengrep-rules"));

  for (const spec of [
    PINNED_TOOL_RELEASES.opengrep.linux_x64,
    PINNED_TOOL_RELEASES.gitleaks.linux_x64,
    PINNED_TOOL_RELEASES.trivy.linux_x64
  ]) {
    assert.ok(yml.includes(spec.url), `Workflow should pin URL for ${spec.assetName}`);
    assert.ok(yml.includes(spec.sha256), `Workflow should pin SHA-256 for ${spec.assetName}`);
  }

  const goodBuf = Buffer.from("clean-binary-bytes");
  const expectedGood = verifyBufferSha256(goodBuf, "").actual;
  assert.equal(verifyBufferSha256(goodBuf, expectedGood).ok, true);
  assert.equal(verifyBufferSha256(Buffer.from("tampered-bytes"), expectedGood).ok, false);

  const fakeHome = makeTempDir("aisg-og-sha-");
  try {
    const badInstall = await installOpengrepWindows(fakeHome, {
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        arrayBuffer: async () => Buffer.from("tampered-archive-payload")
      })
    });
    assert.equal(badInstall.ok, false);
    assert.ok(badInstall.message.includes("SHA-256 verification failed"));
    assert.equal(fs.existsSync(path.join(fakeHome, ".opengrep")), false);
  } finally {
    fs.rmSync(fakeHome, { recursive: true, force: true });
  }
});

test("GitHub Actions simulation blocks vulnerable PR, writes redacted step summary, opens on fix, and logs history", async () => {
  const repoDir = makeTempDir("aisg-ci-repo-");
  const reportsDir = makeTempDir("aisg-ci-rep-");
  const summaryFile = path.join(makeTempDir("aisg-ci-sum-"), "step_summary.md");
  const prevReports = process.env.AISG_REPORTS_DIR;
  process.env.AISG_REPORTS_DIR = reportsDir;

  const dummySecret = "sk_live_ciuji_" + "1234567890abcdef";
  try {
    fs.mkdirSync(path.join(repoDir, "src"), { recursive: true });
    fs.writeFileSync(path.join(repoDir, "package.json"), JSON.stringify({ name: "sample-ci-repo", version: "1.0.0" }));
    const cfgFile = path.join(repoDir, "src", "config.js");
    const routeFile = path.join(repoDir, "src", "orders.js");
    fs.writeFileSync(cfgFile, `export const PAY_KEY = "${dummySecret}";\n`);
    fs.writeFileSync(routeFile, "export function getOrder(db, req) {\n  return db.query(`SELECT * FROM orders WHERE id = '${req.params.id}'`);\n}\n");

    // 1. Vulnerable PR fails CI (exit 2) and writes redacted summary to GITHUB_STEP_SUMMARY.
    const ciFail = await runCliAsync(
      ["scan", repoDir, "--skip-osv", "--github-summary", "--json"],
      { AISG_REPORTS_DIR: reportsDir, GITHUB_STEP_SUMMARY: summaryFile }
    );
    assert.equal(ciFail.status, 2);
    const failJson = JSON.parse(ciFail.stdout);
    assert.equal(failJson.gate_status, "BLOCKED");

    const summaryAfterFail = fs.readFileSync(summaryFile, "utf8");
    assert.ok(summaryAfterFail.includes("## Block 1: Status Summary"));
    assert.ok(summaryAfterFail.includes("BLOCKED"));
    assert.ok(!summaryAfterFail.includes(dummySecret));
    assert.equal(findPotentialUnredactedSecrets(summaryAfterFail).length, 0);

    // 2. Clean up vulnerabilities, retest via verify-fix -> CI passes (exit 0) and records history.
    fs.writeFileSync(cfgFile, "export const PAY_KEY = process.env.PAY_KEY || '';\n");
    fs.writeFileSync(routeFile, "export function getOrder(db, req) {\n  return db.query('SELECT * FROM orders WHERE id = $1', [req.params.id]);\n}\n");

    const ciPass = await runCliAsync(
      ["verify-fix", repoDir, "--skip-osv", "--github-summary", "--json"],
      { AISG_REPORTS_DIR: reportsDir, GITHUB_STEP_SUMMARY: summaryFile }
    );
    assert.equal(ciPass.status, 0);
    const passJson = JSON.parse(ciPass.stdout);
    assert.equal(passJson.gate_status, "PASSED");
    assert.ok(passJson.verified_fixed.length >= 2);

    const history = readProjectHistory(repoDir);
    assert.equal(history.entries.length, 2);
    assert.equal(history.entries[0].gate_status, "BLOCKED");
    assert.equal(history.entries[1].gate_status, "PASSED");
    assert.equal(history.entries[1].source, "verify-fix");

    const histCli = await runCliAsync(["history", repoDir, "--json"], { AISG_REPORTS_DIR: reportsDir });
    assert.equal(histCli.status, 0);
    const histParsed = JSON.parse(histCli.stdout);
    assert.equal(histParsed.entries.length, 2);

    const mcpHist = await handleRpcMessage({
      jsonrpc: "2.0",
      id: 20,
      method: "tools/call",
      params: { name: "aisg_history", arguments: { targetDir: repoDir } }
    });
    const mcpHistData = JSON.parse(mcpHist.result.content[0].text);
    assert.equal(mcpHistData.entries.length, 2);
  } finally {
    if (prevReports === undefined) delete process.env.AISG_REPORTS_DIR;
    else process.env.AISG_REPORTS_DIR = prevReports;
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(reportsDir, { recursive: true, force: true });
    fs.rmSync(path.dirname(summaryFile), { recursive: true, force: true });
  }
});

test("installPluginToAntigravity and initGithubActionsWorkflow require approval and copy clean bundles", async () => {
  const fakeHome = makeTempDir("aisg-plug-home-");
  const targetRepo = makeTempDir("aisg-init-ci-");
  try {
    // 1. Refuse install-plugin without consent.
    const declinedPlugin = await installPluginToAntigravity({
      homeDir: fakeHome,
      confirmFn: async () => false
    });
    assert.equal(declinedPlugin.ok, false);
    assert.equal(declinedPlugin.declined, true);

    // 2. Approved install-plugin copies full bundle cleanly.
    const installedPlugin = await installPluginToAntigravity({
      homeDir: fakeHome,
      yes: true
    });
    assert.equal(installedPlugin.ok, true);
    assert.ok(fs.existsSync(path.join(installedPlugin.targetDir, "plugin.json")));
    assert.ok(fs.existsSync(path.join(installedPlugin.targetDir, "assets", "logo.svg")));
    assert.ok(fs.existsSync(path.join(installedPlugin.targetDir, "mcp_config.json")));
    assert.ok(fs.existsSync(path.join(installedPlugin.targetDir, "LICENSE")));
    assert.ok(fs.existsSync(path.join(installedPlugin.targetDir, "src", "cli.js")));

    // 3. initGithubActionsWorkflow copies workflow and blocks overwrite without force.
    const ciDry = await initGithubActionsWorkflow({ targetDir: targetRepo, dryRun: true });
    assert.equal(ciDry.dryRun, true);

    const ciOk = await initGithubActionsWorkflow({ targetDir: targetRepo, yes: true });
    assert.equal(ciOk.ok, true);
    assert.ok(fs.existsSync(path.join(targetRepo, ".github", "workflows", "aisg-gate.yml")));

    const ciSkip = await initGithubActionsWorkflow({ targetDir: targetRepo, yes: true });
    assert.equal(ciSkip.ok, false);
    assert.equal(ciSkip.alreadyExists, true);
  } finally {
    fs.rmSync(fakeHome, { recursive: true, force: true });
    fs.rmSync(targetRepo, { recursive: true, force: true });
  }
});

test("release documentation, license, and templates are clean of leaked secrets and consistent at v1.1.0", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PROJECT_ROOT, "package.json"), "utf8"));
  const plug = JSON.parse(fs.readFileSync(path.join(PROJECT_ROOT, "plugin.json"), "utf8"));
  assert.equal(pkg.version, "1.1.0");
  assert.equal(plug.version, "1.1.0");
  assert.equal(plug.logo, "assets/logo.svg");

  const docFiles = [
    path.join(PROJECT_ROOT, "LICENSE"),
    path.join(PROJECT_ROOT, "README.md"),
    path.join(PROJECT_ROOT, "docs", "BEGINNER-GUIDE.md"),
    path.join(PROJECT_ROOT, "templates", "gitignore", ".aisg.gitignore.example"),
    path.join(PROJECT_ROOT, "templates", "exceptions", ".aisg-live.example.json")
  ];

  for (const f of docFiles) {
    assert.equal(fs.existsSync(f), true, `Required release file missing: ${f}`);
    const txt = fs.readFileSync(f, "utf8");
    assert.equal(findPotentialUnredactedSecrets(txt).length, 0);
    assert.equal(txt.includes("\u2014"), false);
    assert.equal(/[\p{Extended_Pictographic}]/u.test(txt), false);
  }
});
