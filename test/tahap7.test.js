import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { detectProject, getIgnoredDirsForTarget, isPythonVirtualenvDir } from "../src/detector/detect-project.js";
import { evaluateGate } from "../src/gate/evaluate.js";
import { loadExceptions, MAX_EXCEPTION_DAYS } from "../src/gate/exceptions.js";
import { normalizeAllFindings } from "../src/normalizer/normalize.js";
import { checkTools } from "../src/setup/tools.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");

function makeTempDir(prefix = "aisg-t7-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("anti-bypass rejects long-lived exceptions beyond 30 days and validates template bounds", () => {
  const projDir = makeTempDir("aisg-t7-exc-");
  try {
    fs.writeFileSync(
      path.join(projDir, ".aisg-exceptions.json"),
      JSON.stringify({
        exceptions: [
          {
            finding_id: "AISG-AI-001",
            reason: "Trying to waive forever",
            approved_by: "Someone",
            expires_at: "2099-12-31"
          }
        ]
      })
    );

    const loaded = loadExceptions(projDir, { today: "2026-11-28" });
    assert.equal(MAX_EXCEPTION_DAYS, 30);
    assert.equal(loaded.active.length, 0);
    assert.equal(loaded.invalid.length, 1);
    assert.ok(loaded.invalid[0].reason.includes("30-day limit"));

    const gateRes = evaluateGate({
      targetDir: projDir,
      today: "2026-11-28",
      toolsStatus: { opengrep: "passed", gitleaks: "passed", trivy: "passed" },
      findings: [
        {
          finding_id: "AISG-AI-001",
          fingerprint: "ai:auth:bypass",
          title: "Admin auth bypass",
          category: "backend_api",
          severity: "critical",
          verification_status: "confirmed",
          source_tools: ["ai_hunter", "ai_verifier"],
          location: { file: "src/admin.js", start_line: 10, end_line: 15 },
          retest_status: "pending"
        }
      ]
    });
    assert.equal(gateRes.gate_status, "BLOCKED");
    assert.equal(gateRes.findings[0].retest_status, "pending");

    // Verify shipped example template stays within the 30-day window.
    const tplPath = path.join(PROJECT_ROOT, "templates", "exceptions", ".aisg-exceptions.example.json");
    fs.copyFileSync(tplPath, path.join(projDir, ".aisg-exceptions.json"));
    const tplCheck = loadExceptions(projDir, { today: "2026-11-28" });
    assert.equal(tplCheck.active.length, 1);
    assert.equal(tplCheck.invalid.length, 0);
  } finally {
    fs.rmSync(projDir, { recursive: true, force: true });
  }
});

test("anti-bypass blocks unverified Critical/High AI findings while allowing dismissed or low unverified findings", () => {
  const projDir = makeTempDir("aisg-t7-unver-");
  try {
    const normalized = normalizeAllFindings({
      targetDir: projDir,
      aiFindings: [
        {
          title: "Unverified price tampering flaw",
          category: "ecommerce",
          severity: "high",
          verification_status: "confirmed",
          source_tools: ["ai_hunter"],
          location: { file: "src/checkout.js", start_line: 5, end_line: 9 }
        }
      ]
    });

    // Guardrail 1 downgrades to needs_validation; Guardrail 7 keeps gate BLOCKED.
    assert.equal(normalized[0].verification_status, "needs_validation");
    const blocked = evaluateGate({
      targetDir: projDir,
      findings: normalized,
      toolsStatus: { opengrep: "passed", gitleaks: "passed", trivy: "passed" }
    });
    assert.equal(blocked.gate_status, "BLOCKED");
    assert.ok(blocked.block_reasons.some((r) => r.includes("unverified findings")));

    // Dismissed (rejected) or low-severity unverified findings do not block.
    const passed = evaluateGate({
      targetDir: projDir,
      toolsStatus: { opengrep: "passed", gitleaks: "passed", trivy: "passed" },
      findings: [
        { ...normalized[0], verification_status: "rejected" },
        {
          finding_id: "AISG-AI-002",
          fingerprint: "ai:web:low",
          title: "Low severity note",
          category: "web",
          severity: "low",
          verification_status: "needs_validation",
          source_tools: ["ai_hunter"],
          location: { file: "src/app.js", start_line: 2, end_line: 2 },
          retest_status: "pending"
        }
      ]
    });
    assert.equal(passed.gate_status, "PASSED");
  } finally {
    fs.rmSync(projDir, { recursive: true, force: true });
  }
});

test("anti-bypass scans non-Python env directories, warns on skipped build folders, and still skips real Python virtualenvs", () => {
  const nonPythonDir = makeTempDir("aisg-t7-envsrc-");
  const pythonDir = makeTempDir("aisg-t7-pyvenv-");
  const outReports = makeTempDir("aisg-t7-rep-");
  const prevEnv = process.env.AISG_REPORTS_DIR;
  process.env.AISG_REPORTS_DIR = outReports;

  try {
    // 1. Real Python env/ directory (contains pyvenv.cfg) -> excluded cleanly.
    fs.mkdirSync(path.join(pythonDir, "env"), { recursive: true });
    fs.writeFileSync(path.join(pythonDir, "env", "pyvenv.cfg"), "home = /usr/bin\n");
    assert.equal(isPythonVirtualenvDir(path.join(pythonDir, "env")), true);
    assert.ok(getIgnoredDirsForTarget(pythonDir).includes("env"));

    // 2. Non-Python env/ directory hiding vulnerable code + dist/ folder -> env/ MUST be scanned, dist/ noted in report.
    fs.mkdirSync(path.join(nonPythonDir, "env"), { recursive: true });
    fs.mkdirSync(path.join(nonPythonDir, "dist"), { recursive: true });
    fs.writeFileSync(path.join(nonPythonDir, "package.json"), JSON.stringify({ name: "sneaky-app", version: "1.0.0" }));
    fs.writeFileSync(path.join(nonPythonDir, "dist", "bundle.min.js"), "console.log('dist');\n");
    fs.writeFileSync(
      path.join(nonPythonDir, "env", "secret-route.js"),
      "export function getOrder(db, req) {\n  return db.query(`SELECT * FROM orders WHERE id = '${req.params.id}'`);\n}\n"
    );

    assert.equal(isPythonVirtualenvDir(path.join(nonPythonDir, "env")), false);
    assert.equal(getIgnoredDirsForTarget(nonPythonDir).includes("env"), false);

    const profile = detectProject(nonPythonDir);
    assert.ok(profile.totalSourceFiles >= 1);
    assert.ok(profile.skipped.excludedBuildDirs.includes("dist"));
    assert.ok(profile.notes.some((n) => n.includes("dist")));

    const toolStatus = checkTools();
    if (toolStatus.complete) {
      const cliPath = path.join(PROJECT_ROOT, "src", "cli.js");
      const scanRes = spawnSync(
        process.execPath,
        [cliPath, "scan", nonPythonDir, "--skip-osv", "--json"],
        { encoding: "utf8", windowsHide: true, timeout: 120000 }
      );
      assert.equal(scanRes.status, 2);
      const parsed = JSON.parse(scanRes.stdout);
      assert.equal(parsed.gate_status, "BLOCKED");
      const findingsData = JSON.parse(fs.readFileSync(parsed.findings_json, "utf8"));
      assert.ok(
        findingsData.findings.some((f) => f.location.file.includes("env/secret-route.js")),
        "SQLi hidden inside non-Python env/ directory must be caught"
      );
    }
  } finally {
    if (prevEnv === undefined) delete process.env.AISG_REPORTS_DIR;
    else process.env.AISG_REPORTS_DIR = prevEnv;
    fs.rmSync(nonPythonDir, { recursive: true, force: true });
    fs.rmSync(pythonDir, { recursive: true, force: true });
    fs.rmSync(outReports, { recursive: true, force: true });
  }
});

test("GitHub Actions workflow warns on security control edits and ships CODEOWNERS template", () => {
  const wfPath = path.join(PROJECT_ROOT, "templates", "github-actions", "aisg-gate.yml");
  const coPath = path.join(PROJECT_ROOT, "templates", "github-actions", "CODEOWNERS.example");
  assert.equal(fs.existsSync(coPath), true);

  const wf = fs.readFileSync(wfPath, "utf8");
  const co = fs.readFileSync(coPath, "utf8");
  assert.ok(wf.includes(".aisg-exceptions.json"));
  assert.ok(wf.includes("GITHUB_STEP_SUMMARY"));
  assert.ok(co.includes("/.aisg-exceptions.json"));
  assert.ok(co.includes("/.github/workflows/aisg-gate.yml"));
});
