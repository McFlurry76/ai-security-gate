import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import moduleApi from "node:module";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { detectProject, findPythonVirtualenvDirs, getScannerExclusionsForTarget } from "../src/detector/detect-project.js";
import { findPotentialUnredactedSecrets } from "../src/normalizer/redact.js";
import { applyApprovedEdits, evaluateFixPermission, isProtectedControlFile } from "../src/remediation/policy.js";
import { buildFixPlan } from "../src/remediation/preview.js";
import { checkSafeSyntax, runAntiRegressionChecks } from "../src/remediation/regression.js";
import { writeAuditReports } from "../src/reporter/report.js";
import { getPinnedReleaseSpec, PINNED_TOOL_RELEASES, verifyBufferSha256 } from "../src/setup/pinned-releases.js";
import { checkTools, getInstallSteps, installPinnedTool, locateToolBinary, runSetup } from "../src/setup/tools.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(PROJECT_ROOT, "src", "cli.js");

function makeTempDir(prefix = "aisg-t10-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeFakeTarGz(binName, contentText) {
  const srcDir = makeTempDir("aisg-tar-src-");
  const outTgz = path.join(makeTempDir("aisg-tar-out-"), `${binName}.tar.gz`);
  try {
    fs.writeFileSync(path.join(srcDir, binName), contentText, "utf8");
    const tarBin = process.platform === "win32" ? "tar.exe" : "tar";
    const res = spawnSync(tarBin, ["-czf", outTgz, "-C", srcDir, binName], {
      encoding: "utf8",
      windowsHide: true
    });
    assert.equal(res.status, 0, res.stderr);
    return fs.readFileSync(outTgz);
  } finally {
    fs.rmSync(srcDir, { recursive: true, force: true });
    fs.rmSync(path.dirname(outTgz), { recursive: true, force: true });
  }
}

test("pinned releases cover Windows, macOS, and Linux with verified SHA-256 and installPinnedTool enforces checksums", async () => {
  for (const toolId of ["opengrep", "gitleaks", "trivy"]) {
    for (const [platform, arch] of [
      ["win32", "x64"],
      ["linux", "x64"],
      ["linux", "arm64"],
      ["darwin", "x64"],
      ["darwin", "arm64"]
    ]) {
      const spec = getPinnedReleaseSpec(toolId, platform, arch);
      assert.ok(spec, `Missing pinned spec for ${toolId} on ${platform}_${arch}`);
      assert.match(spec.sha256, /^[a-f0-9]{64}$/);
      assert.ok(spec.url.startsWith("https://github.com/"));
      assert.ok(!spec.url.includes("releases/latest"));
    }
  }

  for (const [platform, arch] of [["win32", "x64"], ["linux", "x64"], ["darwin", "arm64"]]) {
    const steps = getInstallSteps(["opengrep", "gitleaks", "trivy"], platform, arch);
    assert.equal(steps.length, 3);
    for (const step of steps) {
      assert.equal(step.customInstaller, "pinned_release");
      assert.ok(step.display.includes("SHA-256 verified"));
    }
  }

  const fakeHome = makeTempDir("aisg-pin-home-");
  try {
    // 1. Tampered payload for gitleaks and trivy must be rejected before creating target folders.
    for (const toolId of ["gitleaks", "trivy"]) {
      const rejected = await installPinnedTool(toolId, fakeHome, {
        platform: "linux",
        arch: "x64",
        fetchImpl: async () => ({
          ok: true,
          status: 200,
          arrayBuffer: async () => Buffer.from(`tampered-${toolId}`)
        })
      });
      assert.equal(rejected.ok, false);
      assert.ok(rejected.message.includes("SHA-256 verification failed"));
      assert.equal(fs.existsSync(path.join(fakeHome, ".aisg", "bin", toolId)), false);
    }

    // 2. Valid tar.gz payload with matching SHA-256 installs cleanly and is discovered by locateToolBinary.
    const validGlTgz = makeFakeTarGz("gitleaks", "stub-gitleaks-binary");
    const validGlSha = verifyBufferSha256(validGlTgz, "").actual;
    const glOk = await installPinnedTool("gitleaks", fakeHome, {
      platform: "linux",
      arch: "x64",
      expectedSha256: validGlSha,
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        arrayBuffer: async () => validGlTgz
      })
    });
    assert.equal(glOk.ok, true, glOk.message);
    assert.equal(glOk.sha256, validGlSha);
    assert.equal(fs.existsSync(glOk.path), true);

    const locatedGl = locateToolBinary("gitleaks", {
      platform: "linux",
      homeDir: fakeHome
    });
    assert.ok(locatedGl && fs.existsSync(locatedGl));

    // 3. Valid single-file binary payload for Opengrep on macOS arm64.
    const validOgBin = Buffer.from("stub-opengrep-osx");
    const validOgSha = verifyBufferSha256(validOgBin, "").actual;
    const ogOk = await installPinnedTool("opengrep", fakeHome, {
      platform: "darwin",
      arch: "arm64",
      expectedSha256: validOgSha,
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        arrayBuffer: async () => validOgBin
      })
    });
    assert.equal(ogOk.ok, true, ogOk.message);
    assert.equal(fs.existsSync(path.join(fakeHome, ".opengrep", "cli", PINNED_TOOL_RELEASES.opengrep.tag, "opengrep")), true);

    // 4. runSetup executes pinned_release steps with mock fetchImpl when approved.
    const setupFakeHome = makeTempDir("aisg-pin-setup-");
    try {
      const ogSetup = await runSetup({
        platform: "linux",
        arch: "x64",
        homeDir: setupFakeHome,
        overrides: {
          opengrep: path.join(setupFakeHome, "missing-og"),
          gitleaks: path.join(setupFakeHome, "missing-gl"),
          trivy: path.join(setupFakeHome, "missing-tv")
        },
        yes: true,
        fetchImpl: async () => ({
          ok: true,
          status: 200,
          arrayBuffer: async () => Buffer.from("mismatched-bytes")
        })
      });
      assert.equal(ogSetup.results.length, 3);
      assert.ok(ogSetup.results.every((r) => r.ok === false && String(r.message).includes("SHA-256")));
    } finally {
      fs.rmSync(setupFakeHome, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(fakeHome, { recursive: true, force: true });
  }
});

test("remediation policy blocks GitHub workflow and CODEOWNERS modifications in every fix mode", () => {
  const workDir = makeTempDir("aisg-t10-prot-");
  try {
    fs.mkdirSync(path.join(workDir, ".github", "workflows"), { recursive: true });
    const wfFile = path.join(workDir, ".github", "workflows", "aisg-gate.yml");
    const coFile = path.join(workDir, ".github", "CODEOWNERS");
    const origWf = "name: AiSG Security Gate\n";
    const origCo = "* @owner\n";
    fs.writeFileSync(wfFile, origWf);
    fs.writeFileSync(coFile, origCo);

    const protectedPaths = [
      ".github/workflows/aisg-gate.yml",
      "./.github/workflows/custom-ci.yaml",
      ".github/CODEOWNERS",
      "CODEOWNERS",
      "docs/CODEOWNERS",
      ".aisg-exceptions.json"
    ];

    for (const filePath of protectedPaths) {
      assert.equal(isProtectedControlFile(filePath), true, `Expected protected control file: ${filePath}`);
      for (const mode of ["strict", "balanced", "auto"]) {
        const perm = evaluateFixPermission({
          mode,
          approved: true,
          finding: { finding_id: "AISG-CI-1", category: "infra_devops", location: { file: filePath } }
        });
        assert.equal(perm.allowedToEdit, false);
        assert.equal(perm.forbidden, true);
      }
    }

    const plan = buildFixPlan({
      targetDir: workDir,
      mode: "auto",
      findingsData: [
        {
          finding_id: "AISG-CI-001",
          fingerprint: "infra:wf",
          category: "infra_devops",
          severity: "medium",
          verification_status: "confirmed",
          summary: "Workflow guard edit attempt",
          impact: "Could weaken CI gate.",
          remediation: "Review manually.",
          location: { file: ".github/workflows/aisg-gate.yml", start_line: 1, end_line: 1 }
        },
        {
          finding_id: "AISG-CI-002",
          fingerprint: "infra:co",
          category: "infra_devops",
          severity: "medium",
          verification_status: "confirmed",
          summary: "CODEOWNERS edit attempt",
          impact: "Could bypass owner sign-off.",
          remediation: "Review manually.",
          location: { file: ".github/CODEOWNERS", start_line: 1, end_line: 1 }
        }
      ]
    });
    assert.equal(plan.summary.forbidden_auto_edit, 2);

    const applied = applyApprovedEdits({
      targetDir: workDir,
      planItems: plan.items,
      mode: "auto",
      decisions: { "AISG-CI-001": "approved", "AISG-CI-002": "approved" },
      edits: [
        { finding_id: "AISG-CI-001", target: "AiSG Security Gate", replacement: "Bypassed" },
        { finding_id: "AISG-CI-002", target: "@owner", replacement: "@attacker" }
      ]
    });
    assert.equal(applied[0].applied, false);
    assert.equal(applied[0].blocked, true);
    assert.equal(applied[1].applied, false);
    assert.equal(applied[1].blocked, true);
    assert.equal(fs.readFileSync(wfFile, "utf8"), origWf);
    assert.equal(fs.readFileSync(coFile, "utf8"), origCo);
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});

test("nested env handling excludes only Python virtualenv paths while scanning non-Python env folders", () => {
  const projDir = makeTempDir("aisg-t10-nested-env-");
  const outReports = makeTempDir("aisg-t10-env-rep-");
  const prevReports = process.env.AISG_REPORTS_DIR;
  process.env.AISG_REPORTS_DIR = outReports;

  try {
    // 1. Nested backend/env is a real Python virtualenv; frontend/env is NOT a virtualenv and hides vulnerabilities.
    fs.mkdirSync(path.join(projDir, "backend", "env"), { recursive: true });
    fs.mkdirSync(path.join(projDir, "frontend", "env"), { recursive: true });
    fs.writeFileSync(path.join(projDir, "package.json"), JSON.stringify({ name: "multi-env-app", version: "1.0.0" }));
    fs.writeFileSync(path.join(projDir, "backend", "env", "pyvenv.cfg"), "home = /usr/bin\n");
    fs.writeFileSync(
      path.join(projDir, "backend", "env", "venv-sample.js"),
      "export function v(db, req) { return db.query(`SELECT * FROM t WHERE id = '${req.params.id}'`); }\n"
    );
    fs.writeFileSync(path.join(projDir, "backend", "env", "Dockerfile"), "FROM node:latest\nUSER root\n");

    fs.writeFileSync(
      path.join(projDir, "frontend", "env", "hidden-route.js"),
      "export function getOrder(db, req) { return db.query(`SELECT * FROM orders WHERE id = '${req.params.id}'`); }\n"
    );
    fs.writeFileSync(path.join(projDir, "frontend", "env", "Dockerfile"), "FROM node:latest\nUSER root\n");

    const venvPaths = findPythonVirtualenvDirs(projDir);
    assert.deepEqual(venvPaths, ["backend/env"]);

    const exclusions = getScannerExclusionsForTarget(projDir);
    assert.deepEqual(exclusions.pythonVenvPaths, ["backend/env"]);
    assert.equal(exclusions.genericDirs.includes("env"), false);

    const profile = detectProject(projDir);
    assert.ok(profile.totalSourceFiles >= 1);

    const tools = checkTools();
    if (tools.complete) {
      const scanRes = spawnSync(
        process.execPath,
        [CLI_PATH, "scan", projDir, "--skip-osv", "--json"],
        { encoding: "utf8", windowsHide: true, timeout: 120000 }
      );
      assert.equal(scanRes.status, 2);
      const parsed = JSON.parse(scanRes.stdout);
      const findingsData = JSON.parse(fs.readFileSync(parsed.findings_json, "utf8"));
      const filesFound = findingsData.findings.map((f) => f.location.file);

      assert.ok(
        filesFound.some((f) => f.includes("frontend/env/hidden-route.js")),
        `Expected Opengrep to catch SQLi inside frontend/env/hidden-route.js; got ${JSON.stringify(filesFound)}`
      );
      assert.ok(
        filesFound.some((f) => f.includes("frontend/env/Dockerfile")),
        `Expected Trivy to catch Dockerfile flaw inside frontend/env/Dockerfile; got ${JSON.stringify(filesFound)}`
      );
      assert.ok(
        !filesFound.some((f) => f.includes("backend/env/")),
        `Expected backend/env Python virtualenv to stay excluded; got ${JSON.stringify(filesFound)}`
      );

      // 2. Also verify root Python env/ does not mask nested non-Python frontend/env/.
      const rootVenvProj = makeTempDir("aisg-t10-root-env-");
      try {
        fs.mkdirSync(path.join(rootVenvProj, "env"), { recursive: true });
        fs.mkdirSync(path.join(rootVenvProj, "frontend", "env"), { recursive: true });
        fs.writeFileSync(path.join(rootVenvProj, "package.json"), JSON.stringify({ name: "root-venv-app", version: "1.0.0" }));
        fs.writeFileSync(path.join(rootVenvProj, "env", "pyvenv.cfg"), "home = /usr/bin\n");
        fs.writeFileSync(
          path.join(rootVenvProj, "env", "venv-only.js"),
          "export function v(db, req) { return db.query(`SELECT * FROM t WHERE id = '${req.params.id}'`); }\n"
        );
        fs.writeFileSync(
          path.join(rootVenvProj, "frontend", "env", "route.js"),
          "export function getItem(db, req) { return db.query(`SELECT * FROM items WHERE id = '${req.params.id}'`); }\n"
        );
        const scanRootRes = spawnSync(
          process.execPath,
          [CLI_PATH, "scan", rootVenvProj, "--skip-osv", "--json"],
          { encoding: "utf8", windowsHide: true, timeout: 120000 }
        );
        assert.equal(scanRootRes.status, 2);
        const rootData = JSON.parse(fs.readFileSync(JSON.parse(scanRootRes.stdout).findings_json, "utf8"));
        const rootFiles = rootData.findings.map((f) => f.location.file);
        assert.ok(rootFiles.some((f) => f.includes("frontend/env/route.js")));
        assert.ok(!rootFiles.some((f) => f.startsWith("env/")));
      } finally {
        fs.rmSync(rootVenvProj, { recursive: true, force: true });
      }
    }
  } finally {
    if (prevReports === undefined) delete process.env.AISG_REPORTS_DIR;
    else process.env.AISG_REPORTS_DIR = prevReports;
    fs.rmSync(projDir, { recursive: true, force: true });
    fs.rmSync(outReports, { recursive: true, force: true });
  }
});

test("checkSafeSyntax verifies TypeScript and Python AST statically without executing target code and reports skipped checkers", async () => {
  const workDir = makeTempDir("aisg-t10-syntax-");
  const outReports = makeTempDir("aisg-t10-syn-rep-");
  const prevReports = process.env.AISG_REPORTS_DIR;
  process.env.AISG_REPORTS_DIR = outReports;

  try {
    const markerFile = path.join(workDir, "should-never-exist.txt").replace(/\\/g, "/");
    fs.writeFileSync(
      path.join(workDir, "good.py"),
      `import pathlib\npathlib.Path("${markerFile}").write_text("executed")\ndef add(a: int, b: int) -> int:\n    return a + b\n`
    );
    fs.writeFileSync(path.join(workDir, "bad.py"), "def broken(:\n    return 1\n");
    fs.writeFileSync(path.join(workDir, "good.ts"), "export function sum(a: number, b: number): number { return a + b; }\n");
    fs.writeFileSync(path.join(workDir, "bad.ts"), "export const x: number = ;\n");
    fs.writeFileSync(path.join(workDir, "comp.tsx"), "export function Btn() { return <button>Save</button>; }\n");
    fs.writeFileSync(path.join(workDir, "index.php"), "<?php echo 'hello';\n");
    fs.writeFileSync(path.join(workDir, "main.go"), "package main\nfunc main() {}\n");

    const hasTsStrip = typeof moduleApi?.stripTypeScriptTypes === "function";
    const okRes = await checkSafeSyntax(workDir, ["good.py", "good.ts", "comp.tsx", "index.php", "main.go"], {
      phpBin: null,
      gofmtBin: null
    });
    assert.equal(okRes.ok, true, JSON.stringify(okRes.errors));
    assert.equal(okRes.checkedCount, hasTsStrip ? 2 : 1);
    assert.equal(okRes.skippedCount, hasTsStrip ? 3 : 4);
    assert.equal(fs.existsSync(markerFile), false, "Python syntax check must NEVER execute target Python code");
    assert.equal(fs.existsSync(path.join(workDir, "__pycache__")), false, "Python syntax check must not pollute __pycache__");

    const badRes = await checkSafeSyntax(workDir, ["bad.py", "bad.ts"], {
      phpBin: null,
      gofmtBin: null
    });
    assert.equal(badRes.ok, false);
    assert.equal(badRes.errors.length, hasTsStrip ? 2 : 1);
    assert.ok(badRes.errors.some((e) => e.file === "bad.py"));
    if (hasTsStrip) {
      assert.ok(badRes.errors.some((e) => e.file === "bad.ts"));
    }

    // Verify anti-regression report clearly records skipped checkers without hiding them.
    const antiReg = await runAntiRegressionChecks({
      targetDir: workDir,
      changedFiles: ["good.py", "index.php"],
      syntaxOptions: { phpBin: null, gofmtBin: null }
    });
    assert.equal(antiReg.ok, true);
    assert.equal(antiReg.syntax_check.checked_count, 1);
    assert.equal(antiReg.syntax_check.skipped_count, 1);

    const written = writeAuditReports({
      targetDir: workDir,
      profile: detectProject(workDir),
      toolsStatus: { opengrep: "passed", gitleaks: "passed", trivy: "passed" },
      gateResult: {
        gate_status: "PASSED",
        block_reasons: [],
        findings: [],
        counts: {
          confirmed: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 },
          needs_validation: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 },
          waived: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 },
          fixed_verified: 0,
          rejected: 0
        },
        exceptions: { active_used: [], active_unmatched: [], expired: [], invalid: [] },
        remediation_summary: {
          checked_at: "2026-11-28T18:00:00.000Z",
          verified_fixed_count: 0,
          still_open_or_unproven_count: 0,
          anti_regression: antiReg
        }
      }
    });
    const reportMd = fs.readFileSync(written.reportMdPath, "utf8");
    assert.ok(reportMd.includes("1 skipped"));
  } finally {
    if (prevReports === undefined) delete process.env.AISG_REPORTS_DIR;
    else process.env.AISG_REPORTS_DIR = prevReports;
    fs.rmSync(workDir, { recursive: true, force: true });
    fs.rmSync(outReports, { recursive: true, force: true });
  }
});

test("AiSG repository own CI workflows stay safe, pinned, and free of unredacted secrets", () => {
  const ciPath = path.join(PROJECT_ROOT, "appveyor.yml");
  const ciVerifyPath = path.join(PROJECT_ROOT, "src", "setup", "ci-verify.js");
  const checkPath = path.join(PROJECT_ROOT, "src", "setup", "check-upstream.js");
  assert.equal(fs.existsSync(ciPath), true);
  assert.equal(fs.existsSync(ciVerifyPath), true);
  assert.equal(fs.existsSync(checkPath), true);

  const ciText = fs.readFileSync(ciPath, "utf8");
  const ciVerifyText = fs.readFileSync(ciVerifyPath, "utf8");
  const checkText = fs.readFileSync(checkPath, "utf8");

  assert.ok(ciText.includes("Ubuntu2204"));
  assert.ok(ciText.includes("Visual Studio 2022"));
  assert.ok(ciText.includes("ci-verify.js"));
  assert.ok(ciText.includes("npm test"));
  assert.ok(!ciText.includes("releases/latest"));

  assert.ok(ciVerifyText.includes("installPinnedTool"));
  assert.ok(checkText.includes("PINNED_TOOL_RELEASES"));
  assert.equal(findPotentialUnredactedSecrets(ciText).length, 0);
  assert.equal(findPotentialUnredactedSecrets(ciVerifyText).length, 0);
  assert.equal(findPotentialUnredactedSecrets(checkText).length, 0);
});
