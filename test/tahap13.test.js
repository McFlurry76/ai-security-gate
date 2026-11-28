import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { findPotentialUnredactedSecrets } from "../src/normalizer/redact.js";
import { isProtectedControlFile } from "../src/remediation/policy.js";
import { checkUpstreamReleases } from "../src/setup/check-upstream.js";
import { runCiVerify } from "../src/setup/ci-verify.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");

test("appveyor.yml configures Node 22 tests for both Linux and Windows safely", () => {
  const ymlPath = path.join(PROJECT_ROOT, "appveyor.yml");
  assert.equal(fs.existsSync(ymlPath), true);
  const yml = fs.readFileSync(ymlPath, "utf8");

  assert.ok(yml.includes("Ubuntu2204"));
  assert.ok(yml.includes("Visual Studio 2022"));
  assert.ok(yml.includes("Install-Product node 22"));
  assert.ok(yml.includes("nvm use 22"));
  assert.ok(yml.includes("node src/setup/ci-verify.js"));
  assert.ok(yml.includes("npm test"));
  assert.ok(yml.includes("$LASTEXITCODE"));
  assert.ok(!yml.includes("releases/latest"));
  assert.equal(findPotentialUnredactedSecrets(yml).length, 0);
});

test("AiSG repo removes self-triggering .github/workflows while keeping templates and protecting appveyor.yml", () => {
  const repoWorkflowsDir = path.join(PROJECT_ROOT, ".github", "workflows");
  if (fs.existsSync(repoWorkflowsDir)) {
    const entries = fs.readdirSync(repoWorkflowsDir).filter((name) => /\.ya?ml$/i.test(name));
    assert.deepEqual(entries, []);
  }

  assert.equal(
    fs.existsSync(path.join(PROJECT_ROOT, "templates", "github-actions", "aisg-gate.yml")),
    true
  );
  assert.equal(isProtectedControlFile("appveyor.yml"), true);
  assert.equal(isProtectedControlFile(".appveyor.yml"), true);
});

test("runCiVerify fails fast on missing/broken tools and passes when pinned install and rules validate cleanly", async () => {
  const quiet = () => {};

  const failInstall = await runCiVerify({
    installFn: async (id) => id === "gitleaks"
      ? { ok: false, message: "sha256 mismatch" }
      : { ok: true, sha256: "abc", path: `/bin/${id}` },
    log: quiet,
    error: quiet
  });
  assert.equal(failInstall.ok, false);
  assert.equal(failInstall.failedTool, "gitleaks");

  const failTools = await runCiVerify({
    installFn: async (id) => ({ ok: true, sha256: "abc", path: `/bin/${id}` }),
    checkFn: () => ({ complete: false, missing: ["trivy"] }),
    log: quiet,
    error: quiet
  });
  assert.equal(failTools.ok, false);
  assert.deepEqual(failTools.missing, ["trivy"]);

  const failValidate = await runCiVerify({
    installFn: async (id) => ({ ok: true, sha256: "abc", path: `/bin/${id}` }),
    checkFn: () => ({ complete: true, missing: [], tools: { opengrep: { path: "/bin/opengrep" } } }),
    spawnFn: () => ({ status: 2 }),
    log: quiet,
    error: quiet
  });
  assert.equal(failValidate.ok, false);
  assert.equal(failValidate.validationExitCode, 2);

  let validatedBin = null;
  const passRes = await runCiVerify({
    installFn: async (id) => ({ ok: true, sha256: "abc", path: `/bin/${id}` }),
    checkFn: () => ({ complete: true, missing: [], tools: { opengrep: { path: "/bin/opengrep" } } }),
    spawnFn: (bin, args) => {
      validatedBin = { bin, args };
      return { status: 0 };
    },
    rulesDir: "/tmp/rules",
    log: quiet,
    error: quiet
  });
  assert.equal(passRes.ok, true);
  assert.equal(validatedBin.bin, "/bin/opengrep");
  assert.deepEqual(validatedBin.args, ["scan", "--validate", "--config", "/tmp/rules"]);
});

test("checkUpstreamReleases compares pinned versions cleanly without modifying workspace files", async () => {
  const sampleReleases = {
    opengrep: { tag: "v2.1.0", repo: "opengrep/opengrep" },
    gitleaks: { tag: "v8.30.1", repo: "gitleaks/gitleaks" },
    trivy: { tag: "v0.76.2", repo: "aquasecurity/trivy" }
  };

  const result = await checkUpstreamReleases({
    releases: sampleReleases,
    fetchImpl: async (url) => {
      if (url.includes("opengrep")) {
        return { ok: true, status: 200, json: async () => ({ tag_name: "v2.1.0" }) };
      }
      if (url.includes("gitleaks")) {
        return { ok: true, status: 200, json: async () => ({ tag_name: "v8.31.0" }) };
      }
      return { ok: false, status: 403, json: async () => ({}) };
    }
  });

  assert.equal(result.rows.length, 3);
  assert.equal(result.rows[0].status, "Up to date");
  assert.equal(result.rows[1].status, "New release available for manual SHA-256 review");
  assert.equal(result.rows[2].latestTag, "HTTP 403");
  assert.ok(result.markdown.includes("## AiSG Pinned Scanner Release Check"));
});
