import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { detectProject } from "../src/detector/detect-project.js";
import { normalizeAllFindings } from "../src/normalizer/normalize.js";
import { findPotentialUnredactedSecrets, sanitizeOutputText } from "../src/normalizer/redact.js";
import { buildFixPlan } from "../src/remediation/preview.js";
import { checkTools } from "../src/setup/tools.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(PROJECT_ROOT, "src", "cli.js");
const MULTI_FIXTURE_DIR = path.join(PROJECT_ROOT, "fixtures", "multi-lang-ai-uji");

function makeTempDir(prefix = "aisg-t11-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("detectProject recognizes Python, PHP, Go, and ai_features with recommended AI checklist", () => {
  const profile = detectProject(MULTI_FIXTURE_DIR);
  assert.equal(profile.profileKnown, true);
  assert.ok(profile.languages.includes("python"));
  assert.ok(profile.languages.includes("php"));
  assert.ok(profile.languages.includes("go"));
  assert.ok(profile.languages.includes("javascript"));
  assert.ok(profile.frameworks.includes("Flask"));
  assert.ok(profile.domains.includes("ai_features"));
  assert.ok(profile.domains.includes("ecommerce"));
  assert.ok(profile.domains.includes("database"));
  assert.ok(profile.recommendedChecklists.includes("references/ai-features-checklist.md"));

  const goOnly = makeTempDir("aisg-t11-go-");
  try {
    fs.writeFileSync(
      path.join(goOnly, "go.mod"),
      "module example.com/aiapp\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.10.0\n"
    );
    fs.writeFileSync(
      path.join(goOnly, "main.go"),
      "package main\nfunc call() { _ = \"generative-ai-go\"; _ = \"generateContent\" }\n"
    );
    const goProf = detectProject(goOnly);
    assert.ok(goProf.languages.includes("go"));
    assert.ok(goProf.frameworks.includes("Gin"));
    assert.ok(goProf.domains.includes("ai_features"));
    assert.ok(goProf.recommendedChecklists.includes("references/ai-features-checklist.md"));
  } finally {
    fs.rmSync(goOnly, { recursive: true, force: true });
  }
});

test("Stage 11 rules validate cleanly and catch Python, PHP, Go, and AI-feature flaws", () => {
  const tools = checkTools();
  if (!tools.complete) return;

  const valRes = spawnSync(
    tools.tools.opengrep.path,
    ["scan", "--validate", "--config", path.join(PROJECT_ROOT, "rules")],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(valRes.status, 0, valRes.stderr || valRes.stdout);

  const outReports = makeTempDir("aisg-t11-rep-");
  const prevReports = process.env.AISG_REPORTS_DIR;
  process.env.AISG_REPORTS_DIR = outReports;

  try {
    const scanRes = spawnSync(
      process.execPath,
      [CLI_PATH, "scan", MULTI_FIXTURE_DIR, "--skip-osv", "--json"],
      { encoding: "utf8", windowsHide: true, timeout: 120000 }
    );
    assert.equal(scanRes.status, 2);
    const parsed = JSON.parse(scanRes.stdout);
    assert.equal(parsed.gate_status, "BLOCKED");

    const reportData = JSON.parse(fs.readFileSync(parsed.findings_json, "utf8"));
    const rulesHit = new Set(reportData.findings.map((f) => f.fingerprint));
    const filesHit = new Set(reportData.findings.map((f) => f.location.file));

    assert.ok(filesHit.has("app.py"), "Should report Python fixture findings");
    assert.ok(filesHit.has("checkout.php"), "Should report PHP fixture findings");
    assert.ok(filesHit.has("server.go"), "Should report Go fixture findings");
    assert.ok(filesHit.has("ai-client.js"), "Should report JS AI fixture findings");

    const fingerprints = [...rulesHit].join("\n");
    assert.ok(fingerprints.includes("aisg-py-sql-format-percent-injection"));
    assert.ok(fingerprints.includes("aisg-py-unsafe-deserialization"));
    assert.ok(fingerprints.includes("aisg-py-client-trusted-payment"));
    assert.ok(fingerprints.includes("aisg-php-sql-concat-injection"));
    assert.ok(fingerprints.includes("aisg-php-unverified-webhook"));
    assert.ok(fingerprints.includes("aisg-go-sql-concat-injection"));
    assert.ok(fingerprints.includes("aisg-go-path-traversal"));
    assert.ok(fingerprints.includes("aisg-ai-output-to-exec-js"));
    assert.ok(fingerprints.includes("aisg-ai-output-to-exec-py"));
    assert.ok(fingerprints.includes("aisg-ai-system-prompt-user-concat-js"));
    assert.ok(reportData.findings.some((f) => f.category === "ai_features"));
  } finally {
    if (prevReports === undefined) delete process.env.AISG_REPORTS_DIR;
    else process.env.AISG_REPORTS_DIR = prevReports;
    fs.rmSync(outReports, { recursive: true, force: true });
  }
});

test("normalizeAllFindings and buildFixPlan preserve ai_features category and Guardrail 1", () => {
  const normalized = normalizeAllFindings({
    targetDir: MULTI_FIXTURE_DIR,
    aiFindings: [
      {
        title: "Unbounded AI prompt execution without authorization",
        category: "ai_features",
        severity: "critical",
        verification_status: "confirmed",
        source_tools: ["ai_hunter", "ai_verifier"],
        location: { file: "app.py", start_line: 40, end_line: 49 },
        summary: "AI tool invocation lacks server-side auth checks.",
        impact: "Unauthorized users can trigger privileged actions.",
        remediation: "Enforce session ownership inside tool handler."
      },
      {
        title: "Unverified AI prompt leak suspicion",
        category: "ai_features",
        severity: "high",
        verification_status: "confirmed",
        source_tools: ["ai_hunter"],
        location: { file: "ai-client.js", start_line: 4, end_line: 8 }
      }
    ]
  });

  assert.equal(normalized[0].category, "ai_features");
  assert.equal(normalized[0].verification_status, "confirmed");
  assert.equal(normalized[1].verification_status, "needs_validation");

  const plan = buildFixPlan({ targetDir: MULTI_FIXTURE_DIR, findingsData: normalized });
  assert.equal(plan.items.length, 1);
  assert.equal(plan.items[0].category, "ai_features");
  assert.ok(plan.items[0].app_impact.includes("AI prompts"));
});

test("extended secret redaction masks Google/Gemini, OAuth, Midtrans, Xendit, Supabase, and JWT tokens without false positives", () => {
  const fakeGoogle = "AIza" + "SyDummyTestKey1234567890AbCdEfGhIjK";
  const fakeOauth = "ya29." + "DummyOAuthAccessToken1234567890AbCdEf";
  const fakeMidtrans = "SB-Mid-server-" + "DummySecret1234567890";
  const fakeXendit = "xnd_development_" + "DummySecret1234567890";
  const fakeSupabase = "sb_secret_" + "DummyServiceRoleKey123456";
  const fakeJwt = "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiJ1c2VyMSIsInJvbGUiOiJhZG1pbiJ9." + "DummySignature1234567890AbCdEf";

  const rawText = [
    `google=${fakeGoogle}`,
    `oauth=${fakeOauth}`,
    `midtrans=${fakeMidtrans}`,
    `xendit=${fakeXendit}`,
    `supabase=${fakeSupabase}`,
    `jwt=${fakeJwt}`,
    "safeFile=src/routes/orders.js:42",
    "safeVersion=v1.0.0"
  ].join("\n");

  assert.equal(findPotentialUnredactedSecrets(rawText).length, 6);

  const clean = sanitizeOutputText(rawText);
  for (const secret of [fakeGoogle, fakeOauth, fakeMidtrans, fakeXendit, fakeSupabase, fakeJwt]) {
    assert.ok(!clean.includes(secret), `Secret leaked in sanitized text: ${secret}`);
  }
  assert.ok(clean.includes("safeFile=src/routes/orders.js:42"));
  assert.ok(clean.includes("safeVersion=v1.0.0"));
  assert.equal(findPotentialUnredactedSecrets(clean).length, 0);

  // Also test scanning a temp repo containing these keys and verifying report artifacts are clean.
  const secretRepo = makeTempDir("aisg-t11-sec-");
  const outReports = makeTempDir("aisg-t11-sec-rep-");
  const prevReports = process.env.AISG_REPORTS_DIR;
  process.env.AISG_REPORTS_DIR = outReports;

  try {
    fs.writeFileSync(
      path.join(secretRepo, "config.js"),
      `export const KEYS = {\n  g: "${fakeGoogle}",\n  m: "${fakeMidtrans}",\n  x: "${fakeXendit}",\n  s: "${fakeSupabase}"\n};\n`
    );
    const tools = checkTools();
    if (tools.complete) {
      const scanRes = spawnSync(
        process.execPath,
        [CLI_PATH, "scan", secretRepo, "--skip-osv", "--json"],
        { encoding: "utf8", windowsHide: true, timeout: 120000 }
      );
      assert.equal(scanRes.status, 2);
      const parsed = JSON.parse(scanRes.stdout);
      const md = fs.readFileSync(parsed.report_md, "utf8");
      const jsonRaw = fs.readFileSync(parsed.findings_json, "utf8");
      for (const secret of [fakeGoogle, fakeMidtrans, fakeXendit, fakeSupabase]) {
        assert.ok(!md.includes(secret));
        assert.ok(!jsonRaw.includes(secret));
      }
      assert.equal(findPotentialUnredactedSecrets(md).length, 0);
      assert.equal(findPotentialUnredactedSecrets(jsonRaw).length, 0);
    }
  } finally {
    if (prevReports === undefined) delete process.env.AISG_REPORTS_DIR;
    else process.env.AISG_REPORTS_DIR = prevReports;
    fs.rmSync(secretRepo, { recursive: true, force: true });
    fs.rmSync(outReports, { recursive: true, force: true });
  }
});

test("Stage 11 AI checklist and skill documentation stay free of secrets, em-dashes, and emojis", () => {
  const files = [
    path.join(PROJECT_ROOT, "skills", "aisg", "references", "ai-features-checklist.md"),
    path.join(PROJECT_ROOT, "skills", "aisg", "SKILL.md")
  ];
  const emojiRegex = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u;
  for (const filePath of files) {
    assert.equal(fs.existsSync(filePath), true);
    const txt = fs.readFileSync(filePath, "utf8");
    assert.equal(findPotentialUnredactedSecrets(txt).length, 0);
    assert.equal(txt.includes("\u2014"), false);
    assert.equal(emojiRegex.test(txt), false);
  }
});
