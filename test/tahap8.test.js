import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { findPotentialUnredactedSecrets } from "../src/normalizer/redact.js";
import { getAisgCoreDir } from "../src/setup/clients.js";
import { installPlugins, listSupportedClients } from "../src/setup/install-plugin.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(PROJECT_ROOT, "src", "cli.js");

const EXPECTED_CLIENT_IDS = [
  "antigravity",
  "claude",
  "gemini-cli",
  "codex",
  "cursor",
  "opencode",
  "qoder",
  "blackbox",
  "zcode",
  "hermes",
  "deepcode",
  "windsurf",
  "vscode",
  "factory",
  "kilo",
  "goose",
  "zed",
  "deepseek-harness",
  "kimi",
  "cline",
  "roo",
  "trae",
  "amp"
];

function makeTempDir(prefix = "aisg-t8-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeFakeEnv(fakeHome) {
  const appData = path.join(fakeHome, "AppData", "Roaming");
  return {
    HOME: fakeHome,
    USERPROFILE: fakeHome,
    APPDATA: appData
  };
}

function writeText(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

function writeJson(filePath, obj) {
  writeText(filePath, `${JSON.stringify(obj, null, 2)}\n`);
}

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function runCliAsync(args, envOverrides = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      env: { ...process.env, ...envOverrides },
      windowsHide: true
    });
    let stdout = "";
    let stderr = "";
    child.stdout?.on("data", (c) => { stdout += c.toString("utf8"); });
    child.stderr?.on("data", (c) => { stderr += c.toString("utf8"); });
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

test("Client registry exposes all 23 clients and accurately detects only installed editors", () => {
  const fakeHome = makeTempDir("aisg-t8-detect-");
  const fakeProject = makeTempDir("aisg-t8-proj-");
  const fakeEnv = makeFakeEnv(fakeHome);

  try {
    const emptyList = listSupportedClients({ homeDir: fakeHome, projectDir: fakeProject, env: fakeEnv });
    assert.equal(emptyList.length, EXPECTED_CLIENT_IDS.length);
    for (const id of EXPECTED_CLIENT_IDS) {
      assert.ok(emptyList.some((c) => c.id === id), `Missing supported client ID: ${id}`);
    }
    assert.equal(emptyList.filter((c) => c.detected).length, 0);

    fs.mkdirSync(path.join(fakeHome, ".claude"), { recursive: true });
    fs.mkdirSync(path.join(fakeHome, ".codex"), { recursive: true });
    fs.mkdirSync(path.join(fakeHome, ".qoder"), { recursive: true });
    fs.mkdirSync(path.join(fakeHome, ".hermes"), { recursive: true });
    fs.mkdirSync(path.join(fakeHome, ".dsh"), { recursive: true });

    const detected = listSupportedClients({ homeDir: fakeHome, projectDir: fakeProject, env: fakeEnv })
      .filter((c) => c.detected)
      .map((c) => c.id)
      .sort();

    assert.deepEqual(detected, ["claude", "codex", "deepseek-harness", "hermes", "qoder"]);
  } finally {
    fs.rmSync(fakeHome, { recursive: true, force: true });
    fs.rmSync(fakeProject, { recursive: true, force: true });
  }
});

test("Dry-run, unapproved, detected-with-none, and unknown client requests never write files", async () => {
  const fakeHome = makeTempDir("aisg-t8-safety-");
  const fakeEnv = makeFakeEnv(fakeHome);

  try {
    const dryRes = await installPlugins({
      client: "claude,codex,opencode",
      homeDir: fakeHome,
      env: fakeEnv,
      dryRun: true
    });
    assert.equal(dryRes.ok, false);
    assert.equal(dryRes.dryRun, true);
    assert.equal(dryRes.requiresApproval, true);
    assert.equal(dryRes.targets.length, 3);
    assert.equal(fs.existsSync(getAisgCoreDir({ homeDir: fakeHome })), false);
    assert.equal(fs.existsSync(path.join(fakeHome, ".claude.json")), false);

    const deniedRes = await installPlugins({
      client: "claude",
      homeDir: fakeHome,
      env: fakeEnv,
      confirmFn: async () => false
    });
    assert.equal(deniedRes.ok, false);
    assert.equal(deniedRes.declined, true);
    assert.equal(fs.existsSync(path.join(fakeHome, ".claude", "skills", "aisg")), false);

    const noneDetected = await installPlugins({
      client: "detected",
      homeDir: fakeHome,
      env: fakeEnv,
      yes: true
    });
    assert.equal(noneDetected.ok, false);
    assert.equal(noneDetected.noClientsDetected, true);

    const unknownRes = await installPlugins({
      client: "nonexistent-ai-tool",
      homeDir: fakeHome,
      env: fakeEnv,
      yes: true
    });
    assert.equal(unknownRes.ok, false);
    assert.ok(unknownRes.message.includes("--list-clients"));
  } finally {
    fs.rmSync(fakeHome, { recursive: true, force: true });
  }
});

test("Auto-config install covers JSON, TOML, and YAML clients, creates backups, stays idempotent, and copies portable core", async () => {
  const fakeHome = makeTempDir("aisg-t8-auto-");
  const fakeEnv = makeFakeEnv(fakeHome);

  const gooseYamlPath = process.platform === "win32"
    ? path.join(fakeEnv.APPDATA, "Block", "goose", "config", "config.yaml")
    : path.join(fakeHome, ".config", "goose", "config.yaml");
  const zedJsonPath = process.platform === "win32"
    ? path.join(fakeEnv.APPDATA, "Zed", "settings.json")
    : path.join(fakeHome, ".config", "zed", "settings.json");

  try {
    writeJson(path.join(fakeHome, ".claude.json"), { mcpServers: { otherTool: { command: "npx", args: ["other"] } } });
    writeJson(path.join(fakeHome, ".gemini", "settings.json"), { mcpServers: { otherTool: { command: "echo" } } });
    writeJson(path.join(fakeHome, ".cursor", "mcp.json"), { mcpServers: { otherTool: { command: "echo" } } });
    writeJson(path.join(fakeHome, ".config", "opencode", "opencode.json"), {
      mcp: { servers: { other: { type: "local", command: ["echo", "hi"], enabled: true } } }
    });
    writeJson(path.join(fakeHome, ".qoder", "settings.json"), { mcpServers: { otherTool: { command: "echo" } } });
    writeJson(path.join(fakeHome, ".blackbox", "mcp.json"), { mcpServers: { otherTool: { command: "echo" } } });
    writeJson(path.join(fakeHome, ".zcode", "cli", "config.json"), { mcp: { servers: { otherTool: { command: "echo" } } } });
    writeJson(path.join(fakeHome, ".deepcode", "settings.json"), { mcpServers: { otherTool: { command: "echo" } } });
    writeJson(path.join(fakeHome, ".codeium", "windsurf", "mcp_config.json"), { mcpServers: { otherTool: { command: "echo" } } });
    writeJson(path.join(fakeHome, ".copilot", "mcp-config.json"), { mcpServers: { otherTool: { command: "echo" } } });
    writeJson(path.join(fakeHome, ".factory", "mcp.json"), { mcpServers: { otherTool: { command: "echo" } } });
    writeJson(path.join(fakeHome, ".config", "kilo", "kilo.jsonc"), { mcp: { other: { type: "local", command: ["echo"] } } });
    writeJson(zedJsonPath, { context_servers: { other: { command: "echo", args: [] } } });

    writeText(
      path.join(fakeHome, ".codex", "config.toml"),
      "# Codex user config\n[mcp_servers.other]\ncommand = \"echo\"\nargs = [\"ok\"]\n"
    );
    writeText(
      path.join(fakeHome, ".hermes", "config.yaml"),
      "# Hermes config\nmcp_servers:\n  other:\n    command: \"echo\"\n"
    );
    writeText(
      gooseYamlPath,
      "# Goose config\nextensions:\n  developer:\n    enabled: true\n"
    );

    const clientsCsv = "claude,gemini-cli,codex,cursor,opencode,qoder,blackbox,zcode,hermes,deepcode,windsurf,vscode,factory,kilo,goose,zed";
    const firstRun = await installPlugins({
      client: clientsCsv,
      homeDir: fakeHome,
      env: fakeEnv,
      yes: true
    });
    assert.equal(firstRun.ok, true, firstRun.message);
    assert.equal(firstRun.results.length, 16);

    const expectedServerJs = path.join(getAisgCoreDir({ homeDir: fakeHome }), "src", "mcp", "server.js");
    assert.equal(fs.existsSync(expectedServerJs), true);
    assert.equal(fs.readdirSync(path.join(getAisgCoreDir({ homeDir: fakeHome }), "rules")).some((f) => f.endsWith(".yaml")), true);

    for (const r of firstRun.results) {
      assert.equal(fs.existsSync(path.join(r.skillDir, "SKILL.md")), true, `Skill missing for ${r.id}`);
    }

    const claudeCfg = readJson(path.join(fakeHome, ".claude.json"));
    assert.equal(fs.existsSync(path.join(fakeHome, ".claude.json.bak")), true);
    assert.ok(claudeCfg.mcpServers.otherTool);
    assert.equal(claudeCfg.mcpServers.aisg.command, "node");
    assert.deepEqual(claudeCfg.mcpServers.aisg.args, [expectedServerJs]);
    assert.ok(!claudeCfg.mcpServers.aisg.args[0].includes(PROJECT_ROOT), "MCP path must point to portable ~/.aisg/core bundle");

    const openCodeCfg = readJson(path.join(fakeHome, ".config", "opencode", "opencode.json"));
    assert.ok(openCodeCfg.mcp.servers.other);
    assert.equal(openCodeCfg.mcp.servers.aisg.type, "local");
    assert.deepEqual(openCodeCfg.mcp.servers.aisg.command, ["node", expectedServerJs]);
    assert.equal(openCodeCfg.mcp.servers.aisg.enabled, true);

    const zcodeCfg = readJson(path.join(fakeHome, ".zcode", "cli", "config.json"));
    assert.ok(zcodeCfg.mcp.servers.otherTool);
    assert.deepEqual(zcodeCfg.mcp.servers.aisg.args, [expectedServerJs]);

    const kiloCfg = readJson(path.join(fakeHome, ".config", "kilo", "kilo.jsonc"));
    assert.equal(kiloCfg.mcp.aisg.type, "local");
    assert.deepEqual(kiloCfg.mcp.aisg.command, ["node", expectedServerJs]);

    const zedCfg = readJson(zedJsonPath);
    assert.ok(zedCfg.context_servers.other);
    assert.equal(zedCfg.context_servers.aisg.command.path, "node");
    assert.deepEqual(zedCfg.context_servers.aisg.command.args, [expectedServerJs]);

    const codexToml = fs.readFileSync(path.join(fakeHome, ".codex", "config.toml"), "utf8");
    assert.ok(codexToml.includes("# Codex user config"));
    assert.ok(codexToml.includes("[mcp_servers.other]"));
    assert.ok(codexToml.includes("[mcp_servers.aisg]"));
    assert.equal(fs.existsSync(path.join(fakeHome, ".codex", "config.toml.bak")), true);

    const hermesYaml = fs.readFileSync(path.join(fakeHome, ".hermes", "config.yaml"), "utf8");
    assert.ok(hermesYaml.includes("# Hermes config"));
    assert.ok(hermesYaml.includes("other:"));
    assert.ok(hermesYaml.includes("aisg:"));

    const gooseYaml = fs.readFileSync(gooseYamlPath, "utf8");
    assert.ok(gooseYaml.includes("developer:"));
    assert.ok(gooseYaml.includes("aisg:"));
    assert.ok(gooseYaml.includes("type: stdio"));

    const secondRun = await installPlugins({
      client: "codex,hermes,goose",
      homeDir: fakeHome,
      env: fakeEnv,
      yes: true
    });
    assert.equal(secondRun.ok, true);

    const codexAfter = fs.readFileSync(path.join(fakeHome, ".codex", "config.toml"), "utf8");
    assert.equal(codexAfter.split("[mcp_servers.aisg]").length - 1, 1);

    const hermesAfter = fs.readFileSync(path.join(fakeHome, ".hermes", "config.yaml"), "utf8");
    assert.equal(hermesAfter.split("  aisg:").length - 1, 1);

    const gooseAfter = fs.readFileSync(gooseYamlPath, "utf8");
    assert.equal(gooseAfter.split("  aisg:").length - 1, 1);
  } finally {
    fs.rmSync(fakeHome, { recursive: true, force: true });
  }
});

test("Installer preserves commented JSONC, inline YAML, and corrupt JSON without overwriting existing files", async () => {
  const fakeHome = makeTempDir("aisg-t8-protect-");
  const fakeEnv = makeFakeEnv(fakeHome);

  try {
    const kiloPath = path.join(fakeHome, ".config", "kilo", "kilo.jsonc");
    const kiloOriginal = "{\n  // user comment must stay intact\n  \"theme\": \"dark\"\n}\n";
    writeText(kiloPath, kiloOriginal);

    const hermesPath = path.join(fakeHome, ".hermes", "config.yaml");
    const hermesInline = "mcp_servers: { other: { command: \"echo\" } }\n";
    writeText(hermesPath, hermesInline);

    const skipRes = await installPlugins({
      client: "kilo,hermes",
      homeDir: fakeHome,
      env: fakeEnv,
      yes: true
    });
    assert.equal(skipRes.ok, true);
    assert.equal(skipRes.manualSnippets.length, 2);
    assert.equal(fs.readFileSync(kiloPath, "utf8"), kiloOriginal);
    assert.equal(fs.existsSync(`${kiloPath}.bak`), false);
    assert.equal(fs.readFileSync(hermesPath, "utf8"), hermesInline);
    assert.equal(fs.existsSync(`${hermesPath}.bak`), false);

    const claudePath = path.join(fakeHome, ".claude.json");
    const brokenJson = "{ invalid json";
    writeText(claudePath, brokenJson);

    const failRes = await installPlugins({
      client: "claude",
      homeDir: fakeHome,
      env: fakeEnv,
      yes: true
    });
    assert.equal(failRes.ok, false);
    assert.deepEqual(failRes.failedClients, ["claude"]);
    assert.equal(fs.readFileSync(claudePath, "utf8"), brokenJson);
    assert.equal(fs.existsSync(`${claudePath}.bak`), false);
  } finally {
    fs.rmSync(fakeHome, { recursive: true, force: true });
  }
});

test("Snippet clients, DeepSeek profile, Amp bundle, aliases, project scope, and Antigravity parity work together", async () => {
  const fakeHome = makeTempDir("aisg-t8-tier2-");
  const fakeProject = makeTempDir("aisg-t8-project-");
  const fakeEnv = makeFakeEnv(fakeHome);

  try {
    const tier2Res = await installPlugins({
      client: "dsh,kimi,cline,roo,trae,amp",
      homeDir: fakeHome,
      env: fakeEnv,
      yes: true
    });
    assert.equal(tier2Res.ok, true, tier2Res.message);
    assert.equal(tier2Res.manualSnippets.length, 5);
    assert.equal(fs.existsSync(path.join(fakeHome, ".dsh", "skills", "aisg", "SKILL.md")), true);
    assert.equal(fs.existsSync(path.join(fakeHome, ".kimi", "skills", "aisg", "SKILL.md")), true);

    const ampMcp = readJson(path.join(fakeHome, ".agents", "skills", "aisg", "mcp.json"));
    assert.equal(ampMcp.mcpServers.aisg.command, "node");

    const dshProfilePath = path.join(fakeHome, ".dsh", "profiles", "web", "cordis.patch.yml");
    writeText(dshProfilePath, "- insert:\n    - id: other-mcp\n      name: '@example/other-mcp'\n");
    const dshRes = await installPlugins({
      client: "deepseek-harness",
      profile: "web",
      homeDir: fakeHome,
      env: fakeEnv,
      yes: true
    });
    assert.equal(dshRes.ok, true);
    assert.equal(dshRes.manualSnippets.length, 0);
    const dshYaml = fs.readFileSync(dshProfilePath, "utf8");
    assert.ok(dshYaml.includes("id: other-mcp"));
    assert.ok(dshYaml.includes("id: aisg-mcp"));
    assert.ok(dshYaml.includes("serverName: aisg"));

    const dshRepeat = await installPlugins({
      client: "deepseek-harness",
      profile: "web",
      homeDir: fakeHome,
      env: fakeEnv,
      yes: true
    });
    assert.equal(dshRepeat.ok, true);
    assert.equal(fs.readFileSync(dshProfilePath, "utf8").split("id: aisg-mcp").length - 1, 1);

    const projRes = await installPlugins({
      client: "copilot,claude,cursor",
      scope: "project",
      projectDir: fakeProject,
      homeDir: fakeHome,
      env: fakeEnv,
      yes: true
    });
    assert.equal(projRes.ok, true, projRes.message);
    const vscodeMcp = readJson(path.join(fakeProject, ".vscode", "mcp.json"));
    assert.equal(vscodeMcp.servers.aisg.type, "stdio");
    assert.equal(vscodeMcp.servers.aisg.command, "node");
    assert.equal(fs.existsSync(path.join(fakeProject, ".mcp.json")), true);
    assert.equal(fs.existsSync(path.join(fakeProject, ".cursor", "mcp.json")), true);
    assert.equal(fs.existsSync(path.join(fakeProject, ".claude", "skills", "aisg", "SKILL.md")), true);

    const agDefault = await installPlugins({
      homeDir: fakeHome,
      yes: true
    });
    assert.equal(agDefault.ok, true);
    assert.equal(agDefault.targetDir, path.join(fakeHome, ".gemini", "config", "plugins", "aisg"));

    const comboRes = await installPlugins({
      client: "antigravity,claude",
      homeDir: fakeHome,
      env: fakeEnv,
      yes: true
    });
    assert.equal(comboRes.ok, true);
    assert.equal(comboRes.results.length, 2);
  } finally {
    fs.rmSync(fakeHome, { recursive: true, force: true });
    fs.rmSync(fakeProject, { recursive: true, force: true });
  }
});

test("CLI supports --list-clients, --client detected --dry-run, and --client claude --yes", async () => {
  const fakeHome = makeTempDir("aisg-t8-cli-");
  const fakeEnv = makeFakeEnv(fakeHome);

  try {
    fs.mkdirSync(path.join(fakeHome, ".claude"), { recursive: true });

    const listRes = await runCliAsync(["install-plugin", "--list-clients", "--json"], fakeEnv);
    assert.equal(listRes.status, 0, listRes.stderr);
    const parsedList = JSON.parse(listRes.stdout);
    assert.equal(parsedList.ok, true);
    assert.equal(parsedList.clients.length, EXPECTED_CLIENT_IDS.length);

    const dryCli = await runCliAsync(["install-plugin", "--client", "detected", "--dry-run", "--json"], fakeEnv);
    assert.equal(dryCli.status, 1);
    const parsedDry = JSON.parse(dryCli.stdout);
    assert.equal(parsedDry.dryRun, true);
    assert.equal(parsedDry.targets.length, 1);
    assert.equal(parsedDry.targets[0].id, "claude");
    assert.equal(fs.existsSync(path.join(fakeHome, ".claude.json")), false);

    const runCli = await runCliAsync(["install-plugin", "--client", "claude", "--yes", "--json"], fakeEnv);
    assert.equal(runCli.status, 0, runCli.stderr);
    const parsedInstall = JSON.parse(runCli.stdout);
    assert.equal(parsedInstall.ok, true);
    assert.equal(fs.existsSync(path.join(fakeHome, ".claude.json")), true);
    assert.equal(fs.existsSync(path.join(fakeHome, ".claude", "skills", "aisg", "SKILL.md")), true);
  } finally {
    fs.rmSync(fakeHome, { recursive: true, force: true });
  }
});

test("Updated Stage 8 skill and documentation stay free of secrets, em-dashes, and emojis", () => {
  const files = [
    path.join(PROJECT_ROOT, "skills", "aisg", "SKILL.md"),
    path.join(PROJECT_ROOT, "README.md"),
    path.join(PROJECT_ROOT, "docs", "BEGINNER-GUIDE.md")
  ];

  const emojiRegex = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u;
  for (const filePath of files) {
    const content = fs.readFileSync(filePath, "utf8");
    const leaks = findPotentialUnredactedSecrets(content);
    assert.equal(leaks.length, 0, `Unredacted secret pattern found in ${filePath}`);
    assert.equal(content.includes("\u2014"), false, `Em-dash found in ${filePath}`);
    assert.equal(emojiRegex.test(content), false, `Emoji found in ${filePath}`);
  }
});
