import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const CORE_COPY_DIRS = ["rules", "skills", "src", "templates"];
const CORE_COPY_FILES = ["package.json", "LICENSE", "README.md", "mcp_config.json"];

const CLIENT_ALIASES = new Map([
  ["dsh", "deepseek-harness"],
  ["deepseek", "deepseek-harness"],
  ["blackboxai", "blackbox"],
  ["copilot", "vscode"],
  ["vscode-copilot", "vscode"],
  ["github-copilot", "vscode"],
  ["gemini", "gemini-cli"],
  ["claudecode", "claude"],
  ["opencode-ai", "opencode"],
  ["hermes-agent", "hermes"],
  ["kilocode", "kilo"],
  ["droid", "factory"]
]);

export function getAisgCoreDir({ homeDir = os.homedir() } = {}) {
  return path.join(homeDir, ".aisg", "core");
}

function getAppDataDir({ platform = process.platform, homeDir = os.homedir(), env = process.env } = {}) {
  if (platform === "win32") {
    return env.APPDATA || path.join(homeDir, "AppData", "Roaming");
  }
  return path.join(homeDir, ".config");
}

function replaceOrCreateRealDir(targetDir) {
  if (fs.existsSync(targetDir)) {
    const lstat = fs.lstatSync(targetDir);
    if (lstat.isSymbolicLink()) {
      fs.unlinkSync(targetDir);
    }
  }
  fs.mkdirSync(targetDir, { recursive: true });
}

/**
 * Copies the portable AiSG runtime core into a stable user directory (~/.aisg/core).
 */
export function copyAisgCoreBundle(sourceDir, coreTargetDir) {
  replaceOrCreateRealDir(coreTargetDir);
  const copied = [];
  for (const dirName of CORE_COPY_DIRS) {
    const src = path.join(sourceDir, dirName);
    const dst = path.join(coreTargetDir, dirName);
    if (fs.existsSync(src)) {
      fs.cpSync(src, dst, { recursive: true, force: true });
      copied.push(dirName);
    }
  }
  for (const fileName of CORE_COPY_FILES) {
    const src = path.join(sourceDir, fileName);
    const dst = path.join(coreTargetDir, fileName);
    if (fs.existsSync(src)) {
      fs.copyFileSync(src, dst);
      copied.push(fileName);
    }
  }
  return copied;
}

/**
 * Copies skills/aisg (including references) as a real directory to the client's skill folder.
 */
export function copyAisgSkillDir(sourceDir, skillDestDir) {
  const srcSkill = path.join(sourceDir, "skills", "aisg");
  if (!fs.existsSync(srcSkill)) {
    throw new Error(`Missing source skill directory: ${srcSkill}`);
  }
  replaceOrCreateRealDir(path.dirname(skillDestDir));
  replaceOrCreateRealDir(skillDestDir);
  fs.cpSync(srcSkill, skillDestDir, { recursive: true, force: true });
  return skillDestDir;
}

function backupExistingFile(filePath) {
  if (!fs.existsSync(filePath)) return null;
  const bakPath = `${filePath}.bak`;
  fs.copyFileSync(filePath, bakPath);
  return bakPath;
}

function hasJsonCommentsOutsideStrings(rawText) {
  let inString = false;
  let escaped = false;
  for (let i = 0; i < rawText.length; i += 1) {
    const ch = rawText[i];
    const next = rawText[i + 1];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      continue;
    }
    if (ch === "/" && (next === "/" || next === "*")) {
      return true;
    }
  }
  return false;
}

function ensurePlainObject(parent, key) {
  if (!parent[key] || typeof parent[key] !== "object" || Array.isArray(parent[key])) {
    parent[key] = {};
  }
  return parent[key];
}

/**
 * Safely adds or updates only the "aisg" entry inside JSON MCP configuration files.
 */
export function mergeJsonMcpConfig({ filePath, format, mcpServerPath }) {
  const entryByFormat = {
    mcpServers: { command: "node", args: [mcpServerPath] },
    vscode_servers: { type: "stdio", command: "node", args: [mcpServerPath] },
    opencode_mcp: { type: "local", command: ["node", mcpServerPath], enabled: true },
    zcode_mcp: { command: "node", args: [mcpServerPath] },
    kilo_mcp: { type: "local", command: ["node", mcpServerPath], enabled: true },
    zed_context_servers: { command: { path: "node", args: [mcpServerPath] } }
  };
  const aisgEntry = entryByFormat[format];
  if (!aisgEntry) {
    throw new Error(`Unsupported JSON MCP format: ${format}`);
  }

  let rootObj = {};
  if (fs.existsSync(filePath)) {
    const raw = fs.readFileSync(filePath, "utf8");
    if (raw.trim()) {
      if (hasJsonCommentsOutsideStrings(raw)) {
        return {
          ok: false,
          skippedManual: true,
          filePath,
          reason: "Existing config contains comments (JSONC); refusing to strip user comments automatically.",
          snippet: JSON.stringify({ aisg: aisgEntry }, null, 2)
        };
      }
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch (err) {
        return {
          ok: false,
          invalidExisting: true,
          filePath,
          reason: `Invalid JSON in existing config (${err.message}); refusing to overwrite.`
        };
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return {
          ok: false,
          invalidExisting: true,
          filePath,
          reason: "Existing config is not a JSON object; refusing to overwrite."
        };
      }
      rootObj = parsed;
    }
  }

  const backupPath = backupExistingFile(filePath);
  if (format === "mcpServers") {
    ensurePlainObject(rootObj, "mcpServers").aisg = aisgEntry;
  } else if (format === "vscode_servers") {
    ensurePlainObject(rootObj, "servers").aisg = aisgEntry;
  } else if (format === "opencode_mcp" || format === "zcode_mcp") {
    const mcp = ensurePlainObject(rootObj, "mcp");
    ensurePlainObject(mcp, "servers").aisg = aisgEntry;
  } else if (format === "kilo_mcp") {
    ensurePlainObject(rootObj, "mcp").aisg = aisgEntry;
  } else if (format === "zed_context_servers") {
    ensurePlainObject(rootObj, "context_servers").aisg = aisgEntry;
  }

  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, `${JSON.stringify(rootObj, null, 2)}\n`, "utf8");
  return { ok: true, filePath, backupPath };
}

/**
 * Safely inserts or replaces only [mcp_servers.aisg] inside TOML configs (e.g. Codex config.toml).
 */
export function mergeTomlMcpConfig({ filePath, mcpServerPath }) {
  const newBlock = [
    "[mcp_servers.aisg]",
    'command = "node"',
    `args = [${JSON.stringify(mcpServerPath)}]`
  ];

  if (!fs.existsSync(filePath)) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, `${newBlock.join("\n")}\n`, "utf8");
    return { ok: true, filePath, backupPath: null };
  }

  const raw = fs.readFileSync(filePath, "utf8");
  const lines = raw.split(/\r?\n/);
  const headerRe = /^\s*\[\s*([^\]]+?)\s*\](?:\s*#.*)?$/;

  let startIdx = -1;
  let endIdx = lines.length;
  for (let i = 0; i < lines.length; i += 1) {
    const m = lines[i].match(headerRe);
    if (!m) continue;
    if (startIdx !== -1) {
      endIdx = i;
      break;
    }
    if (m[1] === "mcp_servers.aisg") {
      startIdx = i;
    }
  }

  const backupPath = backupExistingFile(filePath);
  let nextLines;
  if (startIdx !== -1) {
    nextLines = [...lines.slice(0, startIdx), ...newBlock, "", ...lines.slice(endIdx)];
  } else {
    const trimmed = [...lines];
    while (trimmed.length > 0 && trimmed[trimmed.length - 1].trim() === "") trimmed.pop();
    nextLines = trimmed.length > 0 ? [...trimmed, "", ...newBlock] : newBlock;
  }

  fs.writeFileSync(filePath, `${nextLines.join("\n").replace(/\n{3,}/g, "\n\n")}\n`, "utf8");
  return { ok: true, filePath, backupPath };
}

/**
 * Safely inserts or updates a server entry under a root YAML mapping (Hermes or Goose).
 */
export function mergeYamlMcpConfig({ filePath, rootKey, mcpServerPath, flavor }) {
  const escapedServer = JSON.stringify(mcpServerPath);
  const subLines = flavor === "goose"
    ? [
        "  aisg:",
        "    name: AiSG Security Gate",
        "    type: stdio",
        "    cmd: node",
        "    args:",
        `      - ${escapedServer}`,
        "    enabled: true",
        "    timeout: 180"
      ]
    : [
        "  aisg:",
        '    command: "node"',
        "    args:",
        `      - ${escapedServer}`
      ];

  if (!fs.existsSync(filePath)) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, `${rootKey}:\n${subLines.join("\n")}\n`, "utf8");
    return { ok: true, filePath, backupPath: null };
  }

  const raw = fs.readFileSync(filePath, "utf8");
  const lines = raw.split(/\r?\n/);
  const rootInlineEmptyRe = new RegExp(`^${rootKey}:\\s*\\{\\s*\\}\\s*(#.*)?$`);
  const rootBlockRe = new RegExp(`^${rootKey}:\\s*(#.*)?$`);

  let rootIdx = -1;
  let rootInlineEmpty = false;
  for (let i = 0; i < lines.length; i += 1) {
    if (rootInlineEmptyRe.test(lines[i])) {
      rootIdx = i;
      rootInlineEmpty = true;
      break;
    }
    if (rootBlockRe.test(lines[i])) {
      rootIdx = i;
      break;
    }
    if (new RegExp(`^${rootKey}:\\s*\\S`).test(lines[i])) {
      return {
        ok: false,
        skippedManual: true,
        filePath,
        reason: `Unsupported inline YAML value under '${rootKey}:'; refusing to alter existing YAML automatically.`,
        snippet: `${rootKey}:\n${subLines.join("\n")}`
      };
    }
  }

  const backupPath = backupExistingFile(filePath);
  let nextLines;
  if (rootIdx === -1) {
    const trimmed = [...lines];
    while (trimmed.length > 0 && trimmed[trimmed.length - 1].trim() === "") trimmed.pop();
    nextLines = trimmed.length > 0 ? [...trimmed, "", `${rootKey}:`, ...subLines] : [`${rootKey}:`, ...subLines];
  } else if (rootInlineEmpty) {
    nextLines = [...lines.slice(0, rootIdx), `${rootKey}:`, ...subLines, ...lines.slice(rootIdx + 1)];
  } else {
    let rootEnd = lines.length;
    for (let i = rootIdx + 1; i < lines.length; i += 1) {
      const l = lines[i];
      if (/^[A-Za-z0-9_-]+:/.test(l)) {
        rootEnd = i;
        break;
      }
    }
    let aisgStart = -1;
    let aisgEnd = rootEnd;
    for (let i = rootIdx + 1; i < rootEnd; i += 1) {
      if (aisgStart === -1 && /^\s{2}aisg:\s*(#.*)?$/.test(lines[i])) {
        aisgStart = i;
      } else if (aisgStart !== -1 && /^\s{2}[A-Za-z0-9_-]+:/.test(lines[i])) {
        aisgEnd = i;
        break;
      }
    }
    if (aisgStart !== -1) {
      nextLines = [...lines.slice(0, aisgStart), ...subLines, ...lines.slice(aisgEnd)];
    } else {
      let insertAt = rootEnd;
      while (insertAt > rootIdx + 1 && lines[insertAt - 1].trim() === "") insertAt -= 1;
      nextLines = [...lines.slice(0, insertAt), ...subLines, ...lines.slice(insertAt)];
    }
  }

  fs.writeFileSync(filePath, `${nextLines.join("\n").replace(/\n{3,}/g, "\n\n")}\n`, "utf8");
  return { ok: true, filePath, backupPath };
}

function mergeDeepseekCordisYaml({ filePath, mcpServerPath }) {
  const escaped = JSON.stringify(mcpServerPath);
  const pluginEntry = [
    "    - id: aisg-mcp",
    "      name: '@deepseek-ai/dsh-mcp-client'",
    "      config:",
    "        serverName: aisg",
    "        transport: stdio",
    "        command: node",
    "        args:",
    `          - ${escaped}`
  ];

  if (!fs.existsSync(filePath)) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, `- insert:\n${pluginEntry.join("\n")}\n`, "utf8");
    return { ok: true, filePath, backupPath: null };
  }

  const raw = fs.readFileSync(filePath, "utf8");
  if (/id:\s*aisg-mcp\b/.test(raw)) {
    return { ok: true, filePath, backupPath: null, alreadyConfigured: true };
  }
  const lines = raw.split(/\r?\n/);
  const insertIdx = lines.findIndex((l) => /^-\s+insert:\s*$/.test(l));
  const backupPath = backupExistingFile(filePath);
  let nextLines;
  if (insertIdx !== -1) {
    nextLines = [...lines.slice(0, insertIdx + 1), ...pluginEntry, ...lines.slice(insertIdx + 1)];
  } else {
    const trimmed = [...lines];
    while (trimmed.length > 0 && trimmed[trimmed.length - 1].trim() === "") trimmed.pop();
    nextLines = [...trimmed, "", "- insert:", ...pluginEntry];
  }
  fs.writeFileSync(filePath, `${nextLines.join("\n")}\n`, "utf8");
  return { ok: true, filePath, backupPath };
}

function formatSnippet(id, mcpServerPath) {
  if (id === "deepseek-harness") {
    return [
      "# DeepSeek Harness Settings -> MCP or ~/.dsh/profiles/<profile>/cordis.patch.yml",
      "- insert:",
      "    - id: aisg-mcp",
      "      name: '@deepseek-ai/dsh-mcp-client'",
      "      config:",
      "        serverName: aisg",
      "        transport: stdio",
      "        command: node",
      "        args:",
      `          - ${JSON.stringify(mcpServerPath)}`
    ].join("\n");
  }
  return JSON.stringify(
    {
      mcpServers: {
        aisg: { command: "node", args: [mcpServerPath] }
      }
    },
    null,
    2
  );
}

/**
 * Returns adapter definitions for all supported AI editors and CLIs.
 */
export function buildClientRegistry({ homeDir = os.homedir(), platform = process.platform, env = process.env, projectDir = null, profile = null } = {}) {
  const appData = getAppDataDir({ platform, homeDir, env });
  const proj = projectDir ? path.resolve(projectDir) : process.cwd();
  const useProj = (p) => path.join(proj, ...p);
  const useHome = (p) => path.join(homeDir, ...p);

  return [
    {
      id: "antigravity",
      name: "Antigravity",
      tier: "bundle",
      supportsProjectScope: false,
      detectPaths: [useHome([".gemini", "config", "plugins"])],
      getTargets: () => ({
        skillDir: useHome([".gemini", "config", "plugins", "aisg", "skills", "aisg"]),
        mcpPath: useHome([".gemini", "config", "plugins", "aisg", "mcp_config.json"]),
        bundleDir: useHome([".gemini", "config", "plugins", "aisg"])
      })
    },
    {
      id: "claude",
      name: "Claude Code",
      tier: "auto",
      mcpType: "json",
      mcpFormat: "mcpServers",
      supportsProjectScope: true,
      detectPaths: [useHome([".claude"]), useHome([".claude.json"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".claude", "skills", "aisg"]), mcpPath: useProj([".mcp.json"]) }
        : { skillDir: useHome([".claude", "skills", "aisg"]), mcpPath: useHome([".claude.json"]) }
    },
    {
      id: "gemini-cli",
      name: "Gemini CLI",
      tier: "auto",
      mcpType: "json",
      mcpFormat: "mcpServers",
      supportsProjectScope: true,
      detectPaths: [useHome([".gemini", "settings.json"]), useHome([".gemini", "skills"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".gemini", "skills", "aisg"]), mcpPath: useProj([".gemini", "settings.json"]) }
        : { skillDir: useHome([".gemini", "skills", "aisg"]), mcpPath: useHome([".gemini", "settings.json"]) }
    },
    {
      id: "codex",
      name: "OpenAI Codex CLI",
      tier: "auto",
      mcpType: "toml",
      supportsProjectScope: true,
      detectPaths: [useHome([".codex"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".agents", "skills", "aisg"]), mcpPath: useProj([".codex", "config.toml"]) }
        : { skillDir: useHome([".agents", "skills", "aisg"]), mcpPath: useHome([".codex", "config.toml"]) }
    },
    {
      id: "cursor",
      name: "Cursor",
      tier: "auto",
      mcpType: "json",
      mcpFormat: "mcpServers",
      supportsProjectScope: true,
      detectPaths: [useHome([".cursor"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".cursor", "skills", "aisg"]), mcpPath: useProj([".cursor", "mcp.json"]) }
        : { skillDir: useHome([".cursor", "skills", "aisg"]), mcpPath: useHome([".cursor", "mcp.json"]) }
    },
    {
      id: "opencode",
      name: "OpenCode",
      tier: "auto",
      mcpType: "json",
      mcpFormat: "opencode_mcp",
      supportsProjectScope: true,
      detectPaths: [useHome([".config", "opencode"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".opencode", "skills", "aisg"]), mcpPath: useProj(["opencode.json"]) }
        : { skillDir: useHome([".config", "opencode", "skills", "aisg"]), mcpPath: useHome([".config", "opencode", "opencode.json"]) }
    },
    {
      id: "qoder",
      name: "Qoder",
      tier: "auto",
      mcpType: "json",
      mcpFormat: "mcpServers",
      supportsProjectScope: true,
      detectPaths: [useHome([".qoder"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".qoder", "skills", "aisg"]), mcpPath: useProj([".qoder", "settings.json"]) }
        : { skillDir: useHome([".qoder", "skills", "aisg"]), mcpPath: useHome([".qoder", "settings.json"]) }
    },
    {
      id: "blackbox",
      name: "Blackbox AI",
      tier: "auto",
      mcpType: "json",
      mcpFormat: "mcpServers",
      supportsProjectScope: true,
      detectPaths: [useHome([".blackbox"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".blackbox", "skills", "aisg"]), mcpPath: useHome([".blackbox", "mcp.json"]) }
        : { skillDir: useHome([".blackbox", "skills", "aisg"]), mcpPath: useHome([".blackbox", "mcp.json"]) }
    },
    {
      id: "zcode",
      name: "ZCode",
      tier: "auto",
      mcpType: "json",
      mcpFormat: "zcode_mcp",
      supportsProjectScope: false,
      detectPaths: [useHome([".zcode"])],
      getTargets: () => ({
        skillDir: useHome([".zcode", "skills", "aisg"]),
        mcpPath: useHome([".zcode", "cli", "config.json"])
      })
    },
    {
      id: "hermes",
      name: "Hermes Agent",
      tier: "auto",
      mcpType: "yaml",
      yamlRootKey: "mcp_servers",
      yamlFlavor: "hermes",
      supportsProjectScope: false,
      detectPaths: [useHome([".hermes"])],
      getTargets: () => ({
        skillDir: useHome([".hermes", "skills", "aisg"]),
        mcpPath: useHome([".hermes", "config.yaml"])
      })
    },
    {
      id: "deepcode",
      name: "DeepCode CLI",
      tier: "auto",
      mcpType: "json",
      mcpFormat: "mcpServers",
      supportsProjectScope: true,
      detectPaths: [useHome([".deepcode"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".agents", "skills", "aisg"]), mcpPath: useProj([".deepcode", "settings.json"]) }
        : { skillDir: useHome([".agents", "skills", "aisg"]), mcpPath: useHome([".deepcode", "settings.json"]) }
    },
    {
      id: "windsurf",
      name: "Windsurf",
      tier: "auto",
      mcpType: "json",
      mcpFormat: "mcpServers",
      supportsProjectScope: true,
      detectPaths: [useHome([".codeium", "windsurf"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".windsurf", "skills", "aisg"]), mcpPath: useHome([".codeium", "windsurf", "mcp_config.json"]) }
        : { skillDir: useHome([".codeium", "windsurf", "skills", "aisg"]), mcpPath: useHome([".codeium", "windsurf", "mcp_config.json"]) }
    },
    {
      id: "vscode",
      name: "GitHub Copilot / VS Code",
      tier: "auto",
      mcpType: "json",
      mcpFormat: "mcpServers",
      projectMcpFormat: "vscode_servers",
      supportsProjectScope: true,
      detectPaths: [useHome([".copilot"]), useHome([".vscode"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".agents", "skills", "aisg"]), mcpPath: useProj([".vscode", "mcp.json"]) }
        : { skillDir: useHome([".agents", "skills", "aisg"]), mcpPath: useHome([".copilot", "mcp-config.json"]) }
    },
    {
      id: "factory",
      name: "Factory Droid",
      tier: "auto",
      mcpType: "json",
      mcpFormat: "mcpServers",
      supportsProjectScope: true,
      detectPaths: [useHome([".factory"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".factory", "skills", "aisg"]), mcpPath: useProj([".factory", "mcp.json"]) }
        : { skillDir: useHome([".factory", "skills", "aisg"]), mcpPath: useHome([".factory", "mcp.json"]) }
    },
    {
      id: "kilo",
      name: "Kilo Code",
      tier: "auto",
      mcpType: "json",
      mcpFormat: "kilo_mcp",
      supportsProjectScope: true,
      detectPaths: [useHome([".config", "kilo"]), useHome([".kilo"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".kilo", "skills", "aisg"]), mcpPath: useProj([".kilo", "kilo.jsonc"]) }
        : { skillDir: useHome([".kilo", "skills", "aisg"]), mcpPath: useHome([".config", "kilo", "kilo.jsonc"]) }
    },
    {
      id: "goose",
      name: "Goose",
      tier: "auto",
      mcpType: "yaml",
      yamlRootKey: "extensions",
      yamlFlavor: "goose",
      supportsProjectScope: false,
      detectPaths: [path.join(appData, "Block", "goose", "config"), useHome([".config", "goose"])],
      getTargets: () => ({
        skillDir: useHome([".agents", "skills", "aisg"]),
        mcpPath: platform === "win32"
          ? path.join(appData, "Block", "goose", "config", "config.yaml")
          : useHome([".config", "goose", "config.yaml"])
      })
    },
    {
      id: "zed",
      name: "Zed Editor",
      tier: "auto",
      mcpType: "json",
      mcpFormat: "zed_context_servers",
      supportsProjectScope: false,
      detectPaths: [path.join(appData, "Zed"), useHome([".config", "zed"])],
      getTargets: () => ({
        skillDir: useHome([".agents", "skills", "aisg"]),
        mcpPath: platform === "win32"
          ? path.join(appData, "Zed", "settings.json")
          : useHome([".config", "zed", "settings.json"])
      })
    },
    {
      id: "deepseek-harness",
      name: "DeepSeek Harness (dsh)",
      tier: profile ? "auto" : "snippet",
      mcpType: profile ? "dsh_yaml" : null,
      supportsProjectScope: false,
      detectPaths: [useHome([".dsh"])],
      getTargets: () => ({
        skillDir: useHome([".dsh", "skills", "aisg"]),
        mcpPath: profile ? useHome([".dsh", "profiles", profile, "cordis.patch.yml"]) : null
      })
    },
    {
      id: "kimi",
      name: "Kimi Code CLI",
      tier: "snippet",
      supportsProjectScope: false,
      detectPaths: [useHome([".kimi"])],
      getTargets: () => ({
        skillDir: useHome([".kimi", "skills", "aisg"]),
        mcpPath: null
      })
    },
    {
      id: "cline",
      name: "Cline",
      tier: "snippet",
      supportsProjectScope: true,
      detectPaths: [useHome([".cline"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".agents", "skills", "aisg"]), mcpPath: null }
        : { skillDir: useHome([".agents", "skills", "aisg"]), mcpPath: null }
    },
    {
      id: "roo",
      name: "Roo Code",
      tier: "snippet",
      supportsProjectScope: true,
      detectPaths: [useHome([".roo"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".agents", "skills", "aisg"]), mcpPath: null }
        : { skillDir: useHome([".agents", "skills", "aisg"]), mcpPath: null }
    },
    {
      id: "trae",
      name: "Trae IDE",
      tier: "snippet",
      supportsProjectScope: true,
      detectPaths: [useHome([".trae"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".agents", "skills", "aisg"]), mcpPath: null }
        : { skillDir: useHome([".agents", "skills", "aisg"]), mcpPath: null }
    },
    {
      id: "amp",
      name: "Amp",
      tier: "skill_bundle_mcp",
      supportsProjectScope: true,
      detectPaths: [useHome([".config", "amp"])],
      getTargets: (scope) => scope === "project"
        ? { skillDir: useProj([".agents", "skills", "aisg"]), mcpPath: useProj([".agents", "skills", "aisg", "mcp.json"]) }
        : { skillDir: useHome([".agents", "skills", "aisg"]), mcpPath: useHome([".agents", "skills", "aisg", "mcp.json"]) }
    }
  ];
}

export function listSupportedClients(options = {}) {
  const registry = buildClientRegistry(options);
  return registry.map((client) => ({
    id: client.id,
    name: client.name,
    tier: client.tier,
    supportsProjectScope: client.supportsProjectScope,
    detected: client.detectPaths.some((p) => fs.existsSync(p))
  }));
}

export function resolveRequestedClients(clientFlag, options = {}) {
  const registry = buildClientRegistry(options);
  const byId = new Map(registry.map((c) => [c.id, c]));
  const raw = String(clientFlag || "antigravity").trim().toLowerCase();

  if (raw === "all") return registry;
  if (raw === "detected") {
    return registry.filter((c) => c.detectPaths.some((p) => fs.existsSync(p)));
  }

  const tokens = raw.split(",").map((t) => t.trim()).filter(Boolean);
  const selected = [];
  const seen = new Set();
  for (const token of tokens) {
    const canonical = CLIENT_ALIASES.get(token) || token;
    const adapter = byId.get(canonical);
    if (!adapter) {
      throw new Error(`Unknown AI client '${token}'. Run 'aisg install-plugin --list-clients' to see all supported clients.`);
    }
    if (!seen.has(canonical)) {
      seen.add(canonical);
      selected.push(adapter);
    }
  }
  return selected;
}

export function installToClientAdapter({ adapter, sourceDir, coreDir, scope = "global" }) {
  const effectiveScope = scope === "project" && adapter.supportsProjectScope ? "project" : "global";
  const targets = adapter.getTargets(effectiveScope);
  const mcpServerPath = path.join(coreDir, "src", "mcp", "server.js");

  copyAisgSkillDir(sourceDir, targets.skillDir);

  if (adapter.tier === "skill_bundle_mcp") {
    const mcpRes = mergeJsonMcpConfig({
      filePath: targets.mcpPath,
      format: "mcpServers",
      mcpServerPath
    });
    return { id: adapter.id, name: adapter.name, scope: effectiveScope, skillDir: targets.skillDir, mcpResult: mcpRes };
  }

  if (adapter.tier === "snippet") {
    return {
      id: adapter.id,
      name: adapter.name,
      scope: effectiveScope,
      skillDir: targets.skillDir,
      mcpResult: { ok: true, manualSnippetRequired: true, snippet: formatSnippet(adapter.id, mcpServerPath) }
    };
  }

  let mcpResult;
  if (adapter.mcpType === "json") {
    const format = effectiveScope === "project" && adapter.projectMcpFormat ? adapter.projectMcpFormat : adapter.mcpFormat;
    mcpResult = mergeJsonMcpConfig({ filePath: targets.mcpPath, format, mcpServerPath });
  } else if (adapter.mcpType === "toml") {
    mcpResult = mergeTomlMcpConfig({ filePath: targets.mcpPath, mcpServerPath });
  } else if (adapter.mcpType === "yaml") {
    mcpResult = mergeYamlMcpConfig({
      filePath: targets.mcpPath,
      rootKey: adapter.yamlRootKey,
      flavor: adapter.yamlFlavor,
      mcpServerPath
    });
  } else if (adapter.mcpType === "dsh_yaml") {
    mcpResult = mergeDeepseekCordisYaml({ filePath: targets.mcpPath, mcpServerPath });
  }

  return {
    id: adapter.id,
    name: adapter.name,
    scope: effectiveScope,
    skillDir: targets.skillDir,
    mcpResult
  };
}
