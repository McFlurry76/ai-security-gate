import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import {
  copyAisgCoreBundle,
  getAisgCoreDir,
  installToClientAdapter,
  listSupportedClients,
  resolveRequestedClients
} from "./clients.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const AISG_ROOT_DIR = path.resolve(__dirname, "..", "..");

const PLUGIN_COPY_DIRS = ["assets", "rules", "skills", "src", "templates"];
const PLUGIN_COPY_FILES = ["plugin.json", "mcp_config.json", "package.json", "README.md", "LICENSE"];

function promptApproval(questionText) {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });
  return new Promise((resolve) => {
    rl.question(questionText, (ans) => {
      rl.close();
      const norm = ans.trim().toLowerCase();
      resolve(norm === "y" || norm === "ya" || norm === "yes");
    });
  });
}

export function getDefaultPluginTargetDir(options = {}) {
  const homeDir = options.homeDir || os.homedir();
  return path.join(homeDir, ".gemini", "config", "plugins", "aisg");
}

/**
 * Copies the AiSG plugin bundle into the Antigravity plugins folder as a real directory copy.
 */
export async function installPluginToAntigravity(options = {}) {
  const sourceDir = path.resolve(options.sourceDir || AISG_ROOT_DIR);
  const targetDir = path.resolve(options.targetDir || getDefaultPluginTargetDir(options));

  if (options.dryRun) {
    return {
      ok: false,
      dryRun: true,
      requiresApproval: true,
      sourceDir,
      targetDir,
      message: `Planned AiSG plugin installation from ${sourceDir} to ${targetDir}.`
    };
  }

  let approved = Boolean(options.yes);
  if (!approved) {
    if (typeof options.confirmFn === "function") {
      approved = await options.confirmFn({ sourceDir, targetDir });
    } else if (process.stdin.isTTY) {
      approved = await promptApproval(`Copy the AiSG plugin bundle into "${targetDir}"? [y/N]: `);
    }
  }

  if (!approved) {
    return {
      ok: false,
      declined: true,
      requiresApproval: true,
      sourceDir,
      targetDir,
      message: "Plugin installation canceled because explicit user approval was not given."
    };
  }

  // Always copy as real directories because Windows Antigravity skips directory junctions.
  if (fs.existsSync(targetDir)) {
    const lstat = fs.lstatSync(targetDir);
    if (lstat.isSymbolicLink()) {
      fs.unlinkSync(targetDir);
    }
  }
  fs.mkdirSync(targetDir, { recursive: true });

  const copiedItems = [];
  for (const dirName of PLUGIN_COPY_DIRS) {
    const srcPath = path.join(sourceDir, dirName);
    const dstPath = path.join(targetDir, dirName);
    if (fs.existsSync(srcPath)) {
      fs.cpSync(srcPath, dstPath, { recursive: true, force: true });
      copiedItems.push(dirName);
    }
  }

  for (const fileName of PLUGIN_COPY_FILES) {
    const srcPath = path.join(sourceDir, fileName);
    const dstPath = path.join(targetDir, fileName);
    if (fs.existsSync(srcPath)) {
      fs.copyFileSync(srcPath, dstPath);
      copiedItems.push(fileName);
    }
  }

  return {
    ok: true,
    sourceDir,
    targetDir,
    copiedItems,
    message: `AiSG plugin bundle copied successfully to ${targetDir}.`
  };
}

/**
 * Copies the AiSG GitHub Actions workflow template into .github/workflows/aisg-gate.yml in the target project.
 */
export async function initGithubActionsWorkflow({
  targetDir,
  sourceWorkflow = path.join(AISG_ROOT_DIR, "templates", "github-actions", "aisg-gate.yml"),
  force = false,
  yes = false,
  dryRun = false,
  confirmFn = null
}) {
  const absTarget = path.resolve(targetDir);
  if (!fs.existsSync(absTarget) || !fs.statSync(absTarget).isDirectory()) {
    throw new Error(`Target project directory not found: ${absTarget}`);
  }
  if (!fs.existsSync(sourceWorkflow)) {
    throw new Error(`GitHub Actions workflow template not found: ${sourceWorkflow}`);
  }

  const workflowsDir = path.join(absTarget, ".github", "workflows");
  const destFile = path.join(workflowsDir, "aisg-gate.yml");
  const alreadyExists = fs.existsSync(destFile);

  if (alreadyExists && !force) {
    return {
      ok: false,
      alreadyExists: true,
      destFile,
      message: "File .github/workflows/aisg-gate.yml already exists; add --force to overwrite it."
    };
  }

  if (dryRun) {
    return {
      ok: false,
      dryRun: true,
      requiresApproval: true,
      destFile,
      message: `Planned copying GitHub Actions workflow to ${destFile}.`
    };
  }

  let approved = Boolean(yes);
  if (!approved) {
    if (typeof confirmFn === "function") {
      approved = await confirmFn({ destFile });
    } else if (process.stdin.isTTY) {
      approved = await promptApproval(`Add the AiSG GitHub guard workflow file to "${destFile}"? [y/N]: `);
    }
  }

  if (!approved) {
    return {
      ok: false,
      declined: true,
      requiresApproval: true,
      destFile,
      message: "GitHub workflow copy canceled because explicit user approval was not given."
    };
  }

  fs.mkdirSync(workflowsDir, { recursive: true });
  fs.copyFileSync(sourceWorkflow, destFile);
  return {
    ok: true,
    destFile,
    message: `AiSG GitHub guard workflow copied successfully to ${destFile}.`
  };
}

export { listSupportedClients };

function formatTargetSummaryLine(target) {
  if (target.id === "antigravity") {
    return `- ${target.name} (${target.id}): bundle -> ${target.pluginDir}`;
  }
  const mcpDesc = target.mcpPath ? `, MCP -> ${target.mcpPath}` : " (manual MCP snippet)";
  return `- ${target.name} (${target.id}, ${target.scope}): skill -> ${target.skillDir}${mcpDesc}`;
}

function buildInstallSummaryMessage({ coreDir, results, manualSnippets, failedClients }) {
  const lines = [];
  if (coreDir) {
    lines.push(`Shared AiSG runtime installed at ${coreDir}.`);
  }
  for (const item of results) {
    if (item.id === "antigravity") {
      lines.push(`- ${item.name} (${item.id}): ${item.ok ? `installed at ${item.pluginDir}` : item.message}`);
      continue;
    }
    const mcp = item.mcpResult || {};
    if (!item.ok) {
      lines.push(`- ${item.name} (${item.id}): skill copied to ${item.skillDir}, MCP failed (${mcp.reason || "error"}).`);
    } else if (mcp.manualSnippetRequired || mcp.skippedManual) {
      lines.push(`- ${item.name} (${item.id}): skill copied to ${item.skillDir}, MCP needs manual paste${mcp.filePath ? ` into ${mcp.filePath}` : ""}.`);
    } else {
      const backupNote = mcp.backupPath ? ` (backup: ${mcp.backupPath})` : "";
      lines.push(`- ${item.name} (${item.id}): skill -> ${item.skillDir}, MCP -> ${mcp.filePath}${backupNote}`);
    }
  }
  for (const entry of manualSnippets) {
    lines.push("");
    lines.push(`[Manual MCP snippet for ${entry.name}${entry.reason ? `: ${entry.reason}` : ""}]`);
    lines.push(entry.snippet);
  }
  if (failedClients.length > 0) {
    lines.push("");
    lines.push(`Completed with ${failedClients.length} client config error(s). Existing broken files were left untouched.`);
  }
  return lines.join("\n");
}

/**
 * Installs AiSG skills and MCP server configuration to Antigravity or any supported AI client.
 */
export async function installPlugins(options = {}) {
  const scope = String(options.scope || "global").trim().toLowerCase();
  if (scope !== "global" && scope !== "project") {
    return {
      ok: false,
      message: `Unsupported install scope '${options.scope}'. Use 'global' or 'project'.`
    };
  }

  const rawClient = options.client ? String(options.client).trim() : "";
  if ((!rawClient || rawClient.toLowerCase() === "antigravity") && scope === "global") {
    return installPluginToAntigravity(options);
  }
  if (rawClient.toLowerCase() === "antigravity" && scope === "project") {
    return {
      ok: false,
      message: "Antigravity plugin installation only supports global scope."
    };
  }

  const sourceDir = path.resolve(options.sourceDir || AISG_ROOT_DIR);
  const homeDir = options.homeDir || os.homedir();
  const projectDir = path.resolve(options.projectDir || process.cwd());
  const antigravityTargetDir = path.resolve(options.targetDir || getDefaultPluginTargetDir({ homeDir }));

  let adapters;
  try {
    adapters = resolveRequestedClients(rawClient, {
      homeDir,
      platform: options.platform,
      env: options.env,
      projectDir,
      profile: options.profile
    });
  } catch (err) {
    return {
      ok: false,
      message: err.message
    };
  }

  if (adapters.length === 0) {
    return {
      ok: false,
      noClientsDetected: true,
      detected: [],
      targets: [],
      message: "No supported AI clients were detected on this machine. Run 'aisg install-plugin --list-clients' and pass --client <name>."
    };
  }

  const hasNonAntigravity = adapters.some((adapter) => adapter.id !== "antigravity");
  const coreDir = hasNonAntigravity ? getAisgCoreDir({ homeDir }) : null;
  const plannedTargets = adapters.map((adapter) => {
    if (adapter.id === "antigravity") {
      return {
        id: adapter.id,
        name: adapter.name,
        scope: "global",
        pluginDir: antigravityTargetDir
      };
    }
    const effectiveScope = scope === "project" && adapter.supportsProjectScope ? "project" : "global";
    const targets = adapter.getTargets(effectiveScope);
    return {
      id: adapter.id,
      name: adapter.name,
      scope: effectiveScope,
      skillDir: targets.skillDir,
      mcpPath: targets.mcpPath || null
    };
  });

  if (options.dryRun) {
    const planLines = [
      coreDir ? `Planned shared AiSG runtime bundle at ${coreDir}.` : "Planned Antigravity plugin installation.",
      ...plannedTargets.map(formatTargetSummaryLine)
    ];
    return {
      ok: false,
      dryRun: true,
      requiresApproval: true,
      sourceDir,
      coreDir,
      targets: plannedTargets,
      message: planLines.join("\n")
    };
  }

  let approved = Boolean(options.yes);
  if (!approved) {
    if (typeof options.confirmFn === "function") {
      approved = await options.confirmFn({ sourceDir, coreDir, targets: plannedTargets });
    } else if (process.stdin.isTTY) {
      const clientList = plannedTargets.map((item) => item.id).join(", ");
      approved = await promptApproval(`Install AiSG skill and MCP configuration for [${clientList}]? [y/N]: `);
    }
  }

  if (!approved) {
    return {
      ok: false,
      declined: true,
      requiresApproval: true,
      sourceDir,
      coreDir,
      targets: plannedTargets,
      message: "Plugin installation canceled because explicit user approval was not given."
    };
  }

  if (!fs.existsSync(sourceDir)) {
    throw new Error(`AiSG source folder not found: ${sourceDir}`);
  }

  if (hasNonAntigravity) {
    copyAisgCoreBundle(sourceDir, coreDir);
  }

  const results = [];
  for (const adapter of adapters) {
    if (adapter.id === "antigravity") {
      const agRes = await installPluginToAntigravity({
        sourceDir,
        targetDir: antigravityTargetDir,
        homeDir,
        yes: true
      });
      results.push({
        id: "antigravity",
        name: adapter.name,
        scope: "global",
        ok: agRes.ok,
        pluginDir: agRes.targetDir,
        copiedItems: agRes.copiedItems,
        message: agRes.message
      });
      continue;
    }

    const res = installToClientAdapter({
      adapter,
      sourceDir,
      coreDir,
      scope
    });
    const itemOk = res.mcpResult ? (res.mcpResult.ok !== false || Boolean(res.mcpResult.skippedManual)) : true;
    results.push({
      id: res.id,
      name: res.name,
      scope: res.scope,
      ok: itemOk,
      skillDir: res.skillDir,
      mcpResult: res.mcpResult
    });
  }

  const manualSnippets = results
    .filter((r) => r.mcpResult && r.mcpResult.snippet)
    .map((r) => ({
      id: r.id,
      name: r.name,
      reason: r.mcpResult.reason || null,
      snippet: r.mcpResult.snippet
    }));
  const failedClients = results.filter((r) => !r.ok);

  return {
    ok: failedClients.length === 0,
    sourceDir,
    coreDir,
    results,
    manualSnippets,
    failedClients: failedClients.map((r) => r.id),
    message: buildInstallSummaryMessage({ coreDir, results, manualSnippets, failedClients })
  };
}
