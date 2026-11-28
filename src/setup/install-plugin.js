import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const AISG_ROOT_DIR = path.resolve(__dirname, "..", "..");

const PLUGIN_COPY_DIRS = ["rules", "skills", "src", "templates"];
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
 * Menyalin bundel plugin AiSG ke folder plugin Antigravity sebagai salinan folder nyata.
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
      message: `Rencana pemasangan plugin AiSG dari ${sourceDir} ke ${targetDir}.`
    };
  }

  let approved = Boolean(options.yes);
  if (!approved) {
    if (typeof options.confirmFn === "function") {
      approved = await options.confirmFn({ sourceDir, targetDir });
    } else if (process.stdin.isTTY) {
      approved = await promptApproval(`Salin plugin AiSG ke "${targetDir}"? [y/N]: `);
    }
  }

  if (!approved) {
    return {
      ok: false,
      declined: true,
      requiresApproval: true,
      sourceDir,
      targetDir,
      message: "Pemasangan plugin dibatalkan karena belum ada persetujuan pengguna."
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
    message: `Plugin AiSG berhasil disalin ke ${targetDir}.`
  };
}

/**
 * Menyalin template GitHub Actions AiSG ke .github/workflows/aisg-gate.yml proyek target.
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
    throw new Error(`Folder proyek target tidak ditemukan: ${absTarget}`);
  }
  if (!fs.existsSync(sourceWorkflow)) {
    throw new Error(`Template workflow GitHub Actions tidak ditemukan: ${sourceWorkflow}`);
  }

  const workflowsDir = path.join(absTarget, ".github", "workflows");
  const destFile = path.join(workflowsDir, "aisg-gate.yml");
  const alreadyExists = fs.existsSync(destFile);

  if (alreadyExists && !force) {
    return {
      ok: false,
      alreadyExists: true,
      destFile,
      message: "File .github/workflows/aisg-gate.yml sudah ada; tambahkan --force jika ingin menimpanya."
    };
  }

  if (dryRun) {
    return {
      ok: false,
      dryRun: true,
      requiresApproval: true,
      destFile,
      message: `Rencana menyalin alur GitHub Actions ke ${destFile}.`
    };
  }

  let approved = Boolean(yes);
  if (!approved) {
    if (typeof confirmFn === "function") {
      approved = await confirmFn({ destFile });
    } else if (process.stdin.isTTY) {
      approved = await promptApproval(`Tambahkan file penjaga GitHub ke "${destFile}"? [y/N]: `);
    }
  }

  if (!approved) {
    return {
      ok: false,
      declined: true,
      requiresApproval: true,
      destFile,
      message: "Penyalinan workflow GitHub dibatalkan karena belum ada persetujuan pengguna."
    };
  }

  fs.mkdirSync(workflowsDir, { recursive: true });
  fs.copyFileSync(sourceWorkflow, destFile);
  return {
    ok: true,
    destFile,
    message: `Template penjaga GitHub berhasil disalin ke ${destFile}.`
  };
}
