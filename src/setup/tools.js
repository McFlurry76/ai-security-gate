import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { getPinnedReleaseSpec, PINNED_TOOL_RELEASES, verifyBufferSha256 } from "./pinned-releases.js";

export const TOOL_DEFINITIONS = {
  opengrep: {
    id: "opengrep",
    label: "Opengrep",
    role: "Static code vulnerability pattern scanner",
    versionArgs: ["--version"],
    installHints: {
      win32: "irm https://raw.githubusercontent.com/opengrep/opengrep/main/install.ps1 | iex",
      darwin: "brew install opengrep",
      linux: "curl -fsSL https://raw.githubusercontent.com/opengrep/opengrep/main/install.sh | bash"
    }
  },
  gitleaks: {
    id: "gitleaks",
    label: "Gitleaks",
    role: "Exposed password and secret key detector",
    versionArgs: ["version"],
    installHints: {
      win32: "winget install --id Gitleaks.Gitleaks -e --accept-source-agreements --accept-package-agreements",
      darwin: "brew install gitleaks",
      linux: "Install gitleaks from the official GitHub releases (gitleaks/gitleaks)"
    }
  },
  trivy: {
    id: "trivy",
    label: "Trivy",
    role: "Third-party dependency and Docker configuration scanner",
    versionArgs: ["--version"],
    installHints: {
      win32: "winget install --id AquaSecurity.Trivy -e --accept-source-agreements --accept-package-agreements",
      darwin: "brew install trivy",
      linux: "Install trivy from the official Aqua Security repository"
    }
  },
  semgrep: {
    id: "semgrep",
    label: "Semgrep",
    role: "Alternative code pattern scanner (optional fallback for Opengrep)",
    versionArgs: ["--version"],
    optional: true,
    installHints: {
      win32: "pip install semgrep",
      darwin: "brew install semgrep",
      linux: "pip install semgrep"
    }
  },
  "osv-scanner": {
    id: "osv-scanner",
    label: "OSV-Scanner",
    role: "Secondary dependency vulnerability scanner powered by the OSV database (optional)",
    versionArgs: ["--version"],
    optional: true,
    installHints: {
      win32: "winget install --id Google.OSVScanner -e --accept-source-agreements --accept-package-agreements",
      darwin: "brew install osv-scanner",
      linux: "Download the official osv-scanner release from github.com/google/osv-scanner/releases"
    }
  },
  zap: {
    id: "zap",
    label: "OWASP ZAP",
    role: "Live security scanner for running local or staging web apps (optional)",
    versionArgs: ["-cmd", "-version"],
    optional: true,
    installHints: {
      win32: "winget install --id ZAP.ZAP -e --accept-source-agreements --accept-package-agreements",
      darwin: "brew install --cask zap",
      linux: "Install OWASP ZAP or run via Docker ghcr.io/zaproxy/zaproxy:stable"
    }
  },
  docker: {
    id: "docker",
    label: "Docker",
    role: "Optional container runtime for running OWASP ZAP without installing it locally",
    versionArgs: ["--version"],
    optional: true,
    installHints: {
      win32: "winget install --id Docker.DockerDesktop -e --accept-source-agreements --accept-package-agreements",
      darwin: "brew install --cask docker",
      linux: "Install Docker Engine from the official Docker documentation"
    }
  }
};

function findOnPath(commandName, platform = process.platform) {
  const locator = platform === "win32" ? "where.exe" : "which";
  const res = spawnSync(locator, [commandName], {
    encoding: "utf8",
    windowsHide: true
  });
  if (res.status !== 0 || !res.stdout) {
    return null;
  }
  const firstLine = res.stdout.split(/\r?\n/).map((s) => s.trim()).find(Boolean);
  return firstLine || null;
}

// Opengrep's official Windows install.ps1 puts binaries in %USERPROFILE%\.opengrep\cli\<ver> without editing PATH.
function findOpengrepFallback(platform = process.platform, homeDir = os.homedir()) {
  if (platform !== "win32") {
    const unixCandidate = path.join(homeDir, ".opengrep", "cli", "latest", "opengrep");
    return fs.existsSync(unixCandidate) ? unixCandidate : null;
  }

  const baseDir = path.join(homeDir, ".opengrep", "cli");
  if (!fs.existsSync(baseDir)) {
    return null;
  }

  const latestExe = path.join(baseDir, "latest", "opengrep.exe");
  if (fs.existsSync(latestExe)) {
    return latestExe;
  }

  const entries = fs.readdirSync(baseDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort()
    .reverse();

  for (const dir of entries) {
    const candidate = path.join(baseDir, dir, "opengrep.exe");
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

function findManagedToolFallback(toolId, platform = process.platform, homeDir = os.homedir()) {
  const baseDir = path.join(homeDir, ".aisg", "bin", toolId);
  if (!fs.existsSync(baseDir)) {
    return null;
  }

  const binName = platform === "win32" ? `${toolId}.exe` : toolId;
  const latestCandidate = path.join(baseDir, "latest", binName);
  if (fs.existsSync(latestCandidate)) {
    return latestCandidate;
  }

  const entries = fs.readdirSync(baseDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort()
    .reverse();

  for (const dir of entries) {
    const candidate = path.join(baseDir, dir, binName);
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

export function locateToolBinary(toolId, options = {}) {
  const platform = options.platform || process.platform;
  const homeDir = options.homeDir || os.homedir();
  const envOverrideKey = `AISG_${toolId.toUpperCase()}_BIN`;

  if (options.overrides?.[toolId]) {
    const p = options.overrides[toolId];
    return fs.existsSync(p) ? p : null;
  }
  if (process.env[envOverrideKey]) {
    const p = process.env[envOverrideKey];
    return fs.existsSync(p) ? p : null;
  }

  const onPath = findOnPath(toolId, platform);
  if (onPath) {
    return onPath;
  }

  if (platform === "win32") {
    const localAppData = options.homeDir
      ? path.join(homeDir, "AppData", "Local")
      : (process.env.LOCALAPPDATA || path.join(homeDir, "AppData", "Local"));
    const wingetLink = path.join(localAppData, "Microsoft", "WinGet", "Links", `${toolId}.exe`);
    if (fs.existsSync(wingetLink)) {
      return wingetLink;
    }
  }

  if (toolId === "opengrep") {
    return findOpengrepFallback(platform, homeDir) || findManagedToolFallback(toolId, platform, homeDir);
  }
  if (toolId === "gitleaks" || toolId === "trivy") {
    return findManagedToolFallback(toolId, platform, homeDir);
  }
  if (toolId === "zap") {
    return findZapFallback(platform, homeDir, options);
  }
  return null;
}

export function buildZapEnv(baseEnv = process.env) {
  if (process.platform !== "win32") return baseEnv;
  const adoptiumRoot = path.join(process.env.ProgramFiles || "C:\\Program Files", "Eclipse Adoptium");
  if (!fs.existsSync(adoptiumRoot)) return baseEnv;
  const j17Dirs = fs
    .readdirSync(adoptiumRoot, { withFileTypes: true })
    .filter((d) => d.isDirectory() && /^(jre|jdk)-17/i.test(d.name))
    .map((d) => path.join(adoptiumRoot, d.name))
    .sort()
    .reverse();
  if (j17Dirs.length === 0) return baseEnv;
  const java17Home = j17Dirs[0];
  return {
    ...baseEnv,
    JAVA_HOME: java17Home,
    PATH: `${path.join(java17Home, "bin")}${path.delimiter}${baseEnv.PATH || ""}`
  };
}

function findZapFallback(platform = process.platform, homeDir = os.homedir(), options = {}) {
  if (process.env.AISG_ZAP_PATH && fs.existsSync(process.env.AISG_ZAP_PATH)) {
    return process.env.AISG_ZAP_PATH;
  }
  if (platform === "win32") {
    const localAppData = options.homeDir
      ? path.join(homeDir, "AppData", "Local")
      : (process.env.LOCALAPPDATA || path.join(homeDir, "AppData", "Local"));
    const localZapRoot = path.join(localAppData, "ZAP");
    const portableCandidates = [];
    if (fs.existsSync(localZapRoot)) {
      portableCandidates.push(path.join(localZapRoot, "zap.bat"));
      for (const entry of fs.readdirSync(localZapRoot, { withFileTypes: true }).sort((a, b) => b.name.localeCompare(a.name))) {
        if (entry.isDirectory() && /^ZAP_/i.test(entry.name)) {
          portableCandidates.push(path.join(localZapRoot, entry.name, "zap.bat"));
        }
      }
    }
    const candidates = [
      ...portableCandidates,
      path.join(process.env.ProgramFiles || "C:\\Program Files", "ZAP", "Zed Attack Proxy", "zap.bat"),
      path.join(process.env["ProgramFiles(x86)"] || "C:\\Program Files (x86)", "ZAP", "Zed Attack Proxy", "zap.bat")
    ];
    for (const candidate of candidates) {
      if (fs.existsSync(candidate)) return candidate;
    }
    return findOnPath("zap.bat", platform) || findOnPath("zap.cmd", platform) || null;
  }
  if (platform === "darwin") {
    const macZap = "/Applications/ZAP.app/Contents/Java/zap.sh";
    if (fs.existsSync(macZap)) return macZap;
  }
  return findOnPath("zap.sh", platform) || findOnPath("zaproxy", platform) || null;
}

const VERSION_PROBE_CACHE = new Map();

export function probeToolVersion(binaryPath, versionArgs, toolId = "") {
  let cacheKey = null;
  try {
    const st = fs.statSync(binaryPath);
    cacheKey = `${toolId}|${binaryPath}|${st.size}|${st.mtimeMs}`;
    if (VERSION_PROBE_CACHE.has(cacheKey)) {
      return VERSION_PROBE_CACHE.get(cacheKey);
    }
  } catch {
    cacheKey = null;
  }

  if (toolId === "zap") {
    // Avoid booting a heavy JVM during quick checks when zap-<ver>.jar and Java exist.
    try {
      const zapDir = path.dirname(binaryPath);
      const jarMatch = fs
        .readdirSync(zapDir)
        .map((n) => n.match(/^zap-(\d+\.\d+\.\d+)\.jar$/i))
        .find(Boolean);
      if (jarMatch) {
        execFileSync("java", ["-version"], {
          env: buildZapEnv(),
          encoding: "utf8",
          timeout: 30000,
          windowsHide: true,
          stdio: "pipe"
        });
        if (cacheKey) VERSION_PROBE_CACHE.set(cacheKey, jarMatch[1]);
        return jarMatch[1];
      }
    } catch {
      return null;
    }
  }

  let tempZapDir = null;
  try {
    const isWinBatch = process.platform === "win32" && /\.(bat|cmd)$/i.test(binaryPath);
    const execEnv = toolId === "zap" ? buildZapEnv() : process.env;
    const argsToRun = [...versionArgs];
    if (toolId === "zap") {
      tempZapDir = fs.mkdtempSync(path.join(os.tmpdir(), "aisg-zap-ver-"));
      argsToRun.unshift("-dir", tempZapDir);
    }
    const runProbe = () => (
      isWinBatch
        ? execFileSync(process.env.ComSpec || "cmd.exe", ["/d", "/c", binaryPath, ...argsToRun], {
            cwd: path.dirname(binaryPath),
            env: execEnv,
            encoding: "utf8",
            timeout: 30000,
            windowsHide: true
          })
        : execFileSync(binaryPath, argsToRun, {
            env: execEnv,
            encoding: "utf8",
            timeout: 30000,
            windowsHide: true
          })
    );

    let out;
    try {
      out = runProbe();
    } catch (firstErr) {
      if (firstErr?.code === "ETIMEDOUT" || firstErr?.signal === "SIGTERM") {
        out = runProbe();
      } else {
        throw firstErr;
      }
    }

    const lines = out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    const ver = toolId === "zap"
      ? (lines.find((l) => /^\d+\.\d+\.\d+/.test(l)) || lines[lines.length - 1] || "unknown")
      : (lines[0] || "unknown");
    if (cacheKey) VERSION_PROBE_CACHE.set(cacheKey, ver);
    return ver;
  } catch (err) {
    return null;
  } finally {
    if (tempZapDir) {
      fs.rmSync(tempZapDir, { recursive: true, force: true });
    }
  }
}

function probeToolGroup(toolIds, options = {}) {
  const platform = options.platform || process.platform;
  const tools = {};
  const missing = [];

  for (const id of toolIds) {
    const def = TOOL_DEFINITIONS[id];
    const binPath = locateToolBinary(id, options);
    if (!binPath) {
      tools[id] = {
        installed: false,
        path: null,
        version: null,
        installHint: def.installHints[platform] || def.installHints.linux
      };
      missing.push(id);
      continue;
    }

    const version = options.skipVersionProbe ? "mock" : probeToolVersion(binPath, def.versionArgs, id);
    if (!version) {
      tools[id] = {
        installed: false,
        path: binPath,
        version: null,
        error: "Binary found on disk but failed to run",
        installHint: def.installHints[platform] || def.installHints.linux
      };
      missing.push(id);
      continue;
    }

    tools[id] = {
      installed: true,
      path: binPath,
      version
    };
  }

  return { tools, missing };
}

export function checkTools(options = {}) {
  const sastEngine = options.sastEngine === "semgrep" ? "semgrep" : "opengrep";
  const requiredIds = [sastEngine, "gitleaks", "trivy"];
  const optionalIds = Array.isArray(options.optionalToolIds)
    ? options.optionalToolIds.filter((id) => Boolean(TOOL_DEFINITIONS[id]?.optional))
    : ["osv-scanner", "zap", "docker"];

  const requiredRes = probeToolGroup(requiredIds, options);
  const optionalRes = probeToolGroup(optionalIds, options);

  return {
    complete: requiredRes.missing.length === 0,
    sastEngine,
    missing: requiredRes.missing,
    tools: requiredRes.tools,
    optionalMissing: optionalRes.missing,
    optionalTools: optionalRes.tools
  };
}

async function promptUserApproval(questionText) {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });
  return new Promise((resolve) => {
    rl.question(questionText, (answer) => {
      rl.close();
      const normalized = answer.trim().toLowerCase();
      resolve(normalized === "y" || normalized === "ya" || normalized === "yes");
    });
  });
}

export function getInstallSteps(missingIds, platform = process.platform, arch = process.arch) {
  return missingIds.map((id) => {
    const pinnedSpec = getPinnedReleaseSpec(id, platform, arch);
    if (pinnedSpec) {
      const targetHint = id === "opengrep"
        ? (platform === "win32" ? "%USERPROFILE%\\.opengrep\\cli\\" : "~/.opengrep/cli/")
        : `~/.aisg/bin/${id}/`;
      return {
        id,
        customInstaller: "pinned_release",
        display: `Download and verify ${TOOL_DEFINITIONS[id].label} ${pinnedSpec.tag} (${pinnedSpec.assetName}, SHA-256 verified) into ${targetHint}`
      };
    }

    if (platform === "win32") {
      if (id === "gitleaks") {
        return {
          id,
          command: "winget",
          args: ["install", "--id", "Gitleaks.Gitleaks", "-e", "--accept-source-agreements", "--accept-package-agreements"],
          display: TOOL_DEFINITIONS.gitleaks.installHints.win32
        };
      }
      if (id === "trivy") {
        return {
          id,
          command: "winget",
          args: ["install", "--id", "AquaSecurity.Trivy", "-e", "--accept-source-agreements", "--accept-package-agreements"],
          display: TOOL_DEFINITIONS.trivy.installHints.win32
        };
      }
      if (id === "osv-scanner") {
        return {
          id,
          command: "winget",
          args: ["install", "--id", "Google.OSVScanner", "-e", "--accept-source-agreements", "--accept-package-agreements"],
          display: TOOL_DEFINITIONS["osv-scanner"].installHints.win32
        };
      }
      if (id === "zap") {
        return {
          id,
          command: "winget",
          args: ["install", "--id", "ZAP.ZAP", "-e", "--accept-source-agreements", "--accept-package-agreements"],
          display: TOOL_DEFINITIONS.zap.installHints.win32
        };
      }
      if (id === "docker") {
        return {
          id,
          command: "winget",
          args: ["install", "--id", "Docker.DockerDesktop", "-e", "--accept-source-agreements", "--accept-package-agreements"],
          display: TOOL_DEFINITIONS.docker.installHints.win32
        };
      }
    }
    if (platform === "darwin") {
      if (id === "zap" || id === "docker") {
        return {
          id,
          command: "brew",
          args: ["install", "--cask", id],
          display: `brew install --cask ${id}`
        };
      }
      return {
        id,
        command: "brew",
        args: ["install", id],
        display: `brew install ${id}`
      };
    }
    return {
      id,
      command: null,
      args: [],
      display: TOOL_DEFINITIONS[id].installHints[platform] || TOOL_DEFINITIONS[id].installHints.linux
    };
  });
}

export async function runOptionalSetup(options = {}) {
  const status = checkTools(options);
  const requested = Array.isArray(options.toolIds) && options.toolIds.length > 0
    ? options.toolIds.filter((id) => Boolean(TOOL_DEFINITIONS[id]?.optional))
    : ["osv-scanner", "zap"];
  const missingOptional = requested.filter((id) => !status.optionalTools?.[id]?.installed);

  if (missingOptional.length === 0) {
    return {
      ok: true,
      alreadyComplete: true,
      missing: [],
      plannedSteps: []
    };
  }

  const steps = getInstallSteps(missingOptional, options.platform || process.platform);
  const plannedSummary = steps.map((s) => ({ id: s.id, command: s.display }));

  if (options.dryRun) {
    return {
      ok: false,
      dryRun: true,
      requiresApproval: true,
      missing: missingOptional,
      plannedSteps: plannedSummary
    };
  }

  let approved = Boolean(options.yes);
  if (!approved) {
    if (typeof options.confirmFn === "function") {
      approved = await options.confirmFn(plannedSummary);
    } else if (process.stdin.isTTY) {
      approved = await promptUserApproval(
        `Install optional tools (${missingOptional.join(", ")}) now? [y/N]: `
      );
    }
  }

  if (!approved) {
    return {
      ok: false,
      declined: true,
      requiresApproval: true,
      missing: missingOptional,
      plannedSteps: plannedSummary,
      message: "Optional tool installation canceled because explicit user approval was not given."
    };
  }

  const results = [];
  for (const step of steps) {
    if (!step.command) {
      results.push({ id: step.id, ok: false, message: step.display });
      continue;
    }
    try {
      execFileSync(step.command, step.args, { stdio: "inherit", windowsHide: true });
      results.push({ id: step.id, ok: true });
    } catch (err) {
      results.push({ id: step.id, ok: false, message: err.message });
    }
  }

  const recheck = checkTools(options);
  const remaining = requested.filter((id) => !recheck.optionalTools?.[id]?.installed);
  return {
    ok: remaining.length === 0,
    results,
    remainingMissing: remaining
  };
}

function getPinnedInstallBaseDir(toolId, homeDir) {
  if (toolId === "opengrep") {
    return path.join(homeDir, ".opengrep", "cli");
  }
  return path.join(homeDir, ".aisg", "bin", toolId);
}

function extractArchiveFile(archivePath, kind, versionDir, platform = process.platform) {
  if (kind === "tar.gz") {
    const tarBin = platform === "win32" ? "tar.exe" : "tar";
    return spawnSync(tarBin, ["-xzf", archivePath, "-C", versionDir], {
      encoding: "utf8",
      windowsHide: true
    });
  }

  if (kind === "zip") {
    if (platform === "win32") {
      return spawnSync("tar.exe", ["-xf", archivePath, "-C", versionDir], {
        encoding: "utf8",
        windowsHide: true
      });
    }
    const unzipRes = spawnSync("unzip", ["-o", archivePath, "-d", versionDir], {
      encoding: "utf8",
      windowsHide: true
    });
    if (unzipRes.error?.code === "ENOENT") {
      return spawnSync("tar", ["-xf", archivePath, "-C", versionDir], {
        encoding: "utf8",
        windowsHide: true
      });
    }
    return unzipRes;
  }

  return { status: 1, stderr: `Unsupported archive format: ${kind}` };
}

function flattenNestedBinary(versionDir, binaryName) {
  if (fs.existsSync(path.join(versionDir, binaryName))) {
    return;
  }
  const subDirs = fs.readdirSync(versionDir, { withFileTypes: true }).filter((d) => d.isDirectory());
  for (const sub of subDirs) {
    const nestedPath = path.join(versionDir, sub.name);
    const nestedExe = path.join(nestedPath, binaryName);
    if (fs.existsSync(nestedExe)) {
      for (const item of fs.readdirSync(nestedPath)) {
        fs.renameSync(path.join(nestedPath, item), path.join(versionDir, item));
      }
      fs.rmdirSync(nestedPath);
      break;
    }
  }
}

function updateLatestLink(baseDir, versionDir, platform = process.platform) {
  const latestLink = path.join(baseDir, "latest");
  if (fs.existsSync(latestLink)) {
    const st = fs.lstatSync(latestLink);
    if (st.isSymbolicLink()) {
      fs.unlinkSync(latestLink);
    } else {
      fs.rmSync(latestLink, { recursive: true, force: true });
    }
  }
  try {
    fs.symlinkSync(versionDir, latestLink, platform === "win32" ? "junction" : "dir");
  } catch {
    // Fallback if symlink/junction creation is restricted; locateToolBinary also searches version directories.
  }
}

/**
 * Downloads, SHA-256 verifies, and installs a pinned scanner release into a managed user directory.
 */
export async function installPinnedTool(toolId, homeDir = os.homedir(), options = {}) {
  const platform = options.platform || process.platform;
  const arch = options.arch || process.arch;
  const spec = getPinnedReleaseSpec(toolId, platform, arch);

  if (!spec && (!options.url || !options.expectedSha256)) {
    const hint = TOOL_DEFINITIONS[toolId]?.installHints?.[platform] || TOOL_DEFINITIONS[toolId]?.installHints?.linux;
    return {
      id: toolId,
      ok: false,
      message: `No pinned binary release is registered for ${toolId} on ${platform}/${arch}. Install manually: ${hint}`
    };
  }

  const rawTag = options.tag || spec?.tag || "custom";
  const tag = String(rawTag).replace(/[^a-zA-Z0-9._-]/g, "");
  const downloadUrl = options.url || spec.url;
  const expectedSha256 = options.expectedSha256 || spec.sha256;
  const assetName = options.assetName || spec?.assetName || `${toolId}-${tag}`;
  const kind = options.kind || spec?.kind || "binary";
  const binaryName = options.binaryName || spec?.binaryName || (platform === "win32" ? `${toolId}.exe` : toolId);
  const fetchImpl = options.fetchImpl || fetch;

  const baseDir = getPinnedInstallBaseDir(toolId, homeDir);
  const versionDir = path.join(baseDir, tag);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `aisg-${toolId}-`));
  const downloadPath = path.join(tmpDir, assetName);

  try {
    console.log(`Downloading ${toolId} ${tag} (${assetName})...`);
    const dl = await fetchImpl(downloadUrl, { headers: { "User-Agent": "AiSG-Setup" } });
    if (!dl.ok) {
      return { id: toolId, ok: false, message: `Failed to download ${toolId} (HTTP ${dl.status})` };
    }

    const buf = Buffer.from(await dl.arrayBuffer());
    const shaCheck = verifyBufferSha256(buf, expectedSha256);
    if (!shaCheck.ok) {
      return {
        id: toolId,
        ok: false,
        message: `SHA-256 verification failed for ${assetName}: expected ${shaCheck.expected}, got ${shaCheck.actual}. Extraction aborted.`
      };
    }

    fs.mkdirSync(versionDir, { recursive: true });
    const targetBinary = path.join(versionDir, binaryName);

    if (kind === "binary") {
      fs.writeFileSync(targetBinary, buf);
    } else {
      fs.writeFileSync(downloadPath, buf);
      const extractRes = extractArchiveFile(downloadPath, kind, versionDir, platform);
      if (extractRes.status !== 0) {
        return {
          id: toolId,
          ok: false,
          message: `Failed to extract ${toolId} archive: ${extractRes.stderr || extractRes.error?.message || "unknown error"}`
        };
      }
      flattenNestedBinary(versionDir, binaryName);
    }

    if (fs.existsSync(targetBinary) && platform !== "win32") {
      fs.chmodSync(targetBinary, 0o755);
    }

    updateLatestLink(baseDir, versionDir, platform);

    return {
      id: toolId,
      ok: fs.existsSync(targetBinary),
      path: targetBinary,
      sha256: shaCheck.actual
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export async function installOpengrepWindows(homeDir = os.homedir(), options = {}) {
  return installPinnedTool("opengrep", homeDir, {
    ...options,
    platform: "win32",
    arch: "x64"
  });
}

export async function runSetup(options = {}) {
  const platform = options.platform || process.platform;
  const arch = options.arch || process.arch;
  const status = checkTools(options);

  if (status.complete) {
    return {
      ok: true,
      alreadyComplete: true,
      installed: [],
      status
    };
  }

  const steps = getInstallSteps(status.missing, platform, arch);

  if (options.dryRun) {
    return {
      ok: false,
      dryRun: true,
      missing: status.missing,
      plannedSteps: steps.map((s) => ({ id: s.id, command: s.display })),
      status
    };
  }

  let approved = Boolean(options.yes);
  if (!approved) {
    if (typeof options.confirmFn === "function") {
      approved = await options.confirmFn(steps);
    } else if (process.stdin.isTTY) {
      console.log("The following required tools are missing and will be installed from official sources:");
      for (const step of steps) {
        console.log(`- ${step.id}: ${step.display}`);
      }
      approved = await promptUserApproval("Do you allow AiSG to install these tools now? (yes/no): ");
    } else {
      return {
        ok: false,
        requiresApproval: true,
        missing: status.missing,
        plannedSteps: steps.map((s) => ({ id: s.id, command: s.display })),
        message: "Installation canceled because explicit permission was not given. Re-run with your approval (--yes)."
      };
    }
  }

  if (!approved) {
    return {
      ok: false,
      declined: true,
      missing: status.missing,
      message: "Installation canceled by the user."
    };
  }

  const results = [];
  for (const step of steps) {
    if (step.customInstaller === "pinned_release" || step.customInstaller === "opengrep_win32") {
      results.push(
        await installPinnedTool(step.id, options.homeDir || os.homedir(), {
          platform,
          arch,
          fetchImpl: options.fetchImpl
        })
      );
      continue;
    }
    if (!step.command) {
      results.push({ id: step.id, ok: false, message: `Install manually: ${step.display}` });
      continue;
    }
    const res = spawnSync(step.command, step.args, {
      stdio: "inherit",
      windowsHide: false
    });
    results.push({
      id: step.id,
      ok: res.status === 0,
      exitCode: res.status
    });
  }

  const afterStatus = checkTools(options);
  return {
    ok: afterStatus.complete,
    results,
    status: afterStatus
  };
}
