import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";

export const TOOL_DEFINITIONS = {
  opengrep: {
    id: "opengrep",
    label: "Opengrep",
    role: "Pemeriksa pola kode berbahaya",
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
    role: "Pencari kata sandi dan kunci rahasia bocor",
    versionArgs: ["version"],
    installHints: {
      win32: "winget install --id Gitleaks.Gitleaks -e --accept-source-agreements --accept-package-agreements",
      darwin: "brew install gitleaks",
      linux: "Pasang gitleaks dari rilis resmi GitHub (gitleaks/gitleaks)"
    }
  },
  trivy: {
    id: "trivy",
    label: "Trivy",
    role: "Pemeriksa komponen pihak ketiga dan pengaturan Docker",
    versionArgs: ["--version"],
    installHints: {
      win32: "winget install --id AquaSecurity.Trivy -e --accept-source-agreements --accept-package-agreements",
      darwin: "brew install trivy",
      linux: "Pasang trivy dari repositori resmi Aqua Security"
    }
  },
  semgrep: {
    id: "semgrep",
    label: "Semgrep",
    role: "Alternatif pemeriksa pola kode (pengganti opsional Opengrep)",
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
    role: "Pemeriksa kerentanan komponen lapisan kedua berbasis basis data OSV (opsional)",
    versionArgs: ["--version"],
    optional: true,
    installHints: {
      win32: "winget install --id Google.OSVScanner -e --accept-source-agreements --accept-package-agreements",
      darwin: "brew install osv-scanner",
      linux: "Unduh rilis resmi osv-scanner dari github.com/google/osv-scanner/releases"
    }
  },
  zap: {
    id: "zap",
    label: "OWASP ZAP",
    role: "Pemeriksa aplikasi web yang sedang berjalan atau staging (opsional Tahap 3)",
    versionArgs: ["-cmd", "-version"],
    optional: true,
    installHints: {
      win32: "winget install --id ZAP.ZAP -e --accept-source-agreements --accept-package-agreements",
      darwin: "brew install --cask zap",
      linux: "Pasang OWASP ZAP atau jalankan melalui Docker ghcr.io/zaproxy/zaproxy:stable"
    }
  },
  docker: {
    id: "docker",
    label: "Docker",
    role: "Wadah opsional untuk menjalankan OWASP ZAP tanpa memasang ZAP secara lokal",
    versionArgs: ["--version"],
    optional: true,
    installHints: {
      win32: "winget install --id Docker.DockerDesktop -e --accept-source-agreements --accept-package-agreements",
      darwin: "brew install --cask docker",
      linux: "Pasang Docker Engine dari dokumentasi resmi Docker"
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
    return findOpengrepFallback(platform, homeDir);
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
        error: "Program ditemukan tetapi gagal dijalankan",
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

export function getInstallSteps(missingIds, platform = process.platform) {
  return missingIds.map((id) => {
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
      if (id === "opengrep") {
        return {
          id,
          customInstaller: "opengrep_win32",
          display: "Unduh arsip rilis resmi Windows dari github.com/opengrep/opengrep ke %USERPROFILE%\\.opengrep\\cli\\"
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
        `Pasang alat tambahan (${missingOptional.join(", ")}) sekarang? [y/N]: `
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
      message: "Pemasangan alat tambahan dibatalkan karena belum ada persetujuan pengguna."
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

async function installOpengrepWindows(homeDir = os.homedir()) {
  const res = await fetch("https://api.github.com/repos/opengrep/opengrep/releases/latest", {
    headers: { "User-Agent": "AiSG-Setup" }
  });
  if (!res.ok) {
    return { id: "opengrep", ok: false, message: `Gagal memeriksa rilis Opengrep (HTTP ${res.status})` };
  }
  const release = await res.json();
  const asset = (release.assets || []).find((a) => a.name === "opengrep_windows_x86.zip");
  if (!asset) {
    return { id: "opengrep", ok: false, message: "Aset opengrep_windows_x86.zip tidak ditemukan di rilis terbaru." };
  }

  const tag = String(release.tag_name || "latest").replace(/[^a-zA-Z0-9._-]/g, "");
  const cliBase = path.join(homeDir, ".opengrep", "cli");
  const versionDir = path.join(cliBase, tag);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aisg-og-"));
  const zipPath = path.join(tmpDir, asset.name);

  try {
    console.log(`Mengunduh Opengrep ${tag} (${asset.name})...`);
    const dl = await fetch(asset.browser_download_url, { headers: { "User-Agent": "AiSG-Setup" } });
    if (!dl.ok) {
      return { id: "opengrep", ok: false, message: `Gagal mengunduh Opengrep (HTTP ${dl.status})` };
    }
    const buf = Buffer.from(await dl.arrayBuffer());
    fs.writeFileSync(zipPath, buf);

    fs.mkdirSync(versionDir, { recursive: true });
    const extractRes = spawnSync("tar.exe", ["-xf", zipPath, "-C", versionDir], {
      encoding: "utf8",
      windowsHide: true
    });
    if (extractRes.status !== 0) {
      return { id: "opengrep", ok: false, message: `Gagal mengekstrak arsip Opengrep: ${extractRes.stderr}` };
    }

    // Some releases unpack directly, others inside a single nested directory.
    if (!fs.existsSync(path.join(versionDir, "opengrep.exe"))) {
      const subDirs = fs.readdirSync(versionDir, { withFileTypes: true }).filter((d) => d.isDirectory());
      for (const sub of subDirs) {
        const nestedExe = path.join(versionDir, sub.name, "opengrep.exe");
        if (fs.existsSync(nestedExe)) {
          const nestedPath = path.join(versionDir, sub.name);
          for (const item of fs.readdirSync(nestedPath)) {
            fs.renameSync(path.join(nestedPath, item), path.join(versionDir, item));
          }
          fs.rmdirSync(nestedPath);
          break;
        }
      }
    }

    const latestLink = path.join(cliBase, "latest");
    if (fs.existsSync(latestLink)) {
      const st = fs.lstatSync(latestLink);
      if (st.isSymbolicLink()) {
        fs.unlinkSync(latestLink);
      } else {
        fs.rmSync(latestLink, { recursive: true, force: true });
      }
    }
    try {
      fs.symlinkSync(versionDir, latestLink, "junction");
    } catch {
      // Fallback if junction creation is restricted; findOpengrepFallback still finds versionDir.
    }

    return { id: "opengrep", ok: fs.existsSync(path.join(versionDir, "opengrep.exe")) };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export async function runSetup(options = {}) {
  const platform = options.platform || process.platform;
  const status = checkTools(options);

  if (status.complete) {
    return {
      ok: true,
      alreadyComplete: true,
      installed: [],
      status
    };
  }

  const steps = getInstallSteps(status.missing, platform);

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
      console.log("Alat berikut belum terpasang dan akan dipasang dari sumber resmi:");
      for (const step of steps) {
        console.log(`- ${step.id}: ${step.display}`);
      }
      approved = await promptUserApproval("Apakah Anda mengizinkan AiSG memasang alat tersebut sekarang? (ya/tidak): ");
    } else {
      return {
        ok: false,
        requiresApproval: true,
        missing: status.missing,
        plannedSteps: steps.map((s) => ({ id: s.id, command: s.display })),
        message: "Pemasangan dibatalkan karena belum ada izin eksplisit. Jalankan ulang dengan persetujuan Anda (--yes)."
      };
    }
  }

  if (!approved) {
    return {
      ok: false,
      declined: true,
      missing: status.missing,
      message: "Pemasangan dibatalkan oleh pengguna."
    };
  }

  const results = [];
  for (const step of steps) {
    if (step.customInstaller === "opengrep_win32") {
      results.push(await installOpengrepWindows(options.homeDir || os.homedir()));
      continue;
    }
    if (!step.command) {
      results.push({ id: step.id, ok: false, message: `Pasang manual: ${step.display}` });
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
