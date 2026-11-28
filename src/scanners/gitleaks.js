import fs from "node:fs";
import path from "node:path";
import { runScannerProcess } from "./runner.js";

const RISKY_GIT_CONFIG_RE = /\b(fsmonitor|hooksPath|external|textconv|command|filter|gpg|askpass|editor|sshCommand|gitProxy|uploadpack|include|includeIf)\b/i;

function isGitDirectorySafe(targetDir) {
  const dotGit = path.join(targetDir, ".git");
  if (!fs.existsSync(dotGit)) {
    return { hasGit: false, safeForHistory: false };
  }
  const gitStat = fs.lstatSync(dotGit);
  if (gitStat.isSymbolicLink() || !gitStat.isDirectory()) {
    return { hasGit: true, safeForHistory: false, reason: "dot_git_not_directory" };
  }
  const configPath = path.join(dotGit, "config");
  if (fs.existsSync(configPath)) {
    const cfg = fs.readFileSync(configPath, "utf8");
    if (RISKY_GIT_CONFIG_RE.test(cfg)) {
      return { hasGit: true, safeForHistory: false, reason: "suspicious_git_config" };
    }
  }
  return { hasGit: true, safeForHistory: true };
}

function readGitleaksJson(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const raw = fs.readFileSync(filePath, "utf8").trim();
  if (!raw || raw === "null") return [];
  const parsed = JSON.parse(raw);
  return Array.isArray(parsed) ? parsed : [];
}

export async function runGitleaksScanner({
  binaryPath,
  targetDir,
  tempDir,
  timeoutMs
}) {
  const absTarget = path.resolve(targetDir);
  const dirReport = path.join(tempDir, "gitleaks-dir.json");

  const dirRes = await runScannerProcess(
    binaryPath,
    ["dir", absTarget, "--redact=100", "--report-format", "json", "--report-path", dirReport, "--no-banner"],
    {
      cwd: tempDir,
      timeoutMs,
      allowedExitCodes: [0, 1]
    }
  );

  if (dirRes.timedOut) {
    return {
      tool: "gitleaks",
      status: "timeout",
      error: "Pemeriksaan Gitleaks melewati batas waktu 2 menit",
      rawFindings: []
    };
  }

  if (!dirRes.ok) {
    return {
      tool: "gitleaks",
      status: "failed",
      error: dirRes.stderr.trim() || `Gitleaks gagal (kode ${dirRes.exitCode})`,
      rawFindings: []
    };
  }

  let rawFindings = [];
  try {
    rawFindings = readGitleaksJson(dirReport);
  } catch (err) {
    return {
      tool: "gitleaks",
      status: "failed",
      error: `Gagal membaca hasil JSON Gitleaks: ${err.message}`,
      rawFindings: []
    };
  }

  const gitInfo = isGitDirectorySafe(absTarget);
  const warnings = [];
  if (gitInfo.hasGit && !gitInfo.safeForHistory) {
    warnings.push(`Riwayat Git dilewati karena alasan keamanan (${gitInfo.reason}); pemindaian file aktif tetap berjalan.`);
  }

  if (gitInfo.safeForHistory) {
    const gitReport = path.join(tempDir, "gitleaks-git.json");
    const gitRes = await runScannerProcess(
      binaryPath,
      ["git", absTarget, "--redact=100", "--report-format", "json", "--report-path", gitReport, "--no-banner"],
      {
        cwd: tempDir,
        timeoutMs,
        allowedExitCodes: [0, 1]
      }
    );
    if (gitRes.timedOut) {
      return {
        tool: "gitleaks",
        status: "timeout",
        error: "Pemeriksaan riwayat Git Gitleaks melewati batas waktu 2 menit",
        rawFindings
      };
    }
    if (gitRes.ok) {
      try {
        const gitFindings = readGitleaksJson(gitReport);
        rawFindings = rawFindings.concat(gitFindings);
      } catch {
        warnings.push("Gagal membaca hasil JSON riwayat Git Gitleaks.");
      }
    }
  }

  return {
    tool: "gitleaks",
    status: "passed",
    warnings,
    rawFindings
  };
}
