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
      error: "Gitleaks directory scan exceeded the 2-minute timeout",
      rawFindings: []
    };
  }

  if (!dirRes.ok) {
    return {
      tool: "gitleaks",
      status: "failed",
      error: dirRes.stderr.trim() || `Gitleaks failed (exit code ${dirRes.exitCode})`,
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
      error: `Failed to read Gitleaks JSON output: ${err.message}`,
      rawFindings: []
    };
  }

  const gitInfo = isGitDirectorySafe(absTarget);
  const warnings = [];
  if (gitInfo.hasGit && !gitInfo.safeForHistory) {
    warnings.push(`Git history scan skipped for safety (${gitInfo.reason}); active file scan still completed.`);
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
        error: "Gitleaks Git history scan exceeded the 2-minute timeout",
        rawFindings
      };
    }
    if (gitRes.ok) {
      try {
        const gitFindings = readGitleaksJson(gitReport);
        rawFindings = rawFindings.concat(gitFindings);
      } catch {
        warnings.push("Failed to parse Gitleaks Git history JSON output.");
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
