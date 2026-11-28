import fs from "node:fs";
import path from "node:path";
import { getScannerExclusionsForTarget } from "../detector/detect-project.js";
import { runScannerProcess } from "./runner.js";

function buildOsvArgs({ outFile, absTarget, offline = false }) {
  const args = [
    "scan",
    "-r",
    "--no-resolve",
    "--format",
    "json",
    "--output-file",
    outFile
  ];

  // Prefix with g: glob so osv-scanner does not reject exclusions when cwd differs from scan root drive.
  const { genericDirs, pythonVenvPaths } = getScannerExclusionsForTarget(absTarget);
  for (const dir of genericDirs) {
    args.push("--x-exclude", `g:${dir}/**`);
    args.push("--x-exclude", `g:**/${dir}/**`);
  }
  for (const venvRel of pythonVenvPaths) {
    args.push("--x-exclude", `g:${venvRel}/**`);
  }

  if (offline) {
    args.push("--offline", "--offline-vulnerabilities");
  }

  args.push(absTarget);
  return args;
}

function isOsvNetworkFailure(res) {
  const diag = `${res?.stderr || ""}\n${res?.stdout || ""}`;
  return /api\.osv\.dev|vulnmatch\/osvdev|connectex|connection refused|no such host|i\/o timeout|network is unreachable|max retries exceeded/i.test(diag);
}

function formatOsvError(res) {
  const lines = String(res?.stderr || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const tail = lines.slice(-2).join(" | ");
  return tail || `OSV-Scanner failed (exit code ${res?.exitCode ?? "unknown"})`;
}

export const DEFAULT_OSV_TIMEOUT_MS = 25_000;

export async function runOsvScanner({
  binaryPath,
  targetDir,
  tempDir,
  timeoutMs = DEFAULT_OSV_TIMEOUT_MS
}) {
  if (!binaryPath) {
    return {
      tool: "osv-scanner",
      status: "not_installed",
      rawResults: []
    };
  }

  const absTarget = path.resolve(targetDir);
  const outFile = path.join(tempDir, "osv.json");
  const args = buildOsvArgs({ outFile, absTarget, offline: false });

  // OSV-Scanner exits 0 (no vulns), 1 (vulns found), or 128 (no supported lockfiles found).
  let res = await runScannerProcess(binaryPath, args, {
    cwd: tempDir,
    timeoutMs,
    allowedExitCodes: [0, 1, 128]
  });

  if (res.exitCode === 128 && !fs.existsSync(outFile)) {
    return {
      tool: "osv-scanner",
      status: "passed",
      rawResults: []
    };
  }

  if (res.timedOut || ((!res.ok || !fs.existsSync(outFile)) && isOsvNetworkFailure(res))) {
    const offlineArgs = buildOsvArgs({ outFile, absTarget, offline: true });
    const offlineRes = await runScannerProcess(binaryPath, offlineArgs, {
      cwd: tempDir,
      timeoutMs: Math.min(timeoutMs, 10_000),
      allowedExitCodes: [0, 1, 128]
    });

    if (offlineRes.exitCode === 128 && !fs.existsSync(outFile)) {
      return { tool: "osv-scanner", status: "passed", rawResults: [] };
    }
    if (offlineRes.ok && fs.existsSync(outFile)) {
      res = offlineRes;
    } else {
      const waitSec = Math.max(1, Math.round(timeoutMs / 1000));
      return {
        tool: "osv-scanner",
        status: "skipped_offline",
        error: res.timedOut
          ? `OSV-Scanner timed out reaching api.osv.dev after ${waitSec}s and no local offline database is cached.`
          : "OSV online database (api.osv.dev) could not be reached and no local offline database is cached.",
        rawResults: []
      };
    }
  }

  if (!res.ok || !fs.existsSync(outFile)) {
    return {
      tool: "osv-scanner",
      status: "failed",
      error: formatOsvError(res),
      rawResults: []
    };
  }

  try {
    const rawText = fs.readFileSync(outFile, "utf8").trim();
    if (!rawText) {
      return { tool: "osv-scanner", status: "passed", rawResults: [] };
    }
    const parsed = JSON.parse(rawText);
    return {
      tool: "osv-scanner",
      status: "passed",
      rawResults: Array.isArray(parsed.results) ? parsed.results : []
    };
  } catch (err) {
    return {
      tool: "osv-scanner",
      status: "failed",
      error: `Failed to parse OSV-Scanner JSON output: ${err.message}`,
      rawResults: []
    };
  }
}
