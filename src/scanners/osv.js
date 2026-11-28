import fs from "node:fs";
import path from "node:path";
import { IGNORED_DIRS } from "../detector/detect-project.js";
import { runScannerProcess } from "./runner.js";

export async function runOsvScanner({
  binaryPath,
  targetDir,
  tempDir,
  timeoutMs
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
  const args = [
    "scan",
    "-r",
    "--no-resolve",
    "--format",
    "json",
    "--output-file",
    outFile
  ];

  for (const dir of IGNORED_DIRS) {
    args.push("--x-exclude", dir);
  }
  args.push(absTarget);

  // OSV-Scanner exits 0 (no vulns), 1 (vulns found), or 128 (no supported lockfiles found).
  const res = await runScannerProcess(binaryPath, args, {
    cwd: tempDir,
    timeoutMs,
    allowedExitCodes: [0, 1, 128]
  });

  if (res.timedOut) {
    return {
      tool: "osv-scanner",
      status: "timeout",
      error: "Pemeriksaan OSV-Scanner melewati batas waktu 2 menit.",
      rawResults: []
    };
  }

  if (res.exitCode === 128 && !fs.existsSync(outFile)) {
    return {
      tool: "osv-scanner",
      status: "passed",
      rawResults: []
    };
  }

  if (!res.ok || !fs.existsSync(outFile)) {
    return {
      tool: "osv-scanner",
      status: "failed",
      error: res.stderr.trim() || `OSV-Scanner gagal (kode ${res.exitCode})`,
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
      error: `Gagal membaca hasil JSON OSV-Scanner: ${err.message}`,
      rawResults: []
    };
  }
}
