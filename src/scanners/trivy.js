import fs from "node:fs";
import path from "node:path";
import { getScannerExclusionsForTarget } from "../detector/detect-project.js";
import { runScannerProcess } from "./runner.js";

export async function runTrivyScanner({
  binaryPath,
  targetDir,
  tempDir,
  timeoutMs
}) {
  const absTarget = path.resolve(targetDir);
  const outFile = path.join(tempDir, "trivy.json");
  const args = [
    "fs",
    "--scanners",
    "vuln,misconfig",
    "--format",
    "json",
    "--output",
    outFile,
    "--quiet"
  ];

  const { genericDirs, pythonVenvPaths } = getScannerExclusionsForTarget(absTarget);
  for (const dir of genericDirs) {
    args.push("--skip-dirs", dir);
  }
  for (const venvRel of pythonVenvPaths) {
    args.push("--skip-dirs", path.resolve(absTarget, venvRel));
  }

  args.push(absTarget);

  const res = await runScannerProcess(binaryPath, args, {
    cwd: tempDir,
    timeoutMs,
    allowedExitCodes: [0]
  });

  if (res.timedOut) {
    return {
      tool: "trivy",
      status: "timeout",
      error: "Trivy scan exceeded the 2-minute timeout",
      rawResults: []
    };
  }

  if (!res.ok || !fs.existsSync(outFile)) {
    return {
      tool: "trivy",
      status: "failed",
      error: res.stderr.trim() || `Trivy failed (exit code ${res.exitCode})`,
      rawResults: []
    };
  }

  try {
    const parsed = JSON.parse(fs.readFileSync(outFile, "utf8"));
    return {
      tool: "trivy",
      status: "passed",
      rawResults: Array.isArray(parsed.Results) ? parsed.Results : []
    };
  } catch (err) {
    return {
      tool: "trivy",
      status: "failed",
      error: `Failed to parse Trivy JSON output: ${err.message}`,
      rawResults: []
    };
  }
}
