import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getScannerExclusionsForTarget } from "../detector/detect-project.js";
import { runScannerProcess } from "./runner.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_RULES_DIR = path.resolve(__dirname, "..", "..", "rules");

export async function runSastScanner({
  binaryPath,
  engine = "opengrep",
  targetDir,
  tempDir,
  rulesDir = DEFAULT_RULES_DIR,
  extraRulesDir = null,
  timeoutMs
}) {
  const outFile = path.join(tempDir, `${engine}.json`);
  const args = [
    "scan",
    "--config",
    rulesDir,
    "--json-output",
    outFile
  ];

  if (extraRulesDir && fs.existsSync(extraRulesDir)) {
    args.push("--config", extraRulesDir);
  }

  const { genericDirs, pythonVenvPaths } = getScannerExclusionsForTarget(targetDir);
  for (const dir of genericDirs) {
    args.push("--exclude", dir);
  }
  for (const venvRel of pythonVenvPaths) {
    args.push("--exclude", `${venvRel}/**`);
  }

  args.push(path.resolve(targetDir));

  const res = await runScannerProcess(binaryPath, args, {
    cwd: tempDir,
    timeoutMs,
    allowedExitCodes: [0, 1]
  });

  if (res.timedOut) {
    return {
      tool: engine,
      status: "timeout",
      error: "Scanner exceeded the 2-minute timeout",
      rawFindings: []
    };
  }

  if (!res.ok || !fs.existsSync(outFile)) {
    return {
      tool: engine,
      status: "failed",
      error: res.stderr.trim() || `${engine} output file missing (exit code ${res.exitCode})`,
      rawFindings: []
    };
  }

  try {
    const parsed = JSON.parse(fs.readFileSync(outFile, "utf8"));
    return {
      tool: engine,
      status: "passed",
      errors: parsed.errors || [],
      rawFindings: Array.isArray(parsed.results) ? parsed.results : []
    };
  } catch (err) {
    return {
      tool: engine,
      status: "failed",
      error: `Failed to parse ${engine} JSON output: ${err.message}`,
      rawFindings: []
    };
  }
}
