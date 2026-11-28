import { runGitleaksScanner } from "./gitleaks.js";
import { DEFAULT_RULES_DIR, runSastScanner } from "./opengrep.js";
import { runOsvScanner } from "./osv.js";
import { runTrivyScanner } from "./trivy.js";

/**
 * Runs the static security scanner suite (mandatory tools plus optional OSV-Scanner) in parallel.
 */
export async function runStaticSecuritySuite({
  toolCheck,
  targetDir,
  tempDir,
  rulesDir = DEFAULT_RULES_DIR,
  skipOsv = false
}) {
  const sastEngine = toolCheck.sastEngine === "semgrep" ? "semgrep" : "opengrep";
  const osvBin = !skipOsv && toolCheck.optionalTools?.["osv-scanner"]?.installed
    ? toolCheck.optionalTools["osv-scanner"].path
    : null;

  const [sastRes, gitleaksRes, trivyRes, osvRes] = await Promise.all([
    runSastScanner({
      binaryPath: toolCheck.tools[sastEngine].path,
      engine: sastEngine,
      targetDir,
      tempDir,
      rulesDir
    }),
    runGitleaksScanner({
      binaryPath: toolCheck.tools.gitleaks.path,
      targetDir,
      tempDir
    }),
    runTrivyScanner({
      binaryPath: toolCheck.tools.trivy.path,
      targetDir,
      tempDir
    }),
    osvBin
      ? runOsvScanner({
          binaryPath: osvBin,
          targetDir,
          tempDir
        })
      : Promise.resolve({ tool: "osv-scanner", status: "not_installed", rawResults: [] })
  ]);

  const toolsStatus = {
    [sastEngine]: sastRes.status,
    gitleaks: gitleaksRes.status,
    trivy: trivyRes.status,
    "osv-scanner": osvRes.status
  };

  const toolsErrors = {};
  for (const [name, res] of [
    [sastEngine, sastRes],
    ["gitleaks", gitleaksRes],
    ["trivy", trivyRes],
    ["osv-scanner", osvRes]
  ]) {
    if (res?.error) {
      toolsErrors[name] = res.error;
    }
  }

  return {
    sastEngine,
    sastRes,
    gitleaksRes,
    trivyRes,
    osvRes,
    toolsStatus,
    toolsErrors
  };
}
