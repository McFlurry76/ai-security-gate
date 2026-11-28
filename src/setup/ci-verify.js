import { spawnSync } from "node:child_process";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { fileURLToPath } from "node:url";
import { DEFAULT_RULES_DIR } from "../scanners/opengrep.js";
import { checkTools, installPinnedTool } from "./tools.js";

const REQUIRED_PINNED_TOOLS = ["opengrep", "gitleaks", "trivy"];

/**
 * Installs pinned scanner binaries with SHA-256 verification and validates built-in rules.
 */
export async function runCiVerify({
  installFn = installPinnedTool,
  checkFn = checkTools,
  spawnFn = spawnSync,
  rulesDir = DEFAULT_RULES_DIR,
  log = console.log,
  error = console.error
} = {}) {
  for (const id of REQUIRED_PINNED_TOOLS) {
    const res = await installFn(id);
    if (!res || !res.ok) {
      error(`Failed to install ${id}: ${res?.message || "unknown error"}`);
      return { ok: false, failedTool: id, message: res?.message || "install failed" };
    }
    log(`Installed ${id} sha256=${res.sha256} at ${res.path}`);
  }

  const status = checkFn();
  if (!status.complete) {
    error("Missing required tools after setup:", status.missing);
    return { ok: false, missing: status.missing };
  }

  const opengrepPath = status.tools?.opengrep?.path;
  const valRes = spawnFn(opengrepPath, ["scan", "--validate", "--config", rulesDir], {
    stdio: "inherit",
    windowsHide: true
  });
  const exitStatus = valRes.status ?? 1;
  if (exitStatus !== 0) {
    return { ok: false, validationExitCode: exitStatus };
  }

  log("AiSG CI scanner setup and MIT rule validation passed.");
  return { ok: true };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const res = await runCiVerify();
  process.exit(res.ok ? 0 : 1);
}
