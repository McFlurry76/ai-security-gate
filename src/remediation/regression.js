import { spawnSync } from "node:child_process";
import fs from "node:fs";
import moduleApi from "node:module";
import path from "node:path";
import { IGNORED_DIRS, isPythonVirtualenvDir } from "../detector/detect-project.js";
import { runScannerProcess } from "../scanners/runner.js";
import { readTextSafe, resolveInsideRoot, toPosixRel } from "../utils/fs-safe.js";

const CHECKABLE_EXTS = new Set([
  ".js", ".mjs", ".cjs", ".json",
  ".ts", ".mts", ".cts", ".tsx",
  ".py", ".php", ".go"
]);

function collectDefaultCheckFiles(targetDir, maxFiles = 200) {
  const rootReal = fs.realpathSync(path.resolve(targetDir));
  const out = [];

  function walk(dir) {
    if (out.length >= maxFiles) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (out.length >= maxFiles) return;
      if (entry.isDirectory()) {
        const fullDir = path.join(dir, entry.name);
        if (entry.name === "env" && isPythonVirtualenvDir(fullDir)) {
          continue;
        }
        if (!IGNORED_DIRS.has(entry.name)) {
          walk(fullDir);
        }
        continue;
      }
      const ext = path.extname(entry.name).toLowerCase();
      if (CHECKABLE_EXTS.has(ext)) {
        const safe = resolveInsideRoot(rootReal, path.join(dir, entry.name));
        if (safe.safe && safe.stat.isFile()) {
          out.push(toPosixRel(rootReal, safe.resolvedPath));
        }
      }
    }
  }

  walk(rootReal);
  return out;
}

const CHECKER_CACHE = new Map();

function probeCommand(bin, args = ["--version"]) {
  const key = `${bin}|${args.join(" ")}`;
  if (CHECKER_CACHE.has(key)) {
    return CHECKER_CACHE.get(key);
  }
  const res = spawnSync(bin, args, {
    encoding: "utf8",
    timeout: 5000,
    windowsHide: true
  });
  const ok = !res.error && res.status === 0;
  CHECKER_CACHE.set(key, ok);
  return ok;
}

function resolvePythonChecker(options = {}) {
  if (options.pythonChecker === null) return null;
  if (options.pythonChecker) return options.pythonChecker;

  const candidates = process.platform === "win32"
    ? [
        { bin: "py", prefixArgs: ["-3"], probeArgs: ["-3", "--version"] },
        { bin: "python3", prefixArgs: [], probeArgs: ["--version"] },
        { bin: "python", prefixArgs: [], probeArgs: ["--version"] }
      ]
    : [
        { bin: "python3", prefixArgs: [], probeArgs: ["--version"] },
        { bin: "python", prefixArgs: [], probeArgs: ["--version"] }
      ];

  for (const cand of candidates) {
    if (probeCommand(cand.bin, cand.probeArgs)) {
      return cand;
    }
  }
  return null;
}

function resolveExternalChecker(toolName, probeArgs = ["--version"], override = undefined) {
  if (override === null) return null;
  if (typeof override === "string") return override;
  return probeCommand(toolName, probeArgs) ? toolName : null;
}

function checkTypeScriptSafe(filePath, rel) {
  const stripFn = moduleApi?.stripTypeScriptTypes;
  if (typeof stripFn !== "function") {
    return {
      status: "skipped",
      reason: "Node.js version does not include built-in TypeScript syntax stripping."
    };
  }
  const text = readTextSafe(filePath);
  if (text === null) {
    return { status: "skipped", reason: "File unreadable or exceeded size limit." };
  }
  try {
    stripFn(text, { mode: "strip" });
    return { status: "ok" };
  } catch (err) {
    if (err?.code === "ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX") {
      return {
        status: "skipped",
        reason: "Uses TypeScript syntax beyond standalone type-stripping (for example enum or JSX)."
      };
    }
    return {
      status: "error",
      error: err?.message || `Broken TypeScript syntax in ${rel}.`
    };
  }
}

/**
 * Checks syntax integrity across supported languages without executing any target project code.
 */
export async function checkSafeSyntax(targetDir, candidateFiles = [], options = {}) {
  const rootReal = fs.realpathSync(path.resolve(targetDir));
  const relFiles = candidateFiles.length > 0 ? candidateFiles : collectDefaultCheckFiles(rootReal);
  const checked = [];
  const skipped = [];
  const errors = [];

  let pythonChecker;
  let phpChecker;
  let goChecker;

  for (const rel of relFiles) {
    const abs = path.resolve(rootReal, rel);
    if (!fs.existsSync(abs)) continue;
    const safe = resolveInsideRoot(rootReal, abs);
    if (!safe.safe) {
      errors.push({ file: rel, error: "File path escapes the target project directory." });
      continue;
    }

    const ext = path.extname(safe.resolvedPath).toLowerCase();
    if (ext === ".json") {
      const text = readTextSafe(safe.resolvedPath);
      if (text === null) continue;
      try {
        JSON.parse(text);
        checked.push(rel);
      } catch (err) {
        errors.push({ file: rel, error: `Invalid JSON format after edits: ${err.message}` });
      }
      continue;
    }

    if ([".js", ".mjs", ".cjs"].includes(ext)) {
      const checkRes = await runScannerProcess(process.execPath, ["--check", safe.resolvedPath], {
        cwd: rootReal,
        timeoutMs: 15_000,
        allowedExitCodes: [0]
      });
      checked.push(rel);
      if (!checkRes.ok) {
        errors.push({
          file: rel,
          error: checkRes.stderr.trim() || "Broken JavaScript syntax after edits."
        });
      }
      continue;
    }

    if ([".ts", ".mts", ".cts"].includes(ext)) {
      const tsRes = checkTypeScriptSafe(safe.resolvedPath, rel);
      if (tsRes.status === "skipped") {
        skipped.push({ file: rel, reason: tsRes.reason });
      } else {
        checked.push(rel);
        if (tsRes.status === "error") {
          errors.push({ file: rel, error: tsRes.error });
        }
      }
      continue;
    }

    if (ext === ".tsx") {
      skipped.push({
        file: rel,
        reason: "Standalone TSX syntax verification without running project dependencies is not available."
      });
      continue;
    }

    if (ext === ".py") {
      if (pythonChecker === undefined) {
        pythonChecker = resolvePythonChecker(options);
      }
      if (!pythonChecker) {
        skipped.push({ file: rel, reason: "Python interpreter is not installed locally for syntax checking." });
        continue;
      }
      const pyScript = "import ast, sys; ast.parse(open(sys.argv[1], 'rb').read(), filename=sys.argv[1])";
      const pyRes = await runScannerProcess(
        pythonChecker.bin,
        [...(pythonChecker.prefixArgs || []), "-I", "-c", pyScript, safe.resolvedPath],
        {
          cwd: path.dirname(process.execPath),
          timeoutMs: 15_000,
          allowedExitCodes: [0]
        }
      );
      checked.push(rel);
      if (!pyRes.ok) {
        errors.push({
          file: rel,
          error: pyRes.stderr.trim() || "Broken Python syntax after edits."
        });
      }
      continue;
    }

    if (ext === ".php") {
      if (phpChecker === undefined) {
        phpChecker = resolveExternalChecker("php", ["--version"], options.phpBin);
      }
      if (!phpChecker) {
        skipped.push({ file: rel, reason: "PHP CLI is not installed locally for syntax checking." });
        continue;
      }
      const phpRes = await runScannerProcess(phpChecker, ["-l", safe.resolvedPath], {
        cwd: path.dirname(process.execPath),
        timeoutMs: 15_000,
        allowedExitCodes: [0]
      });
      checked.push(rel);
      if (!phpRes.ok) {
        errors.push({
          file: rel,
          error: (phpRes.stderr || phpRes.stdout).trim() || "Broken PHP syntax after edits."
        });
      }
      continue;
    }

    if (ext === ".go") {
      if (goChecker === undefined) {
        goChecker = resolveExternalChecker("gofmt", ["-h"], options.gofmtBin);
      }
      if (!goChecker) {
        skipped.push({ file: rel, reason: "gofmt is not installed locally for Go syntax checking." });
        continue;
      }
      const goRes = await runScannerProcess(goChecker, ["-e", safe.resolvedPath], {
        cwd: path.dirname(process.execPath),
        timeoutMs: 15_000,
        allowedExitCodes: [0]
      });
      checked.push(rel);
      if (!goRes.ok) {
        errors.push({
          file: rel,
          error: goRes.stderr.trim() || "Broken Go syntax after edits."
        });
      }
    }
  }

  return {
    ok: errors.length === 0,
    checkedCount: checked.length,
    skippedCount: skipped.length,
    skipped,
    errors
  };
}

export function detectSecurityRegressions(previousFindings = [], freshFindings = []) {
  const prevKeys = new Set(
    (previousFindings || []).map((f) => `${f.fingerprint}|${f.location?.file || ""}`)
  );

  const newFindings = (freshFindings || []).filter((f) => {
    if (f.verification_status === "rejected") return false;
    return !prevKeys.has(`${f.fingerprint}|${f.location?.file || ""}`);
  });

  const blockingNew = newFindings.filter(
    (f) => f.verification_status === "confirmed" && (f.severity === "critical" || f.severity === "high")
  );

  return {
    ok: blockingNew.length === 0,
    newCount: newFindings.length,
    blockingNewCount: blockingNew.length,
    newFindings
  };
}

export async function runAntiRegressionChecks({
  targetDir,
  previousFindings = [],
  freshFindings = [],
  changedFiles = [],
  allowProjectTestScript = false,
  projectTestArgs = ["test"],
  syntaxOptions = {}
}) {
  const securityReg = detectSecurityRegressions(previousFindings, freshFindings);
  const syntaxReg = targetDir
    ? await checkSafeSyntax(targetDir, changedFiles, syntaxOptions)
    : { ok: true, checkedCount: 0, skippedCount: 0, skipped: [], errors: [] };

  let functionalTest = {
    executed: false,
    ok: true,
    note: "Target project test script was not run automatically (safe default setting)."
  };

  if (allowProjectTestScript && targetDir) {
    const npmBin = process.platform === "win32" ? "npm.cmd" : "npm";
    const isWinCmd = process.platform === "win32";
    const cmd = isWinCmd ? (process.env.ComSpec || "cmd.exe") : npmBin;
    const args = isWinCmd ? ["/d", "/c", npmBin, ...projectTestArgs] : projectTestArgs;
    const res = await runScannerProcess(cmd, args, {
      cwd: path.resolve(targetDir),
      timeoutMs: 60_000,
      allowedExitCodes: [0]
    });
    functionalTest = {
      executed: true,
      ok: res.ok,
      note: res.ok
        ? "User-approved project tests passed without errors."
        : (res.stderr.trim() || res.stdout.trim() || `Project tests failed (exit code ${res.exitCode}).`)
    };
  }

  return {
    ok: securityReg.ok && syntaxReg.ok && functionalTest.ok,
    security_regression: {
      ok: securityReg.ok,
      new_count: securityReg.newCount,
      blocking_new_count: securityReg.blockingNewCount,
      new_finding_ids: securityReg.newFindings.map((f) => f.finding_id)
    },
    syntax_check: {
      ok: syntaxReg.ok,
      checked_count: syntaxReg.checkedCount,
      skipped_count: syntaxReg.skippedCount || 0,
      skipped: syntaxReg.skipped || [],
      errors: syntaxReg.errors
    },
    functional_test: functionalTest
  };
}
