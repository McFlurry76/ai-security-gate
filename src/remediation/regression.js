import fs from "node:fs";
import path from "node:path";
import { IGNORED_DIRS } from "../detector/detect-project.js";
import { runScannerProcess } from "../scanners/runner.js";
import { readTextSafe, resolveInsideRoot, toPosixRel } from "../utils/fs-safe.js";

function collectDefaultCheckFiles(targetDir, maxFiles = 200) {
  const rootReal = fs.realpathSync(path.resolve(targetDir));
  const out = [];

  function walk(dir) {
    if (out.length >= maxFiles) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (out.length >= maxFiles) return;
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) {
          walk(path.join(dir, entry.name));
        }
        continue;
      }
      const ext = path.extname(entry.name).toLowerCase();
      if ([".js", ".mjs", ".cjs", ".json"].includes(ext)) {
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

/**
 * Memeriksa keutuhan tulisan file JSON dan JavaScript tanpa menjalankan kode target sama sekali.
 */
export async function checkSafeSyntax(targetDir, candidateFiles = []) {
  const rootReal = fs.realpathSync(path.resolve(targetDir));
  const relFiles = candidateFiles.length > 0 ? candidateFiles : collectDefaultCheckFiles(rootReal);
  const checked = [];
  const errors = [];

  for (const rel of relFiles) {
    const abs = path.resolve(rootReal, rel);
    if (!fs.existsSync(abs)) continue;
    const safe = resolveInsideRoot(rootReal, abs);
    if (!safe.safe) {
      errors.push({ file: rel, error: "Jalur file keluar dari folder proyek target." });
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
        errors.push({ file: rel, error: `Format JSON rusak setelah perubahan: ${err.message}` });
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
          error: checkRes.stderr.trim() || "Susunan kode JavaScript salah ketik atau rusak setelah perubahan."
        });
      }
    }
  }

  return {
    ok: errors.length === 0,
    checkedCount: checked.length,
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
  projectTestArgs = ["test"]
}) {
  const securityReg = detectSecurityRegressions(previousFindings, freshFindings);
  const syntaxReg = targetDir
    ? await checkSafeSyntax(targetDir, changedFiles)
    : { ok: true, checkedCount: 0, errors: [] };

  let functionalTest = {
    executed: false,
    ok: true,
    note: "Uji fitur bawaan proyek tidak dijalankan otomatis (setelan aman bawaan)."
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
        ? "Uji fitur proyek yang Anda izinkan lulus tanpa eror."
        : (res.stderr.trim() || res.stdout.trim() || `Uji fitur proyek gagal (kode ${res.exitCode}).`)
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
      errors: syntaxReg.errors
    },
    functional_test: functionalTest
  };
}
