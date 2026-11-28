import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const MAX_TEXT_READ_BYTES = 2 * 1024 * 1024;

export function sanitizeProjectName(projectPath) {
  const base = path.basename(path.resolve(projectPath)) || "project";
  const cleaned = base.toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "");
  return cleaned || "project";
}

export function getReportsBaseDir() {
  if (process.env.AISG_REPORTS_DIR) {
    return path.resolve(process.env.AISG_REPORTS_DIR);
  }
  return path.join(os.homedir(), ".aisg", "reports");
}

export function findLatestReportFile(targetDir, fileName) {
  const slug = sanitizeProjectName(targetDir);
  const projectReportsDir = path.join(getReportsBaseDir(), slug);
  if (!fs.existsSync(projectReportsDir)) return null;

  const runDirs = fs
    .readdirSync(projectReportsDir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && d.name.startsWith("run-"))
    .map((d) => d.name)
    .sort()
    .reverse();

  for (const dirName of runDirs) {
    const candidate = path.join(projectReportsDir, dirName, fileName);
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

export function createRunOutputDir(projectPath, customOutDir = null, runId = null) {
  if (customOutDir) {
    const resolved = path.resolve(customOutDir);
    fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
    return resolved;
  }
  const slug = sanitizeProjectName(projectPath);
  const stamp = runId || formatRunStamp(new Date());
  const dir = path.join(getReportsBaseDir(), slug, `run-${stamp}`);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

export function formatRunStamp(date) {
  return date.toISOString().replace(/[:.]/g, "-");
}

// Reject symlinks escaping the target root so hostile repos cannot expose host files.
export function resolveInsideRoot(rootRealPath, candidatePath) {
  const stat = fs.lstatSync(candidatePath);
  if (stat.isSymbolicLink()) {
    const resolved = fs.realpathSync(candidatePath);
    const rel = path.relative(rootRealPath, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      return { safe: false, reason: "symlink_outside_root", stat };
    }
    return { safe: true, resolvedPath: resolved, stat: fs.statSync(resolved) };
  }
  const resolved = fs.realpathSync(candidatePath);
  const rel = path.relative(rootRealPath, resolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    return { safe: false, reason: "path_outside_root", stat };
  }
  return { safe: true, resolvedPath: resolved, stat };
}

export function readTextSafe(filePath, maxBytes = MAX_TEXT_READ_BYTES) {
  const stat = fs.statSync(filePath);
  if (!stat.isFile() || stat.size > maxBytes) {
    return null;
  }
  const buf = fs.readFileSync(filePath);
  if (buf.includes(0)) {
    return null;
  }
  return buf.toString("utf8");
}

export function toPosixRel(rootPath, filePath) {
  const rel = path.relative(rootPath, filePath);
  return rel.split(path.sep).join("/");
}
