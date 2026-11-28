import fs from "node:fs";
import path from "node:path";
import { MAX_TEXT_READ_BYTES, readTextSafe, resolveInsideRoot, toPosixRel } from "../utils/fs-safe.js";

export const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  ".venv",
  "venv",
  "vendor",
  "dist",
  "build",
  ".next",
  ".nuxt",
  "out",
  "target",
  "__pycache__",
  "coverage",
  ".aisg"
]);

const BUILD_OR_VENDOR_DIRS = new Set(["vendor", "dist", "build", "out", "target"]);

export function isPythonVirtualenvDir(dirPath) {
  if (!dirPath || !fs.existsSync(dirPath)) return false;
  return (
    fs.existsSync(path.join(dirPath, "pyvenv.cfg")) ||
    fs.existsSync(path.join(dirPath, "Scripts", "python.exe")) ||
    fs.existsSync(path.join(dirPath, "bin", "python")) ||
    fs.existsSync(path.join(dirPath, "bin", "python3"))
  );
}

/**
 * Returns directory exclusions for scanners, excluding "env" only when it is a real Python virtualenv.
 */
export function getIgnoredDirsForTarget(targetDir) {
  const dirs = new Set(IGNORED_DIRS);
  if (targetDir) {
    const envDir = path.join(path.resolve(targetDir), "env");
    if (fs.existsSync(envDir) && isPythonVirtualenvDir(envDir)) {
      dirs.add("env");
    }
  }
  return [...dirs];
}

export const IGNORED_BINARY_EXTS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
  ".mp4", ".mov", ".avi", ".mkv", ".mp3", ".wav",
  ".zip", ".tar", ".gz", ".7z", ".rar",
  ".pdf", ".exe", ".dll", ".so", ".dylib", ".bin",
  ".woff", ".woff2", ".ttf", ".eot"
]);

const EXT_TO_LANG = new Map([
  [".js", "javascript"],
  [".mjs", "javascript"],
  [".cjs", "javascript"],
  [".jsx", "javascript"],
  [".ts", "typescript"],
  [".tsx", "typescript"],
  [".py", "python"],
  [".go", "go"],
  [".php", "php"],
  [".rb", "ruby"],
  [".java", "java"],
  [".kt", "kotlin"],
  [".rs", "rust"],
  [".cs", "csharp"],
  [".sql", "sql"]
]);

const ECOMMERCE_SIGNAL_RE = /\b(cart|checkout|order|orders|payment|payments|webhook|coupon|discount|voucher|price|invoice|midtrans|xendit|stripe)\b/i;
const AUTH_SIGNAL_RE = /\b(login|signin|signup|register|password|jwt|session|oauth|auth|admin|role)\b/i;

export function detectProject(projectPath) {
  const rootReal = fs.realpathSync(path.resolve(projectPath));
  const languages = new Set();
  const frameworks = new Set();
  const domains = new Set();
  const manifests = [];
  const excludedBuildDirs = new Set();
  const skipped = { dirs: 0, symlinksOutside: 0, oversizedOrBinary: 0, excludedBuildDirs: [] };
  const sampleSignals = { auth: false, ecommerce: false, database: false, docker: false, frontend: false, backendApi: false, aiFeatures: false };
  let totalSourceFiles = 0;

  function inspectPackageJson(filePath) {
    const raw = readTextSafe(filePath);
    if (!raw) return;
    try {
      const pkg = JSON.parse(raw);
      const deps = { ...pkg.dependencies, ...pkg.devDependencies };
      const names = Object.keys(deps || {});
      const map = [
        ["express", "Express"],
        ["fastify", "Fastify"],
        ["@nestjs/core", "NestJS"],
        ["next", "Next.js"],
        ["react", "React"],
        ["vue", "Vue"],
        ["svelte", "Svelte"],
        ["prisma", "Prisma"],
        ["@prisma/client", "Prisma"],
        ["drizzle-orm", "Drizzle"],
        ["mongoose", "Mongoose"],
        ["sequelize", "Sequelize"],
        ["knex", "Knex"],
        ["stripe", "Stripe"],
        ["openai", "OpenAI SDK"],
        ["@anthropic-ai/sdk", "Anthropic SDK"],
        ["@google/genai", "Google GenAI SDK"]
      ];
      for (const [depKey, label] of map) {
        if (names.includes(depKey)) {
          frameworks.add(label);
        }
      }
      if (names.some((n) => ["react", "vue", "svelte", "next"].includes(n))) {
        sampleSignals.frontend = true;
      }
      if (names.some((n) => ["express", "fastify", "@nestjs/core", "koa", "hapi"].includes(n))) {
        sampleSignals.backendApi = true;
      }
      if (names.some((n) => ["prisma", "@prisma/client", "drizzle-orm", "mongoose", "sequelize", "knex", "pg", "mysql2", "sqlite3"].includes(n))) {
        sampleSignals.database = true;
      }
      if (names.some((n) => ["openai", "@anthropic-ai/sdk", "@google/genai", "@modelcontextprotocol/sdk"].includes(n))) {
        sampleSignals.aiFeatures = true;
      }
      if (names.some((n) => ["stripe", "midtrans-client", "xendit-node"].includes(n))) {
        sampleSignals.ecommerce = true;
      }
    } catch {
      // Ignore malformed package.json rather than executing or crashing on target files.
    }
  }

  function walk(dirPath) {
    const entries = fs.readdirSync(dirPath, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(dirPath, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === "env" && isPythonVirtualenvDir(fullPath)) {
          skipped.dirs += 1;
          continue;
        }
        if (IGNORED_DIRS.has(entry.name)) {
          skipped.dirs += 1;
          if (BUILD_OR_VENDOR_DIRS.has(entry.name)) {
            excludedBuildDirs.add(toPosixRel(rootReal, fullPath));
          }
          continue;
        }
        const check = resolveInsideRoot(rootReal, fullPath);
        if (!check.safe) {
          skipped.symlinksOutside += 1;
          continue;
        }
        walk(check.resolvedPath);
        continue;
      }

      const check = resolveInsideRoot(rootReal, fullPath);
      if (!check.safe) {
        skipped.symlinksOutside += 1;
        continue;
      }
      if (!check.stat.isFile()) {
        continue;
      }

      const rel = toPosixRel(rootReal, fullPath);
      const lowerName = entry.name.toLowerCase();
      const ext = path.extname(lowerName);

      if (IGNORED_BINARY_EXTS.has(ext) || check.stat.size > MAX_TEXT_READ_BYTES) {
        skipped.oversizedOrBinary += 1;
        continue;
      }

      if (lowerName === "package.json") {
        manifests.push(rel);
        languages.add("javascript");
        inspectPackageJson(check.resolvedPath);
      } else if (lowerName === "tsconfig.json") {
        languages.add("typescript");
      } else if (lowerName === "requirements.txt" || lowerName === "pyproject.toml") {
        manifests.push(rel);
        languages.add("python");
      } else if (lowerName === "go.mod") {
        manifests.push(rel);
        languages.add("go");
      } else if (lowerName === "composer.json") {
        manifests.push(rel);
        languages.add("php");
      } else if (lowerName === "gemfile") {
        manifests.push(rel);
        languages.add("ruby");
      } else if (lowerName === "pom.xml" || lowerName === "build.gradle") {
        manifests.push(rel);
        languages.add("java");
      } else if (lowerName === "cargo.toml") {
        manifests.push(rel);
        languages.add("rust");
      } else if (lowerName === "dockerfile" || lowerName.startsWith("docker-compose")) {
        manifests.push(rel);
        sampleSignals.docker = true;
      } else if (rel.startsWith(".github/workflows/")) {
        manifests.push(rel);
        sampleSignals.docker = true;
      } else if (lowerName === "schema.prisma" || ext === ".sql") {
        sampleSignals.database = true;
      }

      const lang = EXT_TO_LANG.get(ext);
      if (lang) {
        languages.add(lang);
        totalSourceFiles += 1;
      }

      if (ECOMMERCE_SIGNAL_RE.test(rel)) {
        sampleSignals.ecommerce = true;
      }
      if (AUTH_SIGNAL_RE.test(rel)) {
        sampleSignals.auth = true;
      }
      if (/\b(routes|controllers|api|server)\b/i.test(rel)) {
        sampleSignals.backendApi = true;
      }
      if (/\b(pages|components|public|views|client)\b/i.test(rel) || ext === ".jsx" || ext === ".tsx" || ext === ".html") {
        sampleSignals.frontend = true;
      }

      if (lang && totalSourceFiles <= 80) {
        const text = readTextSafe(check.resolvedPath, 256 * 1024);
        if (text) {
          if (ECOMMERCE_SIGNAL_RE.test(text)) sampleSignals.ecommerce = true;
          if (AUTH_SIGNAL_RE.test(text)) sampleSignals.auth = true;
          if (/\b(SELECT\s+.*FROM|INSERT\s+INTO|UPDATE\s+.*SET|prisma\.|sequelize|knex|mongoose|sqlite|postgres)\b/i.test(text)) {
            sampleSignals.database = true;
          }
          if (/\b(app\.(get|post|put|delete)|router\.(get|post|put|delete)|@app\.route|http\.createServer)\b/.test(text)) {
            sampleSignals.backendApi = true;
          }
        }
      }
    }
  }

  walk(rootReal);

  if (sampleSignals.backendApi || sampleSignals.auth) domains.add("web");
  if (sampleSignals.backendApi) domains.add("backend_api");
  if (sampleSignals.database) domains.add("database");
  if (sampleSignals.ecommerce) domains.add("ecommerce");
  if (sampleSignals.docker) domains.add("infra_devops");
  if (sampleSignals.frontend) domains.add("frontend");
  if (sampleSignals.aiFeatures) domains.add("ai_features");

  const profileKnown = languages.size > 0 || frameworks.size > 0 || domains.size > 0;
  if (!profileKnown) {
    domains.add("general_baseline");
  }

  const sortedExcludedBuildDirs = [...excludedBuildDirs].sort();
  skipped.excludedBuildDirs = sortedExcludedBuildDirs;

  const notes = [];
  if (!profileKnown) {
    notes.push("No specific programming language or framework was recognized; universal baseline security checks will still run.");
  }
  if (sortedExcludedBuildDirs.length > 0) {
    notes.push(
      `Skipped build/vendor folders during scanning (${sortedExcludedBuildDirs.join(", ")}). Confirm no original source code or secrets live inside them.`
    );
  }

  return {
    projectName: path.basename(rootReal),
    profileKnown,
    languages: [...languages].sort(),
    frameworks: [...frameworks].sort(),
    domains: [...domains].sort(),
    manifests: manifests.sort(),
    totalSourceFiles,
    skipped,
    signals: sampleSignals,
    notes
  };
}
