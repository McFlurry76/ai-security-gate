import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { detectProject } from "../detector/detect-project.js";
import { evaluateGate } from "../gate/evaluate.js";
import { normalizeAllFindings } from "../normalizer/normalize.js";
import { sanitizeOutputText } from "../normalizer/redact.js";
import { buildFixPlan, writeFixPlanArtifacts } from "../remediation/preview.js";
import { verifyFixesAndRetest } from "../remediation/retest.js";
import { formatHistoryMarkdown, readProjectHistory, writeAuditReports } from "../reporter/report.js";
import { DEFAULT_RULES_DIR } from "../scanners/opengrep.js";
import { runStaticSecuritySuite } from "../scanners/suite.js";
import { runZapScanner } from "../scanners/zap.js";
import { checkTools } from "../setup/tools.js";
import { findLatestReportFile, getReportsBaseDir, readTextSafe, resolveInsideRoot } from "../utils/fs-safe.js";

const PROTOCOL_VERSION = "2024-11-05";
const SERVER_INFO = {
  name: "aisg",
  version: "1.0.0"
};

export const MCP_TOOLS = [
  {
    name: "aisg_check_tools",
    description:
      "Cek kesiapan seluruh alat pemeriksa AiSG (wajib: Opengrep/Semgrep, Gitleaks, Trivy; opsional Tahap 3: OSV-Scanner, OWASP ZAP, Docker) tanpa memasang atau mengunduh apa pun.",
    inputSchema: {
      type: "object",
      properties: {
        sastEngine: {
          type: "string",
          enum: ["opengrep", "semgrep"],
          description: "Mesin pemindai kode yang dipilih (bawaan: opengrep)"
        }
      }
    }
  },
  {
    name: "aisg_scan",
    description:
      "Jalankan audit keamanan kode sumber, rahasia, dan ketergantungan proyek target menggunakan Opengrep, Gitleaks, Trivy, serta OSV-Scanner jika terpasang, lalu hasilkan status gerbang dan laporan 4 blok.",
    inputSchema: {
      type: "object",
      properties: {
        targetDir: { type: "string", description: "Jalur folder proyek yang diaudit" },
        aiFindingsPath: { type: "string", description: "Jalur file JSON opsional berisi temuan analisis AI" },
        outDir: { type: "string", description: "Folder keluaran laporan opsional (bawaan ke folder pusat ~/.aisg/reports)" },
        sastEngine: { type: "string", enum: ["opengrep", "semgrep"] },
        skipOsv: { type: "boolean", description: "Lewati OSV-Scanner meski terpasang" }
      },
      required: ["targetDir"]
    }
  },
  {
    name: "aisg_scan_live",
    description:
      "Jalankan uji keamanan aplikasi berjalan dengan OWASP ZAP hanya untuk localhost, IP lokal, atau domain staging terdaftar yang sudah dikonfirmasi pemilik. Selalu memblokir domain/IP publik.",
    inputSchema: {
      type: "object",
      properties: {
        targetUrl: { type: "string", description: "URL aplikasi berjalan, misalnya http://127.0.0.1:3000" },
        targetDir: { type: "string", description: "Folder proyek opsional untuk membaca .aisg-live.json dan .aisg-exceptions.json" },
        mode: { type: "string", enum: ["quick", "full"], description: "quick (pasif) atau full (dengan otentikasi tes)" },
        authHeader: { type: "string", description: "Header otentikasi akun tes opsional untuk mode full" },
        confirmStaging: { type: "boolean", description: "Konfirmasi eksplisit pemilik jika menguji host staging terdaftar" },
        zapApiUrl: { type: "string", description: "Alamat API daemon ZAP lokal opsional" },
        outDir: { type: "string", description: "Folder keluaran laporan opsional" }
      },
      required: ["targetUrl"]
    }
  },
  {
    name: "aisg_check_gate",
    description:
      "Hitung ulang status Gerbang AiSG (PASSED atau BLOCKED) berdasarkan findings.json terbaru dan pengecualian bertanggal kedaluwarsa di .aisg-exceptions.json.",
    inputSchema: {
      type: "object",
      properties: {
        targetDir: { type: "string", description: "Jalur folder proyek target" },
        findingsPath: { type: "string", description: "Jalur file findings.json opsional; jika kosong, otomatis mengambil hasil audit terbaru proyek" },
        date: { type: "string", description: "Tanggal acuan evaluasi YYYY-MM-DD opsional" }
      },
      required: ["targetDir"]
    }
  },
  {
    name: "aisg_read_report",
    description:
      "Baca isi laporan 4 blok ramah manusia (REPORT.md) terbaru yang tersimpan aman di folder laporan AiSG tanpa membocorkan file rahasia mentah.",
    inputSchema: {
      type: "object",
      properties: {
        targetDir: { type: "string", description: "Jalur folder proyek untuk mencari REPORT.md terbarunya" },
        reportPath: { type: "string", description: "Jalur langsung ke REPORT.md opsional" }
      }
    }
  },
  {
    name: "aisg_fix_plan",
    description:
      "Susun pratinjau rencana perbaikan ramah manusia sesuai 3 mode batas izin (strict, balanced bawaan, atau auto) tanpa mengubah file kode sebelum disetujui.",
    inputSchema: {
      type: "object",
      properties: {
        targetDir: { type: "string", description: "Jalur folder proyek target" },
        findingsPath: { type: "string", description: "Jalur file findings.json opsional" },
        fixMode: { type: "string", enum: ["strict", "balanced", "auto"], description: "Mode izin perbaikan (bawaan: balanced)" },
        decisions: { type: "object", description: "Peta persetujuan/penolakan per finding_id opsional" },
        outDir: { type: "string", description: "Folder penyimpanan rencana perbaikan opsional" }
      },
      required: ["targetDir"]
    }
  },
  {
    name: "aisg_verify_fix",
    description:
      "Jalankan tes ulang otomatis memakai pemindai nyata dan pemeriksaan anti-regresi sesudah perbaikan diterapkan. Menolak status selesai tanpa bukti bersih.",
    inputSchema: {
      type: "object",
      properties: {
        targetDir: { type: "string", description: "Jalur folder proyek target" },
        findingsPath: { type: "string", description: "Jalur findings.json sebelum perbaikan (opsional)" },
        targetUrl: { type: "string", description: "URL aplikasi lokal/staging opsional untuk tes ulang OWASP ZAP" },
        mode: { type: "string", enum: ["quick", "full"] },
        authHeader: { type: "string" },
        confirmStaging: { type: "boolean" },
        zapApiUrl: { type: "string" },
        endpointChecks: { type: "array", description: "Daftar uji akses HTTP opsional untuk membuktikan celah logika" },
        changedFiles: { type: "array", description: "Daftar jalur file relatif yang diperiksa keutuhan tulisannya" },
        allowProjectTestScript: { type: "boolean", description: "Jalankan uji fitur bawaan proyek hanya jika disetujui pengguna" },
        outDir: { type: "string" }
      },
      required: ["targetDir"]
    }
  },
  {
    name: "aisg_history",
    description:
      "Baca riwayat audit keamanan AiSG dari waktu ke waktu untuk satu proyek (status LOLOS/DIBLOKIR, temuan terbuka, selesai teruji, dan pengecualian).",
    inputSchema: {
      type: "object",
      properties: {
        targetDir: { type: "string", description: "Jalur folder proyek target" }
      },
      required: ["targetDir"]
    }
  }
];

function loadAiFindingsSafe(aiFindingsPath) {
  if (!aiFindingsPath) return [];
  const abs = path.resolve(aiFindingsPath);
  const raw = readTextSafe(abs);
  if (!raw) throw new Error("File temuan AI tidak dapat dibaca atau melebihi batas ukuran.");
  const parsed = JSON.parse(raw);
  if (Array.isArray(parsed)) return parsed;
  if (Array.isArray(parsed?.findings)) return parsed.findings;
  return [];
}

export async function callMcpTool(name, args = {}) {
  if (name === "aisg_check_tools") {
    const sastEngine = args.sastEngine === "semgrep" ? "semgrep" : "opengrep";
    return checkTools({ sastEngine });
  }

  if (name === "aisg_scan") {
    if (!args.targetDir) throw new Error("Parameter targetDir wajib diisi.");
    const targetDir = path.resolve(args.targetDir);
    if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
      throw new Error(`Folder proyek tidak ditemukan: ${targetDir}`);
    }

    const sastEngine = args.sastEngine === "semgrep" ? "semgrep" : "opengrep";
    const toolCheck = checkTools({ sastEngine, optionalToolIds: ["osv-scanner"] });
    if (!toolCheck.complete) {
      return {
        gate_status: "BLOCKED",
        error: "Alat pemeriksa wajib belum terpasang lengkap. Jangan memasang otomatis tanpa persetujuan pengguna.",
        missing_tools: toolCheck.missing,
        tools: toolCheck.tools
      };
    }

    const profile = detectProject(targetDir);
    const aiFindings = loadAiFindingsSafe(args.aiFindingsPath);

    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "aisg-mcp-scan-"));
    try {
      const suite = await runStaticSecuritySuite({
        toolCheck,
        targetDir,
        tempDir,
        rulesDir: DEFAULT_RULES_DIR,
        skipOsv: Boolean(args.skipOsv)
      });

      const toolsStatus = suite.toolsStatus;

      const findings = normalizeAllFindings({
        targetDir,
        sastResult: suite.sastRes,
        gitleaksResult: suite.gitleaksRes,
        trivyResult: suite.trivyRes,
        osvResult: suite.osvRes,
        aiFindings
      });

      const gateResult = evaluateGate({ targetDir, findings, toolsStatus });
      const written = writeAuditReports({
        targetDir,
        profile,
        toolsStatus,
        gateResult,
        outDir: args.outDir ? path.resolve(args.outDir) : null
      });

      return {
        gate_status: gateResult.gate_status,
        block_reasons: gateResult.block_reasons,
        counts: gateResult.counts,
        tools_status: toolsStatus,
        findings_json: written.findingsJsonPath,
        report_md: written.reportMdPath
      };
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 });
    }
  }

  if (name === "aisg_scan_live") {
    if (!args.targetUrl) throw new Error("Parameter targetUrl wajib diisi.");
    const targetDir = args.targetDir ? path.resolve(args.targetDir) : null;
    if (targetDir && (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory())) {
      throw new Error(`Folder proyek tidak ditemukan: ${targetDir}`);
    }

    const mode = args.mode === "full" ? "full" : "quick";
    const toolCheck = checkTools({ skipVersionProbe: Boolean(args.zapApiUrl) });
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "aisg-mcp-live-"));

    try {
      const zapRes = await runZapScanner({
        targetUrl: args.targetUrl,
        targetDir,
        mode,
        authHeader: args.authHeader || null,
        confirmStaging: Boolean(args.confirmStaging),
        zapBinary: toolCheck.optionalTools?.zap?.path || null,
        dockerBinary: toolCheck.optionalTools?.docker?.path || null,
        zapApiUrl: args.zapApiUrl || null,
        tempDir
      });

      if (zapRes.status === "blocked_by_guardrail") {
        return {
          gate_status: "BLOCKED",
          blocked_by_guardrail: true,
          error: zapRes.error,
          block_reasons: [zapRes.error]
        };
      }

      const parsedUrl = new URL(args.targetUrl);
      const profile = targetDir
        ? { ...detectProject(targetDir), targetUrl: args.targetUrl }
        : {
            projectKey: `live-${parsedUrl.hostname}-${parsedUrl.port || (parsedUrl.protocol === "https:" ? "443" : "80")}`,
            projectName: `${parsedUrl.hostname}${parsedUrl.port ? `:${parsedUrl.port}` : ""}`,
            targetUrl: args.targetUrl,
            languages: [],
            frameworks: [],
            domains: ["web"]
          };

      const toolsStatus = { zap: zapRes.status };
      const findings = normalizeAllFindings({
        targetDir,
        targetUrl: args.targetUrl,
        zapResult: zapRes
      });

      const gateResult = evaluateGate({
        targetDir,
        findings,
        toolsStatus,
        requireZap: true
      });

      const written = writeAuditReports({
        targetDir,
        profile,
        toolsStatus,
        gateResult,
        outDir: args.outDir ? path.resolve(args.outDir) : null
      });

      return {
        gate_status: gateResult.gate_status,
        mode,
        target_url: args.targetUrl,
        block_reasons: gateResult.block_reasons,
        counts: gateResult.counts,
        tools_status: toolsStatus,
        findings_json: written.findingsJsonPath,
        report_md: written.reportMdPath
      };
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 });
    }
  }

  if (name === "aisg_check_gate") {
    if (!args.targetDir) throw new Error("Parameter targetDir wajib diisi.");
    const targetDir = path.resolve(args.targetDir);
    const findingsPath = args.findingsPath
      ? path.resolve(args.findingsPath)
      : findLatestReportFile(targetDir, "findings.json");
    if (!findingsPath || !fs.existsSync(findingsPath)) {
      throw new Error("Belum ditemukan findings.json untuk proyek tersebut. Jalankan aisg_scan terlebih dahulu.");
    }
    const raw = readTextSafe(findingsPath);
    if (!raw) throw new Error("File findings.json tidak dapat dibaca.");
    const parsed = JSON.parse(raw);
    const gateResult = evaluateGate({
      targetDir,
      findings: parsed.findings || [],
      toolsStatus: parsed.tools_status || {},
      today: args.date || null
    });
    return {
      findings_path: findingsPath,
      gate_status: gateResult.gate_status,
      block_reasons: gateResult.block_reasons,
      counts: gateResult.counts,
      exceptions: gateResult.exceptions
    };
  }

  if (name === "aisg_read_report") {
    let reportPath = args.reportPath ? path.resolve(args.reportPath) : null;
    if (!reportPath && args.targetDir) {
      reportPath = findLatestReportFile(path.resolve(args.targetDir), "REPORT.md");
    }
    if (!reportPath || !fs.existsSync(reportPath)) {
      throw new Error("File REPORT.md tidak ditemukan. Jalankan aisg_scan atau aisg_scan_live terlebih dahulu.");
    }

    const reportsBaseReal = fs.existsSync(getReportsBaseDir())
      ? fs.realpathSync(getReportsBaseDir())
      : null;
    if (reportsBaseReal && path.basename(reportPath) !== "REPORT.md") {
      throw new Error("Hanya file laporan REPORT.md yang diizinkan dibaca melalui alat ini.");
    }
    if (reportsBaseReal && !args.reportPath) {
      const check = resolveInsideRoot(reportsBaseReal, reportPath);
      if (!check.safe) throw new Error("Akses ditolak karena jalur laporan keluar dari folder pusat AiSG.");
    }

    const content = readTextSafe(reportPath);
    if (!content) throw new Error("Laporan REPORT.md terlalu besar atau tidak valid.");
    return {
      report_path: reportPath,
      report_markdown: sanitizeOutputText(content)
    };
  }

  if (name === "aisg_fix_plan") {
    if (!args.targetDir) throw new Error("Parameter targetDir wajib diisi.");
    const targetDir = path.resolve(args.targetDir);
    if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
      throw new Error(`Folder proyek tidak ditemukan: ${targetDir}`);
    }
    const findingsPath = args.findingsPath
      ? path.resolve(args.findingsPath)
      : findLatestReportFile(targetDir, "findings.json");
    if (!findingsPath || !fs.existsSync(findingsPath)) {
      throw new Error("Belum ditemukan findings.json untuk proyek tersebut. Jalankan aisg_scan terlebih dahulu.");
    }
    const raw = readTextSafe(findingsPath);
    if (!raw) throw new Error("File findings.json tidak dapat dibaca.");
    const prevData = JSON.parse(raw);

    const plan = buildFixPlan({
      targetDir,
      findingsData: prevData,
      mode: args.fixMode || "balanced",
      decisions: args.decisions || {}
    });
    const written = writeFixPlanArtifacts({
      targetDir,
      plan,
      outDir: args.outDir ? path.resolve(args.outDir) : null
    });

    return {
      mode: plan.mode,
      summary: plan.summary,
      plan_json: written.planJsonPath,
      preview_md: written.planMdPath,
      items: plan.items
    };
  }

  if (name === "aisg_verify_fix") {
    if (!args.targetDir) throw new Error("Parameter targetDir wajib diisi.");
    const targetDir = path.resolve(args.targetDir);
    if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
      throw new Error(`Folder proyek tidak ditemukan: ${targetDir}`);
    }
    const findingsPath = args.findingsPath
      ? path.resolve(args.findingsPath)
      : findLatestReportFile(targetDir, "findings.json");
    if (!findingsPath || !fs.existsSync(findingsPath)) {
      throw new Error("Belum ditemukan findings.json sebelum perbaikan. Jalankan aisg_scan terlebih dahulu.");
    }
    const raw = readTextSafe(findingsPath);
    if (!raw) throw new Error("File findings.json tidak dapat dibaca.");
    const prevData = JSON.parse(raw);

    return verifyFixesAndRetest({
      targetDir,
      previousFindingsData: prevData,
      targetUrl: args.targetUrl || null,
      liveMode: args.mode === "full" ? "full" : "quick",
      authHeader: args.authHeader || null,
      confirmStaging: Boolean(args.confirmStaging),
      zapApiUrl: args.zapApiUrl || null,
      endpointChecks: Array.isArray(args.endpointChecks) ? args.endpointChecks : [],
      changedFiles: Array.isArray(args.changedFiles) ? args.changedFiles : [],
      allowProjectTestScript: Boolean(args.allowProjectTestScript),
      outDir: args.outDir ? path.resolve(args.outDir) : null
    });
  }

  if (name === "aisg_history") {
    if (!args.targetDir) throw new Error("Parameter targetDir wajib diisi.");
    const targetDir = path.resolve(args.targetDir);
    const hist = readProjectHistory(targetDir);
    return {
      ...hist,
      summary_markdown: formatHistoryMarkdown(targetDir, hist.entries)
    };
  }

  throw new Error(`Alat MCP tidak dikenal: ${name}`);
}

export async function handleRpcMessage(msg) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    if (msg && Object.prototype.hasOwnProperty.call(msg, "id")) {
      return {
        jsonrpc: "2.0",
        id: msg.id ?? null,
        error: { code: -32600, message: "Permintaan JSON-RPC tidak valid." }
      };
    }
    return null;
  }

  // Notifications without an id must not produce a JSON-RPC response.
  const hasId = Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== undefined;

  if (msg.method === "notifications/initialized" || msg.method.startsWith("notifications/")) {
    return null;
  }

  if (msg.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        protocolVersion: msg.params?.protocolVersion || PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO
      }
    };
  }

  if (msg.method === "ping") {
    return { jsonrpc: "2.0", id: msg.id, result: {} };
  }

  if (msg.method === "tools/list") {
    return { jsonrpc: "2.0", id: msg.id, result: { tools: MCP_TOOLS } };
  }

  if (msg.method === "tools/call") {
    const toolName = msg.params?.name;
    const toolArgs = msg.params?.arguments || {};
    try {
      const result = await callMcpTool(toolName, toolArgs);
      return {
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          content: [{ type: "text", text: sanitizeOutputText(JSON.stringify(result, null, 2)) }],
          isError: false
        }
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          content: [{ type: "text", text: sanitizeOutputText(err.message) }],
          isError: true
        }
      };
    }
  }

  if (!hasId) return null;
  return {
    jsonrpc: "2.0",
    id: msg.id,
    error: { code: -32601, message: `Metode tidak ditemukan: ${msg.method}` }
  };
}

export function startStdioMcpServer(input = process.stdin, output = process.stdout) {
  let buffer = Buffer.alloc(0);

  function sendMessage(payload, useContentLength) {
    const json = JSON.stringify(payload);
    if (useContentLength) {
      const len = Buffer.byteLength(json, "utf8");
      output.write(`Content-Length: ${len}\r\n\r\n${json}`);
    } else {
      output.write(`${json}\n`);
    }
  }

  async function processSingleJson(rawText, useContentLength) {
    if (!rawText.trim()) return;
    let msg;
    try {
      msg = JSON.parse(rawText);
    } catch {
      sendMessage(
        { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Format JSON tidak valid." } },
        useContentLength
      );
      return;
    }

    try {
      const resp = await handleRpcMessage(msg);
      if (resp) sendMessage(resp, useContentLength);
    } catch (err) {
      process.stderr.write(`[aisg-mcp] error: ${err.message}\n`);
      if (Object.prototype.hasOwnProperty.call(msg, "id")) {
        sendMessage(
          { jsonrpc: "2.0", id: msg.id, error: { code: -32603, message: "Kesalahan internal pelayan MCP." } },
          useContentLength
        );
      }
    }
  }

  let queue = Promise.resolve();

  function drainBuffer() {
    while (buffer.length > 0) {
      const str = buffer.toString("utf8");
      if (/^Content-Length:\s*\d+/i.test(str)) {
        const headerEnd = buffer.indexOf("\r\n\r\n");
        const altHeaderEnd = headerEnd === -1 ? buffer.indexOf("\n\n") : -1;
        const splitIdx = headerEnd !== -1 ? headerEnd : altHeaderEnd;
        const delimLen = headerEnd !== -1 ? 4 : 2;
        if (splitIdx === -1) return;

        const header = buffer.slice(0, splitIdx).toString("utf8");
        const match = header.match(/Content-Length:\s*(\d+)/i);
        if (!match) {
          buffer = buffer.slice(splitIdx + delimLen);
          continue;
        }
        const bodyLen = Number.parseInt(match[1], 10);
        const totalNeeded = splitIdx + delimLen + bodyLen;
        if (buffer.length < totalNeeded) return;

        const bodyText = buffer.slice(splitIdx + delimLen, totalNeeded).toString("utf8");
        buffer = buffer.slice(totalNeeded);
        queue = queue.then(() => processSingleJson(bodyText, true));
      } else {
        const nlIdx = buffer.indexOf("\n");
        if (nlIdx === -1) return;
        const line = buffer.slice(0, nlIdx).toString("utf8").replace(/\r$/, "");
        buffer = buffer.slice(nlIdx + 1);
        if (line.trim()) {
          queue = queue.then(() => processSingleJson(line, false));
        }
      }
    }
  }

  input.on("data", (chunk) => {
    buffer = Buffer.concat([buffer, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
    drainBuffer();
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  startStdioMcpServer();
}
