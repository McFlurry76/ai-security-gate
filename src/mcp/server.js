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
import { normalizeReportLang } from "../reporter/i18n.js";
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
      "Check readiness of all AiSG security tools (required: Opengrep/Semgrep, Gitleaks, Trivy; optional: OSV-Scanner, OWASP ZAP, Docker) without installing or downloading anything.",
    inputSchema: {
      type: "object",
      properties: {
        sastEngine: {
          type: "string",
          enum: ["opengrep", "semgrep"],
          description: "Selected static code scanner engine (default: opengrep)"
        }
      }
    }
  },
  {
    name: "aisg_scan",
    description:
      "Run a security audit of source code, exposed secrets, and dependencies on a target project using Opengrep, Gitleaks, Trivy, and OSV-Scanner if installed, then return the gate status and 4-block report.",
    inputSchema: {
      type: "object",
      properties: {
        targetDir: { type: "string", description: "Path to the project directory to audit" },
        aiFindingsPath: { type: "string", description: "Optional path to a JSON file containing AI analysis findings" },
        outDir: { type: "string", description: "Optional output directory for reports (defaults to central ~/.aisg/reports)" },
        sastEngine: { type: "string", enum: ["opengrep", "semgrep"] },
        skipOsv: { type: "boolean", description: "Skip OSV-Scanner even when installed" },
        lang: { type: "string", enum: ["en", "id"], description: "Human report language (default: en)" }
      },
      required: ["targetDir"]
    }
  },
  {
    name: "aisg_scan_live",
    description:
      "Run live web security checks with OWASP ZAP only for localhost, private LAN IPs, or registered staging domains explicitly confirmed by the owner. Public hosts and IPs are always blocked.",
    inputSchema: {
      type: "object",
      properties: {
        targetUrl: { type: "string", description: "Running application URL, e.g. http://127.0.0.1:3000" },
        targetDir: { type: "string", description: "Optional project directory to load .aisg-live.json and .aisg-exceptions.json" },
        mode: { type: "string", enum: ["quick", "full"], description: "quick (passive crawl) or full (with test authentication header)" },
        authHeader: { type: "string", description: "Optional test account authorization header for full mode" },
        confirmStaging: { type: "boolean", description: "Explicit owner confirmation when testing a registered staging host" },
        zapApiUrl: { type: "string", description: "Optional local ZAP daemon API URL" },
        outDir: { type: "string", description: "Optional output directory for reports" },
        lang: { type: "string", enum: ["en", "id"], description: "Human report language (default: en)" }
      },
      required: ["targetUrl"]
    }
  },
  {
    name: "aisg_check_gate",
    description:
      "Re-evaluate the AiSG Gate status (PASSED or BLOCKED) from the latest findings.json and time-bound exceptions in .aisg-exceptions.json.",
    inputSchema: {
      type: "object",
      properties: {
        targetDir: { type: "string", description: "Path to the target project directory" },
        findingsPath: { type: "string", description: "Optional path to findings.json; uses the latest project audit report if omitted" },
        date: { type: "string", description: "Optional reference date in YYYY-MM-DD format" }
      },
      required: ["targetDir"]
    }
  },
  {
    name: "aisg_read_report",
    description:
      "Read the latest plain-language 4-block report (REPORT.md) safely stored in the central AiSG reports folder without reading raw secret files.",
    inputSchema: {
      type: "object",
      properties: {
        targetDir: { type: "string", description: "Project folder path used to look up the latest REPORT.md" },
        reportPath: { type: "string", description: "Optional direct path to a REPORT.md file" }
      }
    }
  },
  {
    name: "aisg_fix_plan",
    description:
      "Build a plain-language remediation preview following the 3 permission modes (strict, balanced by default, or auto) without editing any code files before approval.",
    inputSchema: {
      type: "object",
      properties: {
        targetDir: { type: "string", description: "Path to the target project directory" },
        findingsPath: { type: "string", description: "Optional path to findings.json" },
        fixMode: { type: "string", enum: ["strict", "balanced", "auto"], description: "Remediation permission mode (default: balanced)" },
        decisions: { type: "object", description: "Optional map of approval or rejection decisions per finding_id" },
        outDir: { type: "string", description: "Optional folder to save remediation plan artifacts" }
      },
      required: ["targetDir"]
    }
  },
  {
    name: "aisg_verify_fix",
    description:
      "Run automatic re-scans with real security tools and anti-regression checks after fixes are applied. Rejects fixed claims without verified clean proof.",
    inputSchema: {
      type: "object",
      properties: {
        targetDir: { type: "string", description: "Path to the target project directory" },
        findingsPath: { type: "string", description: "Optional pre-fix findings.json path" },
        targetUrl: { type: "string", description: "Optional local/staging URL for OWASP ZAP live re-testing" },
        mode: { type: "string", enum: ["quick", "full"] },
        authHeader: { type: "string" },
        confirmStaging: { type: "boolean" },
        zapApiUrl: { type: "string" },
        endpointChecks: { type: "array", description: "Optional list of HTTP endpoint checks to verify logic flaw fixes" },
        changedFiles: { type: "array", description: "List of relative file paths to check syntax integrity" },
        allowProjectTestScript: { type: "boolean", description: "Run the target project's own test script only with explicit user approval" },
        outDir: { type: "string" },
        lang: { type: "string", enum: ["en", "id"], description: "Human report language (default: en)" }
      },
      required: ["targetDir"]
    }
  },
  {
    name: "aisg_history",
    description:
      "Read the AiSG security audit history over time for a project (PASSED/BLOCKED status, open issues, verified fixes, and waived exceptions).",
    inputSchema: {
      type: "object",
      properties: {
        targetDir: { type: "string", description: "Path to the target project directory" },
        lang: { type: "string", enum: ["en", "id"], description: "History summary language (default: en)" }
      },
      required: ["targetDir"]
    }
  }
];

function loadAiFindingsSafe(aiFindingsPath) {
  if (!aiFindingsPath) return [];
  const abs = path.resolve(aiFindingsPath);
  const raw = readTextSafe(abs);
  if (!raw) throw new Error("Could not read AI findings file or it exceeded the size limit.");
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
    if (!args.targetDir) throw new Error("Parameter targetDir is required.");
    const targetDir = path.resolve(args.targetDir);
    if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
      throw new Error(`Project directory not found: ${targetDir}`);
    }

    const sastEngine = args.sastEngine === "semgrep" ? "semgrep" : "opengrep";
    const toolCheck = checkTools({ sastEngine, optionalToolIds: ["osv-scanner"] });
    if (!toolCheck.complete) {
      return {
        gate_status: "BLOCKED",
        error: "Required security tools are missing. Do not install tools automatically without user approval.",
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
      const toolsErrors = suite.toolsErrors || {};

      const findings = normalizeAllFindings({
        targetDir,
        sastResult: suite.sastRes,
        gitleaksResult: suite.gitleaksRes,
        trivyResult: suite.trivyRes,
        osvResult: suite.osvRes,
        aiFindings
      });

      const gateResult = evaluateGate({ targetDir, findings, toolsStatus });
      gateResult.tools_errors = toolsErrors;

      const written = writeAuditReports({
        targetDir,
        profile,
        toolsStatus,
        gateResult,
        outDir: args.outDir ? path.resolve(args.outDir) : null,
        lang: normalizeReportLang(args.lang)
      });

      return {
        gate_status: gateResult.gate_status,
        block_reasons: gateResult.block_reasons,
        progress_from_previous: written.structuredPayload.progress_from_previous,
        counts: gateResult.counts,
        tools_status: toolsStatus,
        ...(Object.keys(toolsErrors).length > 0 ? { tools_errors: toolsErrors } : {}),
        findings_json: written.findingsJsonPath,
        report_md: written.reportMdPath,
        report_html: written.reportHtmlPath
      };
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 });
    }
  }

  if (name === "aisg_scan_live") {
    if (!args.targetUrl) throw new Error("Parameter targetUrl is required.");
    const targetDir = args.targetDir ? path.resolve(args.targetDir) : null;
    if (targetDir && (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory())) {
      throw new Error(`Project directory not found: ${targetDir}`);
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
        outDir: args.outDir ? path.resolve(args.outDir) : null,
        lang: normalizeReportLang(args.lang)
      });

      return {
        gate_status: gateResult.gate_status,
        mode,
        target_url: args.targetUrl,
        block_reasons: gateResult.block_reasons,
        progress_from_previous: written.structuredPayload.progress_from_previous,
        counts: gateResult.counts,
        tools_status: toolsStatus,
        findings_json: written.findingsJsonPath,
        report_md: written.reportMdPath,
        report_html: written.reportHtmlPath
      };
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 });
    }
  }

  if (name === "aisg_check_gate") {
    if (!args.targetDir) throw new Error("Parameter targetDir is required.");
    const targetDir = path.resolve(args.targetDir);
    const findingsPath = args.findingsPath
      ? path.resolve(args.findingsPath)
      : findLatestReportFile(targetDir, "findings.json");
    if (!findingsPath || !fs.existsSync(findingsPath)) {
      throw new Error("No findings.json found for this project yet. Run aisg_scan first.");
    }
    const raw = readTextSafe(findingsPath);
    if (!raw) throw new Error("Could not read findings.json file.");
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
      throw new Error("REPORT.md file not found. Run aisg_scan or aisg_scan_live first.");
    }

    const reportsBaseReal = fs.existsSync(getReportsBaseDir())
      ? fs.realpathSync(getReportsBaseDir())
      : null;
    if (reportsBaseReal && path.basename(reportPath) !== "REPORT.md") {
      throw new Error("Only REPORT.md files can be read through this tool.");
    }
    if (reportsBaseReal && !args.reportPath) {
      const check = resolveInsideRoot(reportsBaseReal, reportPath);
      if (!check.safe) throw new Error("Access denied: report path escapes the central AiSG reports folder.");
    }

    const content = readTextSafe(reportPath);
    if (!content) throw new Error("REPORT.md file is too large or invalid.");
    return {
      report_path: reportPath,
      report_markdown: sanitizeOutputText(content)
    };
  }

  if (name === "aisg_fix_plan") {
    if (!args.targetDir) throw new Error("Parameter targetDir is required.");
    const targetDir = path.resolve(args.targetDir);
    if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
      throw new Error(`Project directory not found: ${targetDir}`);
    }
    const findingsPath = args.findingsPath
      ? path.resolve(args.findingsPath)
      : findLatestReportFile(targetDir, "findings.json");
    if (!findingsPath || !fs.existsSync(findingsPath)) {
      throw new Error("No findings.json found for this project yet. Run aisg_scan first.");
    }
    const raw = readTextSafe(findingsPath);
    if (!raw) throw new Error("Could not read findings.json file.");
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
    if (!args.targetDir) throw new Error("Parameter targetDir is required.");
    const targetDir = path.resolve(args.targetDir);
    if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
      throw new Error(`Project directory not found: ${targetDir}`);
    }
    const findingsPath = args.findingsPath
      ? path.resolve(args.findingsPath)
      : findLatestReportFile(targetDir, "findings.json");
    if (!findingsPath || !fs.existsSync(findingsPath)) {
      throw new Error("No pre-fix findings.json found for this project yet. Run aisg_scan first.");
    }
    const raw = readTextSafe(findingsPath);
    if (!raw) throw new Error("Could not read findings.json file.");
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
      outDir: args.outDir ? path.resolve(args.outDir) : null,
      lang: normalizeReportLang(args.lang)
    });
  }

  if (name === "aisg_history") {
    if (!args.targetDir) throw new Error("Parameter targetDir is required.");
    const targetDir = path.resolve(args.targetDir);
    const hist = readProjectHistory(targetDir);
    return {
      ...hist,
      summary_markdown: formatHistoryMarkdown(targetDir, hist.entries, normalizeReportLang(args.lang))
    };
  }

  throw new Error(`Unknown MCP tool: ${name}`);
}

export async function handleRpcMessage(msg) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    if (msg && Object.prototype.hasOwnProperty.call(msg, "id")) {
      return {
        jsonrpc: "2.0",
        id: msg.id ?? null,
        error: { code: -32600, message: "Invalid JSON-RPC request." }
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
    error: { code: -32601, message: `Method not found: ${msg.method}` }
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
        { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Invalid JSON syntax." } },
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
          { jsonrpc: "2.0", id: msg.id, error: { code: -32603, message: "Internal MCP server error." } },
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
