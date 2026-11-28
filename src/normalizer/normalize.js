import crypto from "node:crypto";
import path from "node:path";
import { describeRedactedSecret, sanitizeOutputText } from "./redact.js";

export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"];

const CATEGORY_MAP = new Map([
  ["web", "web"],
  ["backend_api", "backend_api"],
  ["database", "database"],
  ["ecommerce", "ecommerce"],
  ["infra_devops", "infra_devops"],
  ["frontend", "frontend"],
  ["ai_features", "ai_features"],
  ["secrets", "secrets"],
  ["dependencies", "dependencies"]
]);

function relPathFromTarget(targetDir, filePath) {
  if (!filePath) return "unknown";
  if (!targetDir) return String(filePath).split("\\").join("/");
  const resolvedTarget = path.resolve(targetDir);
  const candidate = path.isAbsolute(filePath) ? path.resolve(filePath) : path.resolve(resolvedTarget, filePath);
  const rel = path.relative(resolvedTarget, candidate);
  if (!rel.startsWith("..") && !path.isAbsolute(rel)) {
    return rel.split(path.sep).join("/") || ".";
  }
  return String(filePath).split("\\").join("/");
}

function makeFingerprint(parts) {
  const raw = parts.map((p) => String(p || "").trim()).join(":");
  const clean = raw.replace(/[^A-Za-z0-9._:/@+-]+/g, "_");
  return clean.length <= 120
    ? clean
    : `${clean.slice(0, 96)}:${crypto.createHash("sha256").update(raw).digest("hex").slice(0, 12)}`;
}

function mapTrivySeverity(sev) {
  const upper = String(sev || "").toUpperCase();
  if (upper === "CRITICAL") return "critical";
  if (upper === "HIGH") return "high";
  if (upper === "MEDIUM") return "medium";
  if (upper === "LOW") return "low";
  return "informational";
}

function mapOpengrepSeverity(sev, ruleId = "") {
  const upper = String(sev || "").toUpperCase();
  if (upper === "ERROR") {
    if (/sql|command|jwt-secret|jwt-alg|payment-amount|secret-fallback/i.test(ruleId)) {
      return "high";
    }
    return "high";
  }
  if (upper === "WARNING") return "medium";
  return "low";
}

function mapGitleaksSeverity(ruleId = "", description = "") {
  const text = `${ruleId} ${description}`.toLowerCase();
  if (/stripe|aws|private-key|private key|database|jwt|payment|secret-key/.test(text)) {
    return "critical";
  }
  return "high";
}

function normalizeGitleaks(rawFindings, targetDir) {
  return (rawFindings || []).map((item) => {
    const file = relPathFromTarget(targetDir, item.File);
    const startLine = Number.isInteger(item.StartLine) && item.StartLine > 0 ? item.StartLine : 1;
    const endLine = Number.isInteger(item.EndLine) && item.EndLine >= startLine ? item.EndLine : startLine;
    const ruleId = item.RuleID || "generic-secret";
    const desc = item.Description || "Secret key or password detected in the project";
    const severity = mapGitleaksSeverity(ruleId, desc);

    return {
      source_prefix: "GITLEAKS",
      fingerprint: makeFingerprint(["secrets", file, startLine, ruleId]),
      title: `Exposed secret or credential detected (${ruleId})`,
      category: "secrets",
      severity,
      verification_status: "confirmed",
      source_tools: ["gitleaks"],
      location: { file, start_line: startLine, end_line: endLine },
      summary: `${desc} found directly in file ${file} on line ${startLine}.`,
      impact: "Anyone with read access to the source files or Git history can abuse this credential.",
      redacted_evidence: describeRedactedSecret(item.Secret || item.Match, desc),
      remediation: "Move the secret to a server environment variable, ensure secret files are ignored by Git, and revoke and rotate the leaked key immediately.",
      retest_status: "pending",
      retest_evidence: null,
      reference_ids: ["CWE-798", "OWASP-A07"]
    };
  });
}

function normalizeSast(rawFindings, toolName, targetDir) {
  return (rawFindings || []).map((item) => {
    const file = relPathFromTarget(targetDir, item.path);
    const startLine = item.start?.line > 0 ? item.start.line : 1;
    const endLine = item.end?.line >= startLine ? item.end.line : startLine;
    const meta = item.extra?.metadata || {};
    const ruleId = item.check_id || "sast-rule";
    const shortRule = String(ruleId).split(".").pop();
    const category = CATEGORY_MAP.get(meta.category) || "backend_api";
    const severity = mapOpengrepSeverity(item.extra?.severity, shortRule);
    const refs = [];
    if (meta.cwe) refs.push(String(meta.cwe));
    if (meta.owasp) refs.push(String(meta.owasp));

    return {
      source_prefix: toolName.toUpperCase(),
      fingerprint: makeFingerprint([category, file, startLine, shortRule]),
      title: sanitizeOutputText(item.extra?.message || `Risky code pattern detected (${shortRule})`),
      category,
      severity,
      verification_status: "confirmed",
      source_tools: [toolName],
      location: { file, start_line: startLine, end_line: endLine },
      summary: sanitizeOutputText(item.extra?.message || `Rule ${shortRule} matched in ${file} on line ${startLine}.`),
      impact: sanitizeOutputText(meta.impact || "This pattern may introduce a security hole if reachable by user input."),
      redacted_evidence: sanitizeOutputText(`Rule pattern ${shortRule} matched at ${file}:${startLine}-${endLine}.`),
      remediation: sanitizeOutputText(meta.remediation || "Fix this code pattern using standard secure coding practices for this category."),
      retest_status: "pending",
      retest_evidence: null,
      reference_ids: refs
    };
  });
}

function normalizeTrivy(rawResults, targetDir) {
  const out = [];
  for (const res of rawResults || []) {
    const file = relPathFromTarget(targetDir, res.Target);

    for (const vuln of res.Vulnerabilities || []) {
      const pkg = vuln.PkgName || "package";
      const installed = vuln.InstalledVersion || "?";
      const fixed = vuln.FixedVersion || null;
      const cve = vuln.VulnerabilityID || "CVE-UNKNOWN";
      const severity = mapTrivySeverity(vuln.Severity);

      out.push({
        source_prefix: "TRIVY",
        fingerprint: makeFingerprint(["dependencies", file, pkg, cve]),
        title: `Component ${pkg} (${installed}) has vulnerability ${cve}`,
        category: "dependencies",
        severity,
        verification_status: "confirmed",
        source_tools: ["trivy"],
        location: { file, start_line: 1, end_line: 1 },
        summary: sanitizeOutputText(vuln.Title || vuln.Description || `Package ${pkg} version ${installed} has a known vulnerability (${cve}).`),
        impact: "Known flaws in third-party libraries can be exploited if the affected code path is used.",
        redacted_evidence: sanitizeOutputText(`${pkg}@${installed} in ${file} matched ${cve}.`),
        remediation: fixed
          ? `Upgrade ${pkg} from version ${installed} to at least ${fixed}.`
          : `No official patched version is listed yet for ${cve}; evaluate replacing the package or limiting its exposure.`,
        retest_status: "pending",
        retest_evidence: null,
        reference_ids: [cve]
      });
    }

    for (const mis of res.Misconfigurations || []) {
      const id = mis.ID || mis.AVDID || "MISCONFIG";
      const startLine = mis.CauseMetadata?.StartLine > 0 ? mis.CauseMetadata.StartLine : 1;
      const endLine = mis.CauseMetadata?.EndLine >= startLine ? mis.CauseMetadata.EndLine : startLine;
      const severity = mapTrivySeverity(mis.Severity);

      out.push({
        source_prefix: "TRIVY",
        fingerprint: makeFingerprint(["infra_devops", file, startLine, id]),
        title: sanitizeOutputText(mis.Title || `Infrastructure misconfiguration (${id})`),
        category: "infra_devops",
        severity,
        verification_status: "confirmed",
        source_tools: ["trivy"],
        location: { file, start_line: startLine, end_line: endLine },
        summary: sanitizeOutputText(mis.Description || mis.Message || `Configuration in ${file} violates security best practices (${id}).`),
        impact: "Permissive container or runtime configurations widen the blast radius if the service is reachable over a network.",
        redacted_evidence: sanitizeOutputText(`${id} detected in ${file}:${startLine}.`),
        remediation: sanitizeOutputText(mis.Resolution || "Update this setting following the Trivy hardening recommendation."),
        retest_status: "pending",
        retest_evidence: null,
        reference_ids: [id]
      });
    }
  }
  return out;
}

function normalizeAiFindings(aiItems, targetDir) {
  const out = [];
  for (const item of aiItems || []) {
    const file = item.location?.file ? relPathFromTarget(targetDir, item.location.file) : null;
    const startLine = Number.isInteger(item.location?.start_line) && item.location.start_line > 0
      ? item.location.start_line
      : null;
    const endLine = Number.isInteger(item.location?.end_line) && startLine && item.location.end_line >= startLine
      ? item.location.end_line
      : startLine;

    const severity = SEVERITY_ORDER.includes(item.severity) ? item.severity : "medium";
    const category = CATEGORY_MAP.get(item.category) || "backend_api";
    const sourceTools = Array.isArray(item.source_tools) && item.source_tools.length > 0
      ? [...new Set(item.source_tools)]
      : ["ai_hunter"];

    let verificationStatus = item.verification_status;
    let downgradeNote = null;

    if (verificationStatus === "rejected") {
      verificationStatus = "rejected";
    } else if (!file || !startLine) {
      // Guardrail 1: findings without concrete file and line stay needs_validation.
      verificationStatus = "needs_validation";
      downgradeNote = "Missing an exact source file path and line number.";
    } else if (
      verificationStatus === "confirmed" &&
      (severity === "critical" || severity === "high") &&
      !sourceTools.includes("ai_verifier")
    ) {
      // Guardrail 1: Critical/High AI findings require independent Verifier confirmation.
      verificationStatus = "needs_validation";
      downgradeNote = "Waiting for independent Verifier review before this can be marked Confirmed.";
    } else if (!["confirmed", "needs_validation", "rejected"].includes(verificationStatus)) {
      verificationStatus = "needs_validation";
    }

    const summaryText = sanitizeOutputText(item.summary || "Suspected business-logic vulnerability identified by AI review.");
    const summaryWithNote = downgradeNote ? `${summaryText} (${downgradeNote})` : summaryText;

    out.push({
      source_prefix: "AI",
      fingerprint: item.fingerprint || makeFingerprint(["ai", category, file || "unknown", startLine || 0, item.title]),
      title: sanitizeOutputText(item.title || "AI security review finding"),
      category,
      severity,
      verification_status: verificationStatus,
      source_tools: sourceTools,
      location: {
        file: file || "unknown",
        start_line: startLine || 1,
        end_line: endLine || 1
      },
      summary: summaryWithNote,
      impact: sanitizeOutputText(item.impact || "Could expose sensitive data or allow abuse of application workflows."),
      redacted_evidence: sanitizeOutputText(item.redacted_evidence || "Based on static review of the source code flow."),
      remediation: sanitizeOutputText(item.remediation || "Enforce strict server-side authorization and input validation on this path."),
      retest_status: item.retest_status === "fixed_verified" ? "fixed_verified" : "pending",
      retest_evidence: item.retest_evidence ? sanitizeOutputText(item.retest_evidence) : null,
      reference_ids: Array.isArray(item.reference_ids) ? item.reference_ids.map(String) : []
    });
  }
  return out;
}

function mapOsvSeverity(vuln) {
  const raw = String(
    vuln?.database_specific?.severity ||
      vuln?.ecosystem_specific?.severity ||
      ""
  ).toUpperCase();
  if (raw === "CRITICAL") return "critical";
  if (raw === "HIGH") return "high";
  if (raw === "MODERATE" || raw === "MEDIUM") return "medium";
  if (raw === "LOW") return "low";

  const sevEntry = Array.isArray(vuln?.severity) ? vuln.severity[0] : null;
  const numScore = sevEntry ? Number.parseFloat(sevEntry.score) : Number.NaN;
  if (Number.isFinite(numScore)) {
    if (numScore >= 9.0) return "critical";
    if (numScore >= 7.0) return "high";
    if (numScore >= 4.0) return "medium";
    return "low";
  }
  return "medium";
}

function findOsvFixedVersion(vuln) {
  for (const aff of vuln?.affected || []) {
    for (const rng of aff?.ranges || []) {
      for (const ev of rng?.events || []) {
        if (ev?.fixed) return String(ev.fixed);
      }
    }
  }
  return null;
}

function normalizeOsv(rawResults, targetDir) {
  const out = [];
  for (const res of rawResults || []) {
    const file = relPathFromTarget(targetDir, res.source?.path || "unknown");
    for (const pkgEntry of res.packages || []) {
      const pkg = pkgEntry.package?.name || "package";
      const installed = pkgEntry.package?.version || "?";
      for (const vuln of pkgEntry.vulnerabilities || []) {
        const aliases = Array.isArray(vuln.aliases) ? vuln.aliases : [];
        const cveAlias = aliases.find((a) => /^CVE-\d{4}-\d+$/i.test(a));
        const primaryId = cveAlias || vuln.id || "OSV-UNKNOWN";
        const refIds = [...new Set([vuln.id, ...aliases].filter(Boolean).map(String))];
        const fixed = findOsvFixedVersion(vuln);
        const severity = mapOsvSeverity(vuln);

        out.push({
          source_prefix: "OSV",
          fingerprint: makeFingerprint(["dependencies", file, pkg, primaryId]),
          title: `Component ${pkg} (${installed}) has vulnerability ${primaryId}`,
          category: "dependencies",
          severity,
          verification_status: "confirmed",
          source_tools: ["osv-scanner"],
          location: { file, start_line: 1, end_line: 1 },
          summary: sanitizeOutputText(
            vuln.summary || vuln.details || `Package ${pkg} version ${installed} is listed as vulnerable in the OSV database (${primaryId}).`
          ),
          impact: "Known vulnerabilities in third-party packages can be exploited if the vulnerable function is reachable.",
          redacted_evidence: sanitizeOutputText(`${pkg}@${installed} in ${file} matched ${refIds.join(", ")}.`),
          remediation: fixed
            ? `Upgrade ${pkg} from version ${installed} to at least ${fixed}.`
            : `No patched version is recorded yet for ${primaryId}; consider replacing the package or restricting usage.`,
          retest_status: "pending",
          retest_evidence: null,
          reference_ids: refIds
        });
      }
    }
  }
  return out;
}

function stripHtmlTags(text) {
  return String(text || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
}

function mapZapRisk(riskCode, riskDesc = "") {
  const desc = String(riskDesc).toLowerCase();
  if (desc.includes("critical")) return "critical";
  const code = String(riskCode || "").trim();
  if (code === "3") return "high";
  if (code === "2") return "medium";
  if (code === "1") return "low";
  return "informational";
}

function normalizeZap(rawAlerts, targetUrl) {
  const out = [];
  for (const alert of rawAlerts || []) {
    const rawUrl = alert.url || targetUrl || "/";
    let pathname = "/";
    try {
      pathname = new URL(rawUrl).pathname || "/";
    } catch {
      pathname = String(rawUrl);
    }

    const pluginId = String(alert.pluginId || alert.pluginid || alert.alertRef || "0");
    const name = alert.name || alert.alert || "OWASP ZAP Finding";
    const param = alert.param ? String(alert.param) : "";
    const severity = mapZapRisk(alert.riskcode, alert.riskdesc);
    const refs = [];
    if (alert.cweid && Number(alert.cweid) > 0) refs.push(`CWE-${alert.cweid}`);
    refs.push(`ZAP-${pluginId}`);

    const cleanDesc = stripHtmlTags(alert.desc) || `OWASP ZAP detected ${name} at endpoint ${pathname}.`;
    const cleanSolution = stripHtmlTags(alert.solution) || "Tighten security headers, input validation, or server configuration on this endpoint.";
    const evidenceText = param
      ? `${pathname} (parameter: ${param})`
      : pathname;

    out.push({
      source_prefix: "ZAP",
      fingerprint: makeFingerprint(["web", pluginId, pathname, param]),
      title: sanitizeOutputText(`${name} at ${pathname}`),
      category: "web",
      severity,
      verification_status: "confirmed",
      source_tools: ["zap"],
      location: { file: pathname, start_line: 1, end_line: 1 },
      summary: sanitizeOutputText(cleanDesc),
      impact: "Weaknesses in a running web server can be tested and exploited directly by external attackers.",
      redacted_evidence: sanitizeOutputText(`Detected by OWASP ZAP (${alert.mode || "live"}) at ${evidenceText}.`),
      remediation: sanitizeOutputText(cleanSolution),
      retest_status: "pending",
      retest_evidence: null,
      reference_ids: refs
    });
  }
  return out;
}

function dedupeFindings(items) {
  const map = new Map();
  for (const item of items) {
    const key = `${item.fingerprint}|${item.location.file}|${item.location.start_line}`;
    const existing = map.get(key);
    if (!existing) {
      map.set(key, item);
      continue;
    }
    const mergedTools = [...new Set([...existing.source_tools, ...item.source_tools])];
    const mergedRefs = [...new Set([...(existing.reference_ids || []), ...(item.reference_ids || [])])];
    const sevIdxExisting = SEVERITY_ORDER.indexOf(existing.severity);
    const sevIdxNew = SEVERITY_ORDER.indexOf(item.severity);
    const winner = sevIdxNew < sevIdxExisting ? item : existing;
    map.set(key, { ...winner, source_tools: mergedTools, reference_ids: mergedRefs });
  }
  return [...map.values()];
}

export function normalizeAllFindings({
  targetDir = null,
  targetUrl = null,
  sastResult = null,
  gitleaksResult = null,
  trivyResult = null,
  osvResult = null,
  zapResult = null,
  aiFindings = []
}) {
  const collected = [
    ...normalizeGitleaks(gitleaksResult?.rawFindings, targetDir),
    ...normalizeSast(sastResult?.rawFindings, sastResult?.tool || "opengrep", targetDir),
    ...normalizeTrivy(trivyResult?.rawResults, targetDir),
    ...normalizeOsv(osvResult?.rawResults, targetDir),
    ...normalizeZap(zapResult?.rawAlerts, targetUrl),
    ...normalizeAiFindings(aiFindings, targetDir)
  ];

  const deduped = dedupeFindings(collected);
  deduped.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.location.file.localeCompare(b.location.file);
    if (fileDiff !== 0) return fileDiff;
    return a.location.start_line - b.location.start_line;
  });

  const counters = new Map();
  return deduped.map(({ source_prefix, ...rest }) => {
    const next = (counters.get(source_prefix) || 0) + 1;
    counters.set(source_prefix, next);
    const num = String(next).padStart(3, "0");
    return {
      finding_id: `AISG-${source_prefix}-${num}`,
      ...rest
    };
  });
}
