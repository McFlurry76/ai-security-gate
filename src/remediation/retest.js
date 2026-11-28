import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { validateLiveTarget } from "../dast/target-guard.js";
import { detectProject } from "../detector/detect-project.js";
import { evaluateGate } from "../gate/evaluate.js";
import { normalizeAllFindings } from "../normalizer/normalize.js";
import { sanitizeOutputText } from "../normalizer/redact.js";
import { writeAuditReports } from "../reporter/report.js";
import { DEFAULT_RULES_DIR } from "../scanners/opengrep.js";
import { runStaticSecuritySuite } from "../scanners/suite.js";
import { runZapScanner } from "../scanners/zap.js";
import { checkTools } from "../setup/tools.js";
import { runAntiRegressionChecks } from "./regression.js";

const MACHINE_TOOLS = new Set(["opengrep", "semgrep", "gitleaks", "trivy", "osv-scanner", "zap"]);

async function runEndpointChecks(endpointChecks = [], { targetDir = null, confirmStaging = false } = {}) {
  const results = new Map();
  for (const check of endpointChecks || []) {
    if (!check?.finding_id || !check?.url) continue;
    const guard = validateLiveTarget(check.url, { targetDir, confirmStaging });
    if (!guard.allowed) {
      results.set(check.finding_id, {
        finding_id: check.finding_id,
        passed: false,
        evidence: `Diblokir pagar pengaman URL: ${guard.reason}`
      });
      continue;
    }

    try {
      const res = await fetch(guard.normalizedUrl, {
        method: check.method || "GET",
        headers: check.headers || {}
      });
      const expected = Array.isArray(check.expectedStatuses)
        ? check.expectedStatuses
        : [check.expectedStatus || 403];
      const passed = expected.includes(res.status);
      results.set(check.finding_id, {
        finding_id: check.finding_id,
        passed,
        status: res.status,
        evidence: passed
          ? `Tes akses ${check.method || "GET"} ${new URL(guard.normalizedUrl).pathname} mengembalikan HTTP ${res.status} sesuai aturan aman.`
          : `Tes akses ${check.method || "GET"} ${new URL(guard.normalizedUrl).pathname} mengembalikan HTTP ${res.status}, diharapkan ${expected.join("/")}.`
      });
    } catch (err) {
      results.set(check.finding_id, {
        finding_id: check.finding_id,
        passed: false,
        evidence: `Gagal menghubungi titik akhir uji: ${err.message}`
      });
    }
  }
  return results;
}

/**
 * Menjalankan tes ulang nyata terhadap temuan sebelumnya dan menolak status selesai tanpa bukti.
 */
export async function verifyFixesAndRetest({
  targetDir,
  previousFindingsData,
  sastEngine = "opengrep",
  rulesDir = DEFAULT_RULES_DIR,
  skipOsv = false,
  targetUrl = null,
  liveMode = "quick",
  authHeader = null,
  confirmStaging = false,
  zapApiUrl = null,
  endpointChecks = [],
  changedFiles = [],
  allowProjectTestScript = false,
  projectTestArgs = ["test"],
  remediationDecisions = null,
  outDir = null,
  today = null,
  now = new Date()
}) {
  const absTarget = path.resolve(targetDir);
  const optionalNeeded = zapApiUrl ? ["osv-scanner", "zap", "docker"] : ["osv-scanner"];
  const toolCheck = checkTools({
    sastEngine,
    skipVersionProbe: Boolean(zapApiUrl),
    optionalToolIds: optionalNeeded
  });

  if (!toolCheck.complete) {
    throw new Error(`Alat wajib belum lengkap untuk tes ulang: ${toolCheck.missing.join(", ")}`);
  }

  const prevFindings = Array.isArray(previousFindingsData)
    ? previousFindingsData
    : (previousFindingsData?.findings || []);

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "aisg-retest-"));
  try {
    const suite = await runStaticSecuritySuite({
      toolCheck,
      targetDir: absTarget,
      tempDir,
      rulesDir,
      skipOsv
    });

    let zapRes = null;
    if (targetUrl) {
      zapRes = await runZapScanner({
        targetUrl,
        targetDir: absTarget,
        mode: liveMode,
        authHeader,
        confirmStaging,
        zapBinary: toolCheck.optionalTools?.zap?.path || null,
        dockerBinary: toolCheck.optionalTools?.docker?.path || null,
        zapApiUrl,
        tempDir
      });
    }

    const endpointResults = await runEndpointChecks(endpointChecks, {
      targetDir: absTarget,
      confirmStaging
    });

    const toolsStatus = { ...suite.toolsStatus };
    if (zapRes) {
      toolsStatus.zap = zapRes.status;
    }

    const freshMachineFindings = normalizeAllFindings({
      targetDir: absTarget,
      targetUrl,
      sastResult: suite.sastRes,
      gitleaksResult: suite.gitleaksRes,
      trivyResult: suite.trivyRes,
      osvResult: suite.osvRes,
      zapResult: zapRes
    });

    const freshFingerprints = new Set(freshMachineFindings.map((f) => f.fingerprint));
    const recheckedItems = [];
    const verifiedFixedHistory = [];

    for (const prev of prevFindings) {
      if (prev.verification_status !== "confirmed" || prev.retest_status === "waived") {
        continue;
      }

      const prevTools = Array.isArray(prev.source_tools) ? prev.source_tools : [];
      const machineSources = prevTools.filter((t) => MACHINE_TOOLS.has(t));
      const epCheck = endpointResults.get(prev.finding_id);
      const allRelevantToolsPassed = machineSources.length > 0 && machineSources.every((t) => toolsStatus[t] === "passed");

      // Guardrail 6: AI-only findings cannot self-certify fixed without live endpoint check proof.
      if (machineSources.length === 0) {
        if (epCheck?.passed) {
          verifiedFixedHistory.push({
            ...prev,
            retest_status: "fixed_verified",
            retest_evidence: sanitizeOutputText(`Terverifikasi tes akses langsung (${now.toISOString()}): ${epCheck.evidence}`)
          });
        } else {
          recheckedItems.push({
            ...prev,
            retest_status: "pending",
            retest_evidence: epCheck
              ? sanitizeOutputText(`Tes akses gagal membuktikan perbaikan: ${epCheck.evidence}`)
              : sanitizeOutputText("Menunggu tes akses langsung atau verifikasi ulang independen (klaim selesai tanpa bukti ditolak).")
          });
        }
        continue;
      }

      const stillPresent = freshFingerprints.has(prev.fingerprint);
      if (allRelevantToolsPassed && !stillPresent) {
        if (epCheck && !epCheck.passed) {
          recheckedItems.push({
            ...prev,
            retest_status: "pending",
            retest_evidence: sanitizeOutputText(`Pemindai statis bersih, tetapi tes akses gagal: ${epCheck.evidence}`)
          });
        } else {
          verifiedFixedHistory.push({
            ...prev,
            retest_status: "fixed_verified",
            retest_evidence: sanitizeOutputText(
              `Terverifikasi bersih pada ${now.toISOString()} menggunakan ${machineSources.join(", ")}${epCheck ? ` dan ${epCheck.evidence}` : ""}.`
            )
          });
        }
      } else if (!allRelevantToolsPassed) {
        recheckedItems.push({
          ...prev,
          retest_status: "pending",
          retest_evidence: sanitizeOutputText("Sebagian alat pemindai belum selesai bersih pada tes ulang ini.")
        });
      }
    }

    const antiRegression = await runAntiRegressionChecks({
      targetDir: absTarget,
      previousFindings: prevFindings,
      freshFindings: freshMachineFindings,
      changedFiles,
      allowProjectTestScript,
      projectTestArgs
    });

    const combinedFindings = [...freshMachineFindings, ...recheckedItems, ...verifiedFixedHistory];
    const gateResult = evaluateGate({
      targetDir: absTarget,
      findings: combinedFindings,
      toolsStatus,
      today,
      requireZap: Boolean(targetUrl)
    });

    if (!antiRegression.ok) {
      gateResult.gate_status = "BLOCKED";
      if (!antiRegression.security_regression.ok) {
        gateResult.block_reasons.push(
          `Anti-regresi mendeteksi ${antiRegression.security_regression.blocking_new_count} temuan Kritis/Tinggi baru setelah perbaikan.`
        );
      }
      if (!antiRegression.syntax_check.ok) {
        gateResult.block_reasons.push(
          `Pemeriksaan keutuhan kode menemukan ${antiRegression.syntax_check.errors.length} file bermasalah setelah perubahan.`
        );
      }
      if (!antiRegression.functional_test.ok) {
        gateResult.block_reasons.push("Uji fitur proyek yang diizinkan pengguna gagal sesudah perbaikan.");
      }
    }

    const profile = {
      ...detectProject(absTarget),
      ...(targetUrl ? { targetUrl } : {})
    };

    const remediationTrail = {
      checked_at: now.toISOString(),
      verified_fixed_count: verifiedFixedHistory.length,
      still_open_or_unproven_count: recheckedItems.length,
      anti_regression: antiRegression,
      decisions: remediationDecisions
    };

    const written = writeAuditReports({
      targetDir: absTarget,
      profile,
      toolsStatus,
      gateResult: { ...gateResult, remediation_summary: remediationTrail },
      outDir,
      now
    });

    return {
      gate_status: gateResult.gate_status,
      block_reasons: gateResult.block_reasons,
      counts: gateResult.counts,
      tools_status: toolsStatus,
      verified_fixed: verifiedFixedHistory,
      unproven_or_remaining: recheckedItems,
      anti_regression: antiRegression,
      findings_json: written.findingsJsonPath,
      report_md: written.reportMdPath
    };
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 });
  }
}
