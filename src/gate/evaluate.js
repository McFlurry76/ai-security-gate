import { loadExceptions } from "./exceptions.js";

function matchesException(finding, exc) {
  if (exc.finding_id && exc.finding_id === finding.finding_id) return true;
  if (exc.fingerprint && exc.fingerprint === finding.fingerprint) return true;
  return false;
}

const OPTIONAL_TOOLS = new Set(["osv-scanner", "zap"]);

export function evaluateGate({ targetDir, findings, toolsStatus, today = null, requireZap = false }) {
  const exceptionState = targetDir
    ? loadExceptions(targetDir, { today })
    : { exists: false, active: [], expired: [], invalid: [], active_used: [] };
  const blockReasons = [];

  for (const [tool, status] of Object.entries(toolsStatus || {})) {
    if (
      OPTIONAL_TOOLS.has(tool) &&
      (status === "not_installed" || (tool === "osv-scanner" && status === "skipped_offline")) &&
      !(tool === "zap" && requireZap)
    ) {
      continue;
    }
    if (status !== "passed") {
      const roleLabel = OPTIONAL_TOOLS.has(tool) ? "optional" : "mandatory";
      blockReasons.push(`The ${roleLabel} scanner '${tool}' ended with status '${status}' instead of 'passed'.`);
    }
  }

  const activeExceptionsUsed = [];
  const updatedFindings = (findings || []).map((finding) => {
    const matched = exceptionState.active.find((exc) => matchesException(finding, exc));
    if (matched && finding.retest_status !== "fixed_verified") {
      activeExceptionsUsed.push({ ...matched, matched_finding_id: finding.finding_id, severity: finding.severity });
      return {
        ...finding,
        retest_status: "waived",
        exception: matched
      };
    }
    return finding;
  });

  const blockingConfirmed = updatedFindings.filter(
    (f) =>
      f.verification_status === "confirmed" &&
      (f.severity === "critical" || f.severity === "high") &&
      f.retest_status !== "fixed_verified" &&
      f.retest_status !== "waived"
  );

  const blockingUnverified = updatedFindings.filter(
    (f) =>
      f.verification_status === "needs_validation" &&
      (f.severity === "critical" || f.severity === "high") &&
      f.retest_status !== "fixed_verified" &&
      f.retest_status !== "waived"
  );

  if (blockingConfirmed.length > 0) {
    const critCount = blockingConfirmed.filter((f) => f.severity === "critical").length;
    const highCount = blockingConfirmed.filter((f) => f.severity === "high").length;
    blockReasons.push(
      `${critCount} Critical and ${highCount} High confirmed findings remain open.`
    );
  }

  if (blockingUnverified.length > 0) {
    const critUnverified = blockingUnverified.filter((f) => f.severity === "critical").length;
    const highUnverified = blockingUnverified.filter((f) => f.severity === "high").length;
    blockReasons.push(
      `${critUnverified} Critical and ${highUnverified} High unverified findings require independent verification or remediation before passing.`
    );
  }

  const counts = {
    confirmed: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 },
    needs_validation: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 },
    waived: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 },
    fixed_verified: 0,
    rejected: 0
  };

  for (const f of updatedFindings) {
    if (f.verification_status === "rejected") {
      counts.rejected += 1;
      continue;
    }
    if (f.retest_status === "fixed_verified") {
      counts.fixed_verified += 1;
      continue;
    }
    if (f.retest_status === "waived") {
      counts.waived[f.severity] = (counts.waived[f.severity] || 0) + 1;
      continue;
    }
    if (f.verification_status === "confirmed") {
      counts.confirmed[f.severity] = (counts.confirmed[f.severity] || 0) + 1;
    } else if (f.verification_status === "needs_validation") {
      counts.needs_validation[f.severity] = (counts.needs_validation[f.severity] || 0) + 1;
    }
  }

  return {
    gate_status: blockReasons.length === 0 ? "PASSED" : "BLOCKED",
    block_reasons: blockReasons,
    findings: updatedFindings,
    counts,
    exceptions: {
      active_used: activeExceptionsUsed,
      active_unmatched: exceptionState.active.filter(
        (exc) => !activeExceptionsUsed.some((used) => used.finding_id === exc.finding_id && used.fingerprint === exc.fingerprint)
      ),
      expired: exceptionState.expired,
      invalid: exceptionState.invalid
    }
  };
}
