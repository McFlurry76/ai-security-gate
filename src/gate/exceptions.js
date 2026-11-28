import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { readTextSafe } from "../utils/fs-safe.js";

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
export const MAX_EXCEPTION_DAYS = 30;

function isValidCalendarDate(dateStr) {
  if (!ISO_DATE_RE.test(dateStr)) return false;
  const [y, m, d] = dateStr.split("-").map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return (
    dt.getUTCFullYear() === y &&
    dt.getUTCMonth() === m - 1 &&
    dt.getUTCDate() === d
  );
}

export function getTodayIsoDate(now = new Date()) {
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, "0");
  const d = String(now.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

export function loadExceptions(targetDir, options = {}) {
  const today = options.today || getTodayIsoDate();
  const maxDays = Number.isFinite(options.maxDays) ? options.maxDays : MAX_EXCEPTION_DAYS;
  const filePath = path.join(path.resolve(targetDir), ".aisg-exceptions.json");
  if (!fs.existsSync(filePath)) {
    return { exists: false, active: [], expired: [], invalid: [] };
  }

  const raw = readTextSafe(filePath);
  if (!raw) {
    return {
      exists: true,
      active: [],
      expired: [],
      invalid: [{ reason: "Could not read .aisg-exceptions.json or file exceeds maximum allowed size." }]
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    return {
      exists: true,
      active: [],
      expired: [],
      invalid: [{ reason: `Invalid JSON format in .aisg-exceptions.json: ${err.message}` }]
    };
  }

  const list = Array.isArray(parsed?.exceptions) ? parsed.exceptions : [];
  const active = [];
  const expired = [];
  const invalid = [];

  for (const item of list) {
    const idOrPrint = String(item?.finding_id || item?.fingerprint || "").trim();
    const reason = String(item?.reason || "").trim();
    const approvedBy = String(item?.approved_by || "").trim();
    const expiresAt = String(item?.expires_at || "").trim();

    if (!idOrPrint || !reason || !approvedBy || !isValidCalendarDate(expiresAt)) {
      invalid.push({
        entry: item,
        reason: "Each exception must define finding_id/fingerprint, reason, approved_by, and a valid calendar expires_at (YYYY-MM-DD)."
      });
      continue;
    }

    const daysLeft = Math.ceil(
      (Date.parse(`${expiresAt}T00:00:00Z`) - Date.parse(`${today}T00:00:00Z`)) / (1000 * 60 * 60 * 24)
    );

    if (expiresAt < today) {
      expired.push({
        finding_id: item.finding_id || null,
        fingerprint: item.fingerprint || null,
        reason,
        approved_by: approvedBy,
        expires_at: expiresAt
      });
      continue;
    }

    if (daysLeft > maxDays) {
      invalid.push({
        entry: item,
        reason: `Exception '${idOrPrint}' expires in ${daysLeft} days (${expiresAt}), exceeding the maximum ${maxDays}-day limit.`
      });
      continue;
    }

    active.push({
      finding_id: item.finding_id || null,
      fingerprint: item.fingerprint || null,
      reason,
      approved_by: approvedBy,
      expires_at: expiresAt,
      days_left: daysLeft
    });
  }

  return { exists: true, active, expired, invalid };
}

function addUtcDaysIso(baseIsoDate, days) {
  const baseMs = Date.parse(`${baseIsoDate}T00:00:00Z`);
  const target = new Date(baseMs + days * 24 * 60 * 60 * 1000);
  return target.toISOString().slice(0, 10);
}

/**
 * Validates waiver inputs and enforces the Guardrail 5 maximum 30-day deferral window.
 */
export function buildValidatedExceptionEntry({
  findingId = null,
  fingerprint = null,
  reason,
  approvedBy,
  days,
  today = null
}) {
  const baseDate = today && isValidCalendarDate(today) ? today : getTodayIsoDate();
  const cleanId = findingId ? String(findingId).trim() : null;
  const cleanFp = fingerprint ? String(fingerprint).trim() : null;
  const cleanReason = String(reason || "").trim();
  const cleanApprover = String(approvedBy || "").trim();
  const parsedDays = Number(days);

  if (!cleanId && !cleanFp) {
    return { ok: false, error: "You must choose a finding_id or fingerprint to waive." };
  }
  if (!cleanReason) {
    return { ok: false, error: "Deferral reason is required and cannot be empty." };
  }
  if (!cleanApprover) {
    return { ok: false, error: "Approver name (approved_by) is required." };
  }
  if (!Number.isInteger(parsedDays) || parsedDays < 1 || parsedDays > MAX_EXCEPTION_DAYS) {
    return {
      ok: false,
      error: `Deferral duration must be a whole number between 1 and ${MAX_EXCEPTION_DAYS} days (Guardrail 5).`
    };
  }

  const expiresAt = addUtcDaysIso(baseDate, parsedDays);
  const entry = {
    ...(cleanId ? { finding_id: cleanId } : {}),
    ...(cleanFp ? { fingerprint: cleanFp } : {}),
    reason: cleanReason,
    approved_by: cleanApprover,
    expires_at: expiresAt
  };

  return {
    ok: true,
    days: parsedDays,
    entry
  };
}

function promptWaiveApproval(questionText) {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });
  return new Promise((resolve) => {
    rl.question(questionText, (answer) => {
      rl.close();
      const norm = answer.trim().toLowerCase();
      resolve(norm === "y" || norm === "ya" || norm === "yes");
    });
  });
}

/**
 * Safely writes or updates an entry in .aisg-exceptions.json after validation and explicit approval.
 */
export async function saveExceptionEntry({
  targetDir,
  entry,
  today = null,
  yes = false,
  dryRun = false,
  confirmFn = null
}) {
  const absTarget = path.resolve(targetDir);
  if (!fs.existsSync(absTarget) || !fs.statSync(absTarget).isDirectory()) {
    throw new Error(`Target project directory not found: ${absTarget}`);
  }

  const baseDate = today && isValidCalendarDate(today) ? today : getTodayIsoDate();
  const daysLeft = Math.ceil(
    (Date.parse(`${entry.expires_at}T00:00:00Z`) - Date.parse(`${baseDate}T00:00:00Z`)) / (1000 * 60 * 60 * 24)
  );
  if (!isValidCalendarDate(entry.expires_at) || daysLeft < 0 || daysLeft > MAX_EXCEPTION_DAYS) {
    return {
      ok: false,
      error: `Exception expiration date '${entry.expires_at}' must fall within 0-${MAX_EXCEPTION_DAYS} days from ${baseDate}.`
    };
  }

  const filePath = path.join(absTarget, ".aisg-exceptions.json");
  let doc = { schema_version: "1.0", exceptions: [] };
  if (fs.existsSync(filePath)) {
    const raw = readTextSafe(filePath);
    if (!raw) {
      return { ok: false, error: "Could not read existing .aisg-exceptions.json safely." };
    }
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.exceptions)) {
        return {
          ok: false,
          error: "Existing .aisg-exceptions.json must contain an 'exceptions' array; refusing to overwrite."
        };
      }
      doc = { ...parsed, exceptions: [...parsed.exceptions] };
    } catch (err) {
      return {
        ok: false,
        error: `Existing .aisg-exceptions.json has invalid JSON (${err.message}); refusing to overwrite.`
      };
    }
  }

  const idx = doc.exceptions.findIndex(
    (item) =>
      (entry.finding_id && item?.finding_id === entry.finding_id) ||
      (entry.fingerprint && item?.fingerprint === entry.fingerprint)
  );
  if (idx >= 0) {
    doc.exceptions[idx] = entry;
  } else {
    doc.exceptions.push(entry);
  }

  if (dryRun) {
    return {
      ok: false,
      dryRun: true,
      requiresApproval: true,
      filePath,
      entry,
      preview: doc,
      message: `Dry-run: would update ${filePath} with temporary waiver expiring ${entry.expires_at}.`
    };
  }

  let approved = Boolean(yes);
  if (!approved) {
    if (typeof confirmFn === "function") {
      approved = await confirmFn({ filePath, entry, preview: doc });
    } else if (process.stdin.isTTY) {
      approved = await promptWaiveApproval(
        `Write temporary waiver (${entry.finding_id || entry.fingerprint}, expires ${entry.expires_at}) to "${filePath}"? [y/N]: `
      );
    }
  }

  if (!approved) {
    return {
      ok: false,
      declined: true,
      requiresApproval: true,
      filePath,
      entry,
      message: "Exception file update canceled because explicit user approval was not given."
    };
  }

  fs.writeFileSync(filePath, `${JSON.stringify(doc, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  return {
    ok: true,
    filePath,
    entry,
    updatedExisting: idx >= 0,
    message: `Saved temporary waiver to ${filePath} (expires ${entry.expires_at}).`
  };
}
