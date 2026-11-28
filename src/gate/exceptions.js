import fs from "node:fs";
import path from "node:path";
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
