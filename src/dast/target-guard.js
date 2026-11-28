import fs from "node:fs";
import path from "node:path";
import { readTextSafe } from "../utils/fs-safe.js";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "host.docker.internal"]);

function isLoopbackHost(hostname) {
  const clean = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (LOOPBACK_HOSTS.has(clean)) return true;
  if (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(clean)) return true;
  return false;
}

function isPrivateIpv4(hostname) {
  const parts = hostname.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return false;
  }
  if (parts[0] === 10) return true;
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  if (parts[0] === 192 && parts[1] === 168) return true;
  return false;
}

function loadStagingAllowlist(targetDir) {
  if (!targetDir) return { hosts: [], approvedBy: null };
  const filePath = path.join(path.resolve(targetDir), ".aisg-live.json");
  if (!fs.existsSync(filePath)) {
    return { hosts: [], approvedBy: null };
  }
  const raw = readTextSafe(filePath);
  if (!raw) return { hosts: [], approvedBy: null };
  try {
    const parsed = JSON.parse(raw);
    const approvedBy = String(parsed?.approved_by || "").trim();
    const hosts = Array.isArray(parsed?.staging_hosts)
      ? parsed.staging_hosts.map((h) => String(h).trim().toLowerCase()).filter(Boolean)
      : [];
    if (!approvedBy) return { hosts: [], approvedBy: null };
    return { hosts, approvedBy };
  } catch {
    return { hosts: [], approvedBy: null };
  }
}

export function validateLiveTarget(targetUrl, options = {}) {
  let parsed;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return {
      allowed: false,
      reason: "Alamat tujuan bukan URL yang valid."
    };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      allowed: false,
      reason: `Protokol '${parsed.protocol}' ditolak. Pengujian menyala hanya mendukung http atau https.`
    };
  }

  if (parsed.username || parsed.password) {
    return {
      allowed: false,
      reason: "Alamat tujuan tidak boleh memuat username atau password di dalam URL."
    };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (isLoopbackHost(host)) {
    return {
      allowed: true,
      targetType: "loopback",
      normalizedUrl: parsed.toString(),
      hostname: host
    };
  }

  const allowlist = loadStagingAllowlist(options.targetDir);
  const inlineAllowlist = Array.isArray(options.allowlistedHosts)
    ? options.allowlistedHosts.map((h) => String(h).trim().toLowerCase())
    : [];
  const allAllowedHosts = new Set([...allowlist.hosts, ...inlineAllowlist]);

  if (allAllowedHosts.has(host) && options.confirmStaging === true) {
    return {
      allowed: true,
      targetType: isPrivateIpv4(host) ? "private_staging" : "registered_staging",
      approvedBy: allowlist.approvedBy || "owner_cli_flag",
      normalizedUrl: parsed.toString(),
      hostname: host
    };
  }

  return {
    allowed: false,
    hostname: host,
    reason:
      `Pagar pengaman menolak pengujian ke '${host}'. ` +
      "Pengujian aplikasi menyala hanya diizinkan ke alamat lokal (localhost/127.0.0.1) atau server uji terdaftar dengan konfirmasi eksplisit pemilik."
  };
}

export function toDockerTargetUrl(targetUrl) {
  const parsed = new URL(targetUrl);
  const cleanHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (cleanHost === "localhost" || cleanHost === "::1" || /^127\./.test(cleanHost)) {
    parsed.hostname = "host.docker.internal";
  }
  return parsed.toString();
}
