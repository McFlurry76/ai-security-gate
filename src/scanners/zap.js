import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { toDockerTargetUrl, validateLiveTarget } from "../dast/target-guard.js";
import { runScannerProcess } from "../scanners/runner.js";
import { buildZapEnv } from "../setup/tools.js";

function getFreePort(host = "127.0.0.1") {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.once("error", reject);
    srv.listen(0, host, () => {
      const addr = srv.address();
      const freePort = typeof addr === "object" && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(freePort)));
    });
  });
}

function findZapJar(binaryPath) {
  if (!binaryPath) return null;
  const dir = path.dirname(binaryPath);
  if (!fs.existsSync(dir)) return null;
  const match = fs.readdirSync(dir).find((name) => /^zap-\d+\.\d+\.\d+\.jar$/i.test(name));
  return match ? path.join(dir, match) : null;
}

const DEFAULT_ZAP_TIMEOUT_MS = 180_000;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function zapApiCall(apiBase, apiKey, endpoint, params = {}) {
  const url = new URL(`${apiBase}${endpoint}`);
  if (apiKey) url.searchParams.set("apikey", apiKey);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") {
      url.searchParams.set(k, String(v));
    }
  }
  const res = await fetch(url.toString(), { method: "GET" });
  if (!res.ok) {
    throw new Error(`ZAP API ${endpoint} gagal (HTTP ${res.status})`);
  }
  return res.json();
}

async function waitUntilZapReady(apiBase, apiKey, timeoutMs = 45_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const info = await zapApiCall(apiBase, apiKey, "/JSON/core/view/version/");
      if (info?.version) return info.version;
    } catch {
      // Daemon still booting.
    }
    await sleep(1000);
  }
  throw new Error("OWASP ZAP daemon tidak merespons tepat waktu.");
}

async function pollZapProgress(fetchStatusFn, timeoutMs = 120_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const val = await fetchStatusFn();
    if (Number(val) >= 100) return true;
    await sleep(1000);
  }
  return false;
}

function parseAuthHeader(authHeader) {
  if (!authHeader || typeof authHeader !== "string") return null;
  const idx = authHeader.indexOf(":");
  if (idx <= 0) return null;
  return {
    name: authHeader.slice(0, idx).trim(),
    value: authHeader.slice(idx + 1).trim()
  };
}

function normalizeDockerAlerts(parsedJson) {
  const alerts = [];
  for (const site of parsedJson?.site || []) {
    for (const alert of site.alerts || []) {
      const firstInstance = (alert.instances || [])[0] || {};
      alerts.push({
        pluginId: alert.pluginid || alert.alertRef || "ZAP",
        name: alert.name || alert.alert || "Temuan OWASP ZAP",
        riskcode: String(alert.riskcode ?? "1"),
        desc: alert.desc || "",
        solution: alert.solution || "",
        cweid: alert.cweid || "",
        url: firstInstance.uri || site["@name"] || "",
        param: firstInstance.param || ""
      });
    }
  }
  return alerts;
}

async function runZapViaDaemon({
  binaryPath,
  existingApiUrl = null,
  targetUrl,
  mode = "quick",
  authHeader = null,
  tempDir = null,
  timeoutMs = DEFAULT_ZAP_TIMEOUT_MS
}) {
  const apiKey = existingApiUrl ? "" : crypto.randomBytes(12).toString("hex");
  const port = existingApiUrl ? 0 : await getFreePort("127.0.0.1");
  const apiBase = existingApiUrl ? existingApiUrl.replace(/\/+$/, "") : `http://127.0.0.1:${port}`;
  let spawnedProc = null;

  if (!existingApiUrl) {
    const { spawn } = await import("node:child_process");
    const args = [
      "-daemon",
      "-silent",
      "-host",
      "127.0.0.1",
      "-port",
      String(port),
      "-config",
      `api.key=${apiKey}`
    ];
    if (tempDir) {
      const zapHome = path.join(tempDir, "zap-home");
      fs.mkdirSync(zapHome, { recursive: true });
      args.push("-dir", zapHome);
    }
    const zapJar = findZapJar(binaryPath);
    if (zapJar) {
      spawnedProc = spawn("java", ["-Xmx512m", "-jar", zapJar, ...args], {
        cwd: path.dirname(binaryPath),
        env: buildZapEnv(),
        shell: false,
        windowsHide: true,
        stdio: "ignore"
      });
    } else {
      const isWinBat = process.platform === "win32" && /\.(bat|cmd)$/i.test(binaryPath);
      const spawnCmd = isWinBat ? (process.env.ComSpec || "cmd.exe") : binaryPath;
      const spawnArgs = isWinBat ? ["/d", "/c", binaryPath, ...args] : args;
      spawnedProc = spawn(spawnCmd, spawnArgs, {
        cwd: path.dirname(binaryPath),
        env: buildZapEnv(),
        shell: false,
        windowsHide: true,
        stdio: "ignore"
      });
    }
  }

  try {
    await waitUntilZapReady(apiBase, apiKey, Math.min(timeoutMs, 90_000));

    const headerObj = parseAuthHeader(authHeader);
    if (mode === "full" && headerObj) {
      await zapApiCall(apiBase, apiKey, "/JSON/replacer/action/addRule/", {
        description: "aisg-auth-header",
        enabled: "true",
        matchType: "REQ_HEADER",
        matchRegex: "false",
        matchString: headerObj.name,
        replacement: headerObj.value
      }).catch(() => null);
    }

    const spiderStart = await zapApiCall(apiBase, apiKey, "/JSON/spider/action/scan/", { url: targetUrl });
    const spiderDone = await pollZapProgress(async () => {
      const s = await zapApiCall(apiBase, apiKey, "/JSON/spider/view/status/", { scanId: spiderStart.scan });
      return s.status;
    }, Math.floor(timeoutMs / 2));

    if (!spiderDone) {
      return { tool: "zap", status: "timeout", error: "Pemetaan halaman ZAP melewati batas waktu.", rawAlerts: [] };
    }

    // Wait briefly for passive scanner queue to drain.
    const passiveDeadline = Date.now() + 20_000;
    while (Date.now() < passiveDeadline) {
      const p = await zapApiCall(apiBase, apiKey, "/JSON/pscan/view/recordsToScan/");
      if (Number(p.recordsToScan) === 0) break;
      await sleep(500);
    }

    if (mode === "full") {
      const ascanStart = await zapApiCall(apiBase, apiKey, "/JSON/ascan/action/scan/", { url: targetUrl });
      const ascanDone = await pollZapProgress(async () => {
        const s = await zapApiCall(apiBase, apiKey, "/JSON/ascan/view/status/", { scanId: ascanStart.scan });
        return s.status;
      }, Math.floor(timeoutMs / 2));

      if (!ascanDone) {
        return { tool: "zap", status: "timeout", error: "Pengujian aktif ZAP melewati batas waktu.", rawAlerts: [] };
      }
    }

    const alertsRes = await zapApiCall(apiBase, apiKey, "/JSON/core/view/alerts/", { baseurl: targetUrl });
    const rawAlerts = (alertsRes.alerts || []).map((a) => ({
      pluginId: a.pluginId || a.alertRef || "ZAP",
      name: a.name || a.alert || "Temuan OWASP ZAP",
      riskcode: String(a.riskcode ?? "1"),
      desc: a.description || a.desc || "",
      solution: a.solution || "",
      cweid: a.cweid || "",
      url: a.url || targetUrl,
      param: a.param || "",
      mode
    }));

    return { tool: "zap", status: "passed", mode, rawAlerts };
  } catch (err) {
    return { tool: "zap", status: "failed", error: err.message, rawAlerts: [] };
  } finally {
    if (!existingApiUrl) {
      await zapApiCall(apiBase, apiKey, "/JSON/core/action/shutdown/").catch(() => null);
      if (spawnedProc) {
        const exited = await Promise.race([
          new Promise((resolve) => spawnedProc.once("close", () => resolve(true))),
          sleep(3000).then(() => false)
        ]);
        if (!exited && !spawnedProc.killed) {
          spawnedProc.kill("SIGKILL");
          await sleep(400);
        }
      }
    }
  }
}

async function runZapViaDocker({
  dockerBinary,
  targetUrl,
  mode = "quick",
  tempDir,
  timeoutMs = DEFAULT_ZAP_TIMEOUT_MS
}) {
  const dockerUrl = toDockerTargetUrl(targetUrl);
  const scriptName = mode === "full" ? "zap-full-scan.py" : "zap-baseline.py";
  const outName = "zap-report.json";
  const args = [
    "run",
    "--rm",
    "-v",
    `${path.resolve(tempDir)}:/zap/wrk:rw`,
    "ghcr.io/zaproxy/zaproxy:stable",
    scriptName,
    "-t",
    dockerUrl,
    "-J",
    outName
  ];

  // ZAP baseline/full scripts exit 0 (clean), 1 (failures), or 2 (warnings).
  const res = await runScannerProcess(dockerBinary, args, {
    cwd: tempDir,
    timeoutMs,
    allowedExitCodes: [0, 1, 2]
  });

  if (res.timedOut) {
    return { tool: "zap", status: "timeout", error: "OWASP ZAP Docker melewati batas waktu.", rawAlerts: [] };
  }

  const outFile = path.join(tempDir, outName);
  if (!res.ok || !fs.existsSync(outFile)) {
    return {
      tool: "zap",
      status: "failed",
      error: res.stderr.trim() || `OWASP ZAP Docker gagal (kode ${res.exitCode})`,
      rawAlerts: []
    };
  }

  const parsed = JSON.parse(fs.readFileSync(outFile, "utf8"));
  return {
    tool: "zap",
    status: "passed",
    mode,
    rawAlerts: normalizeDockerAlerts(parsed)
  };
}

export async function runZapScanner({
  targetUrl,
  targetDir = null,
  mode = "quick",
  authHeader = null,
  confirmStaging = false,
  allowlistedHosts = [],
  zapBinary = null,
  dockerBinary = null,
  zapApiUrl = null,
  tempDir,
  timeoutMs = DEFAULT_ZAP_TIMEOUT_MS
}) {
  const guard = validateLiveTarget(targetUrl, {
    targetDir,
    confirmStaging,
    allowlistedHosts
  });

  if (!guard.allowed) {
    return {
      tool: "zap",
      status: "blocked_by_guardrail",
      guard,
      error: guard.reason,
      rawAlerts: []
    };
  }

  const cleanMode = mode === "full" ? "full" : "quick";

  if (zapApiUrl || zapBinary) {
    return runZapViaDaemon({
      binaryPath: zapBinary,
      existingApiUrl: zapApiUrl,
      targetUrl: guard.normalizedUrl,
      mode: cleanMode,
      authHeader,
      tempDir,
      timeoutMs
    });
  }

  if (dockerBinary) {
    return runZapViaDocker({
      dockerBinary,
      targetUrl: guard.normalizedUrl,
      mode: cleanMode,
      tempDir,
      timeoutMs
    });
  }

  return {
    tool: "zap",
    status: "not_installed",
    error: "OWASP ZAP maupun Docker belum terpasang di komputer ini.",
    rawAlerts: []
  };
}
