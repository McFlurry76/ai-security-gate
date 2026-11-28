import path from "node:path";
import { pathToFileURL } from "node:url";
import { PINNED_TOOL_RELEASES } from "./pinned-releases.js";

/**
 * Compares pinned scanner tags against upstream GitHub releases without modifying files.
 */
export async function checkUpstreamReleases({
  fetchImpl = fetch,
  releases = PINNED_TOOL_RELEASES
} = {}) {
  const rows = [];
  const lines = [
    "## AiSG Pinned Scanner Release Check",
    "",
    "| Scanner | Pinned Tag | Latest Upstream Tag | Status |",
    "| :--- | :--- | :--- | :--- |"
  ];

  for (const [id, spec] of Object.entries(releases)) {
    let latest = "unknown";
    let status = "Could not verify";
    try {
      const res = await fetchImpl(`https://api.github.com/repos/${spec.repo}/releases/latest`, {
        headers: {
          "User-Agent": "AiSG-Release-Check",
          "Accept": "application/vnd.github+json"
        }
      });
      if (!res.ok) {
        latest = `HTTP ${res.status}`;
      } else {
        const data = await res.json();
        latest = data.tag_name || "unknown";
        status = latest === spec.tag
          ? "Up to date"
          : "New release available for manual SHA-256 review";
      }
    } catch (err) {
      status = `Fetch error (${err.message})`;
    }

    rows.push({ id, pinnedTag: spec.tag, latestTag: latest, status });
    lines.push(`| ${id} | \`${spec.tag}\` | \`${latest}\` | ${status} |`);
  }

  return {
    rows,
    markdown: `${lines.join("\n")}\n`
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const result = await checkUpstreamReleases();
  console.log(result.markdown);
}
