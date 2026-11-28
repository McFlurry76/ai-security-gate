import fs from "node:fs";
import { sanitizeOutputText } from "../normalizer/redact.js";

/**
 * Appends the redacted 4-block markdown report to GitHub Job Summary.
 */
export function appendGithubStepSummary({
  reportMdPath = null,
  mdContent = null,
  summaryFilePath = process.env.GITHUB_STEP_SUMMARY || null
}) {
  if (!summaryFilePath) {
    return { written: false, reason: "GITHUB_STEP_SUMMARY is not set." };
  }

  let rawMd = mdContent;
  if (!rawMd && reportMdPath && fs.existsSync(reportMdPath)) {
    rawMd = fs.readFileSync(reportMdPath, "utf8");
  }
  if (!rawMd) {
    return { written: false, reason: "Markdown report content is not available." };
  }

  const safeMd = sanitizeOutputText(rawMd);
  fs.appendFileSync(summaryFilePath, `${safeMd}\n\n`, { encoding: "utf8" });
  return { written: true, summaryFilePath };
}
