import fs from "node:fs";
import { sanitizeOutputText } from "../normalizer/redact.js";

/**
 * Menulis ringkasan laporan 4 blok yang sudah disamarkan rahasianya ke GitHub Job Summary.
 */
export function appendGithubStepSummary({
  reportMdPath = null,
  mdContent = null,
  summaryFilePath = process.env.GITHUB_STEP_SUMMARY || null
}) {
  if (!summaryFilePath) {
    return { written: false, reason: "GITHUB_STEP_SUMMARY tidak disetel." };
  }

  let rawMd = mdContent;
  if (!rawMd && reportMdPath && fs.existsSync(reportMdPath)) {
    rawMd = fs.readFileSync(reportMdPath, "utf8");
  }
  if (!rawMd) {
    return { written: false, reason: "Isi laporan markdown belum tersedia." };
  }

  const safeMd = sanitizeOutputText(rawMd);
  fs.appendFileSync(summaryFilePath, `${safeMd}\n\n`, { encoding: "utf8" });
  return { written: true, summaryFilePath };
}
