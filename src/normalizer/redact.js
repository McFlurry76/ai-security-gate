const SECRET_PATTERNS = [
  { kind: "Stripe/payment live key", re: /\bsk_(?:live|test)_[0-9A-Za-z_]{12,}\b/g },
  { kind: "Stripe restricted key", re: /\brk_(?:live|test)_[0-9A-Za-z_]{12,}\b/g },
  { kind: "Google/Gemini API key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { kind: "Google OAuth access token", re: /\bya29\.[0-9A-Za-z_-]{20,}\b/g },
  { kind: "Midtrans payment key", re: /\b(?:SB-)?Mid-(?:server|client)-[0-9A-Za-z_-]{16,}\b/g },
  { kind: "Xendit API key", re: /\bxnd_(?:development|production)_[0-9A-Za-z_-]{16,}\b/g },
  { kind: "Supabase secret key", re: /\bsb_secret_[0-9A-Za-z_-]{16,}\b/g },
  { kind: "Signed JWT session/service token", re: /\beyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{16,}\b/g },
  { kind: "AWS access key ID", re: /\bAKIA[0-9A-Z]{16}\b/g },
  { kind: "GitHub token", re: /\bgh[pousr]_[0-9A-Za-z]{20,}\b/g },
  { kind: "GitHub fine-grained PAT", re: /\bgithub_pat_[0-9A-Za-z_]{20,}\b/g },
  { kind: "Anthropic API key", re: /\bsk-ant-[0-9A-Za-z_-]{20,}\b/g },
  { kind: "OpenAI-style API key", re: /\bsk-(?:proj-)?[0-9A-Za-z_-]{20,}\b/g },
  { kind: "Slack token", re: /\bxox[baprs]-[0-9A-Za-z-]{12,}\b/g },
  { kind: "SendGrid API key", re: /\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}\b/g },
  { kind: "Private key block", re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g },
  { kind: "Connection string credential", re: /\b[a-z][a-z0-9+.-]*:\/\/[^:\s/]+:[^@\s]+@[^\s"'`]+/gi }
];

export function describeRedactedSecret(rawSecret, label = "Secret value") {
  if (!rawSecret || typeof rawSecret !== "string") {
    return `${label} detected (value redacted)`;
  }
  const trimmed = rawSecret.trim();
  if (!trimmed || trimmed === "REDACTED" || trimmed.includes("REDACTED")) {
    return `${label} detected (redacted by scanner)`;
  }
  if (trimmed.length >= 16) {
    return `${label} (length ${trimmed.length} chars, prefix "${trimmed.slice(0, 4)}...")`;
  }
  return `${label} (redacted, length ${trimmed.length} chars)`;
}

export function sanitizeOutputText(text) {
  if (typeof text !== "string" || !text) return "";
  let cleaned = text;
  for (const { kind, re } of SECRET_PATTERNS) {
    cleaned = cleaned.replace(re, (match) => `[REDACTED:${kind}, length ${match.length}]`);
  }
  return cleaned;
}

export function findPotentialUnredactedSecrets(text) {
  if (typeof text !== "string" || !text) return [];
  const hits = [];
  for (const { kind, re } of SECRET_PATTERNS) {
    const copy = new RegExp(re.source, re.flags);
    let m;
    while ((m = copy.exec(text)) !== null) {
      hits.push({ kind, index: m.index, length: m[0].length });
    }
  }
  return hits;
}
