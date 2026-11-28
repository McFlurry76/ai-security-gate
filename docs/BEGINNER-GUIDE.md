<p align="center">
  <img src="assets/aisg-guide-banner.png" alt="AiSG: AI Security Gate horizontal banner" width="820" />
</p>

# AiSG Beginner Guide (Plain Language)

This guide explains how **AiSG** (AI Security Gate) works in everyday language so anyone can verify an AI-built app before sharing it with real users.

---

## 1. What Does AiSG Do?

When AI tools build a website or online store for you, the app can look polished while hiding dangerous mistakes, such as leaked payment keys, buyers reading someone else's order history, or shoppers changing prices from the browser.

AiSG acts like a **pre-launch security checkpoint**:
- Checks source code patterns (**Opengrep**, with 45 built-in MIT rules across JavaScript/TypeScript, Python, PHP, Go, and AI feature safety).
- Hunts for leftover passwords, tokens, and API secrets (**Gitleaks**, backed by report redaction for Stripe, AWS, GitHub, Google/Gemini, Midtrans, Xendit, Supabase, and JWTs).
- Checks third-party packages and server/Docker settings (**Trivy**, plus optional **OSV-Scanner**).
- Optionally tests a locally running server safely (**OWASP ZAP**).
- Uses a two-agent review for business logic and AI-feature flaws: **AI Hunter** proposes issues with exact code lines (guided by dedicated web, e-commerce, and AI-feature checklists), and an independent **AI Verifier** tries to disprove false alarms so you are not flooded with noise.

---

## 2. First-Time Setup

### Prerequisite
Install **Node.js 20 or newer** from `nodejs.org`.

### Step A: Check Scanners
Open a terminal inside the AiSG folder and run:

```bash
node src/cli.js check-tools
```

If `Opengrep`, `Gitleaks`, or `Trivy` is missing, run the guided setup (it verifies official pinned releases with SHA-256 checksums across Windows, macOS, and Linux, and always asks for your permission first):

```bash
node src/cli.js setup
```

### Step B: Install into Antigravity or Your AI Editor (Optional, 1 Step)
If you want AI + MCP support in **Antigravity**:

```bash
node src/cli.js install-plugin
```

Or auto-detect and install into other AI coding tools installed on your machine (including Claude Code, Gemini CLI, Codex, Cursor, OpenCode, Qoder, Blackbox AI, ZCode, Hermes, DeepSeek Harness, DeepCode CLI, Windsurf, VS Code, Factory Droid, Kilo Code, Goose, Zed, Kimi Code, Cline, Roo Code, Trae, and Amp):

```bash
node src/cli.js install-plugin --client detected
node src/cli.js install-plugin --list-clients
```

AiSG shows the exact folders and settings files it plans to touch, creates `.bak` backups of existing configs without deleting your other tools, and waits for your approval before copying anything.

---

## 3. Running Your First Audit

Scan any project folder safely without executing its code:

```bash
node src/cli.js scan "/path/to/your-project"
```

Or in Antigravity, simply ask: **"Audit security of this project with AiSG"**.

AiSG saves your report files in a separate central folder (`~/.aisg/reports/<project-name>/`):
- `REPORT.md`: a 4-block human-friendly report (including progress compared to your previous run). Use `--lang id` if you prefer plain Indonesian text.
- `REPORT.html`: an offline visual report you can open in any browser to filter findings, compare progress from the previous run, and copy summaries for your team.
- `findings.json`: machine-readable findings used for re-testing and gate checks.

Raw secret keys are automatically redacted so sharing a report never exposes real passwords.

---

## 4. Reading the 4-Block Report

Open `REPORT.md` from top to bottom:

1. **Block 1 (Status Summary):**
   - **PASSED:** No confirmed or unverified Critical or High findings remain open.
   - **BLOCKED:** Confirmed or unverified Critical/High flaws remain open, or a mandatory scanner failed. Fix or verify issues before launching.
2. **Block 2 (Must Fix):** Proven vulnerabilities backed by scanner evidence or AI Verifier checks, along with clear remediation guidance.
3. **Block 3 (Needs Review):** Unverified items waiting for confirmation or live testing. Critical and High items here still block the gate until proven safe or fixed.
4. **Block 4 (Exceptions & History):** Temporary exceptions (maximum 30 days, with expiration dates), past audit history, and anti-regression re-test logs.

---

## 5. Safe AI-Assisted Fixes & Re-Testing

When asking AI to fix findings:
- Keep the default **Balanced Mode (`balanced`)**: low-risk fixes can proceed, while sensitive areas (login, permissions, prices, cart, coupons, payments, database queries, and secret files) **always pause for your explicit approval** after showing a plain-language preview (`fix-plan`).
- Always verify after applying fixes so AiSG proves the vulnerability is gone and nothing new broke:

```bash
node src/cli.js verify-fix "/path/to/your-project"
```

---

## 6. Time-Bound Temporary Waivers

If a finding cannot be fixed right away for an urgent business reason, use the interactive helper or copy `templates/exceptions/.aisg-exceptions.example.json` to `.aisg-exceptions.json` in your project root with four required fields: finding ID or fingerprint, reason, approver name, and expiration date (`YYYY-MM-DD`, at most **30 days** ahead):

```bash
node src/cli.js waive "/path/to/your-project"
```

Any waiver longer than 30 days or past `expires_at` is **automatically rejected** and blocks the gate again. Also copy `templates/github-actions/CODEOWNERS.example` into `.github/CODEOWNERS` so team members cannot add waivers in Pull Requests without owner approval. Both `CODEOWNERS` and `.github/workflows/*.yml` guard files are also blocked from automatic AI edits across all remediation modes.

---

## 7. Tracking History & Enabling GitHub Checks

- **View security progress over time:**
  ```bash
  node src/cli.js history "/path/to/your-project"
  ```
- **Enable automated GitHub Pull Request protection:**
  ```bash
  node src/cli.js init-ci "/path/to/your-project"
  ```
  The workflow verifies pinned scanner releases (`Opengrep v2.1.0`, `Gitleaks v8.30.1`, `Trivy v0.76.2`) using SHA-256 checksums and uses a local `.aisg/` copy or checks out the pinned AiSG release automatically. Also merge the rules from `templates/gitignore/.aisg.gitignore.example` into your `.gitignore` so `.env` files and private keys are never committed.

---

## 8. Non-Negotiable Safety Rules

1. **Never push `.env`, passwords, or private keys to Git.**
2. **Never run `scan-live` against public or production websites.** Restrict live tests strictly to `localhost`, `127.0.0.1`, or your explicitly approved private staging host.
3. **Never mark a finding fixed without passing `verify-fix` evidence.**
