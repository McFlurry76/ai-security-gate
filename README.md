<div align="center">

<img src="docs/assets/aisg-banner.png" alt="AiSG: AI Security Gate zero-dependency local security gate and remediation workflow" width="880" />

<p>
  <a href="https://github.com/McFlurry76/ai-security-gate/releases/tag/v1.1.0"><img src="https://img.shields.io/badge/release-v1.1.0-14181D?style=flat-square" alt="Release v1.1.0" /></a>
  <a href="package.json"><img src="https://img.shields.io/badge/node-%3E%3D20-16A34A?style=flat-square&logo=node.js&logoColor=white" alt="Node.js 20+" /></a>
  <a href="package.json"><img src="https://img.shields.io/badge/dependencies-0-14181D?style=flat-square" alt="Zero Dependencies" /></a>
  <a href="rules/"><img src="https://img.shields.io/badge/static%20rules-45%20MIT-D92D20?style=flat-square" alt="45 Custom MIT Rules" /></a>
  <a href="src/setup/clients.js"><img src="https://img.shields.io/badge/AI%20clients-23%20supported-14181D?style=flat-square" alt="23 AI Clients Supported" /></a>
  <a href="test/"><img src="https://img.shields.io/badge/tests-51%2F51%20passing-16A34A?style=flat-square" alt="51 of 51 Tests Passing" /></a>
  <a href="https://ci.appveyor.com/project/McFlurry76/ai-security-gate"><img src="https://img.shields.io/appveyor/build/McFlurry76/ai-security-gate/main?style=flat-square&label=AppVeyor%20(Linux%2BWin)" alt="AppVeyor Build Status (Linux and Windows)" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-475569?style=flat-square" alt="MIT License" /></a>
</p>

<p>
  <a href="docs/BEGINNER-GUIDE.md">Beginner Guide</a> |
  <a href="#how-aisg-works">How It Works</a> |
  <a href="#supported-ai-clients-23-tools">23 AI Clients</a> |
  <a href="#quick-start">Quick Start</a> |
  <a href="#github-actions-pull-request-gate">CI Merge Gate</a> |
  <a href="LICENSE">MIT License</a>
</p>

</div>

---

**AiSG** runs free local scanners with pinned SHA-256 verification, strips raw API keys and passwords from every report, enforces an independent AI verifier step for Critical and High suspicions, and blocks release whenever confirmed risks stay open.

New to coding or security checks? Start with the plain-language walkthrough in [docs/BEGINNER-GUIDE.md](docs/BEGINNER-GUIDE.md).

## How AiSG Works

```mermaid
flowchart LR
  Repo["Target Project"] --> Detect["Project Detector"]
  Detect --> Static["Local Scanners: Opengrep, Gitleaks, Trivy, OSV-Scanner, ZAP"]
  Detect --> Hunter["AI Logic Audit: Hunter + Independent Verifier"]
  Static --> Merge["Finding Normalizer & Secret Redaction"]
  Hunter --> Merge
  Merge --> Gate{"Release Gate"}
  Gate -->|"No open Critical/High"| Pass["PASSED"]
  Gate -->|"Open or unverified Critical/High"| Block["BLOCKED"]
  Block --> Fix["fix-plan & verify-fix (strict / balanced / auto)"]
  Fix --> Merge
```

AiSG stores every report (`REPORT.md`, `REPORT.html`, `findings.json`, and `history.json`) outside your project tree under `~/.aisg/reports/<project-name>/` so audit artifacts never leak into Git.

---

## What an Audit Looks Like

Running AiSG against the included vulnerable sample app (`node src/cli.js scan "fixtures/toko-uji" --skip-osv`) catches client-trusted payment amounts, exposed credentials, dynamic SQL concatenation, vulnerable `lodash` packages, and container configuration flaws in one pass:

<p align="center">
  <img src="docs/assets/aisg-audit-preview.png" alt="Real AiSG REPORT.html visual audit preview for fixtures/toko-uji showing BLOCKED gate status, filters, and redacted findings" width="960" />
</p>

---

## Scanner Layers

Requirement: **Node.js 20+** (uses built-in Node.js APIs only, with zero runtime npm dependencies).

| Layer | Tools | Purpose | Default Status |
| :--- | :--- | :--- | :--- |
| **Static Code Rules** | **Opengrep** (or Semgrep fallback) | Runs 45 MIT-licensed rules across JavaScript/TypeScript, Python, PHP, Go, and AI features (SQLi, payment tampering, SSRF, deserialization, auth, and prompt-output sinks) | Required |
| **Secret Detection** | **Gitleaks** | Finds API keys, database strings, private keys, and tokens across source files and Git history | Required |
| **Packages & Containers** | **Trivy** | Scans `package-lock.json`, dependencies, Dockerfiles, and infrastructure configs for known CVEs | Required |
| **Second-Layer CVEs** | **OSV-Scanner** | Cross-checks open-source packages against Google OSV with a 25s timeout and clean offline fallback | Optional |
| **Live Web Scanning** | **OWASP ZAP** | Probes running apps strictly limited to `localhost`, `127.0.0.1`, or owner-approved staging hosts | Optional |

---

## Supported AI Clients (23 Tools)

Install AiSG skills (`SKILL.md` + checklists) and stdio MCP configuration (`src/mcp/server.js`) into the tools already on your computer. Non-Antigravity clients share one copied runtime under `~/.aisg/core/`, and every existing config gets a `.bak` backup first.

| Integration Mode | Supported Clients | Target Config & Safety Behavior |
| :--- | :--- | :--- |
| **Full Plugin Bundle** | **Antigravity** (`antigravity`) | Copies full bundle to `~/.gemini/config/plugins/aisg/` |
| **Auto Skill + MCP Config** (16 tools) | **Claude Code**, **Gemini CLI**, **OpenAI Codex CLI**, **Cursor**, **OpenCode**, **Qoder**, **Blackbox AI**, **ZCode**, **Hermes Agent**, **DeepCode CLI**, **Windsurf**, **GitHub Copilot / VS Code**, **Factory Droid**, **Kilo Code**, **Goose**, **Zed Editor** | Copies skill folder and merges only the `aisg` MCP entry into JSON, TOML, or YAML with `.bak` backup; leaves commented JSONC or malformed configs untouched |
| **Skill + Bundle / Ready Snippet** (6 tools) | **DeepSeek Harness (`dsh`)**, **Kimi Code CLI**, **Cline**, **Roo Code**, **Trae IDE**, **Amp** | Copies skill folder automatically; writes `cordis.patch.yml` when `--profile <name>` is passed for `dsh`, writes `mcp.json` for Amp, and prints ready-to-paste MCP snippets for UI-configured editors |

```bash
# Default: install Antigravity plugin bundle (asks confirmation unless --yes is passed)
node src/cli.js install-plugin

# List all 23 supported AI clients and show which ones are detected locally
node src/cli.js install-plugin --list-clients

# Install to every AI client currently present on this machine
node src/cli.js install-plugin --client detected

# Install for a specific list of clients inside one project folder
node src/cli.js install-plugin --client claude,codex,opencode --scope project --target-dir "/path/to/project"
```

---

## Quick Start

1. Check installed scanners and binaries:
   ```bash
   node src/cli.js check-tools
   ```
2. Install missing scanners (downloads pinned official binaries for Windows, macOS, or Linux, shows URLs and SHA-256 verification plan, and asks approval first):
   ```bash
   node src/cli.js setup
   ```
3. Run a static audit on any project folder (add `--lang id` for Indonesian plain-language reports):
   ```bash
   node src/cli.js scan "/path/to/your-project"
   node src/cli.js scan "/path/to/your-project" --lang id
   ```
   Open the generated `REPORT.html` in any browser for an offline visual dashboard with severity filters and progress compared to the previous audit.
4. Optionally run a guarded live scan against a local dev server (`localhost` / `127.0.0.1` only, or approved `.aisg-live.json` staging with `--confirm-staging`):
   ```bash
   node src/cli.js scan-live "http://127.0.0.1:3000" --target "/path/to/your-project" --mode quick
   ```
5. Review a plain-language fix plan under `strict`, `balanced` (default), or `auto` edit policy:
   ```bash
   node src/cli.js fix-plan "/path/to/your-project" --fix-mode balanced
   ```
6. Re-scan and run anti-regression syntax checks across JS, JSON, TypeScript, Python AST (plus PHP/Go when local runtimes exist) after fixes are applied:
   ```bash
   node src/cli.js verify-fix "/path/to/your-project"
   ```
7. Record a validated temporary exception (max 30 days), inspect audit history, regenerate a report in English or Indonesian, or re-evaluate the gate directly:
   ```bash
   node src/cli.js waive "/path/to/your-project" --finding 1 --reason "Waiting for weekend maintenance window" --approved-by "Lead Eng" --days 7
   node src/cli.js history "/path/to/your-project" --lang id
   node src/cli.js report "/path/to/your-project" --lang id
   node src/cli.js gate "/path/to/your-project" --findings "/path/to/findings.json"
   ```

---

## Built-in MCP Server

AiSG includes a zero-dependency stdio MCP server (`src/mcp/server.js`) exposing eight tools to any connected AI assistant:

- `aisg_check_tools`
- `aisg_scan`
- `aisg_scan_live`
- `aisg_check_gate`
- `aisg_read_report`
- `aisg_fix_plan`
- `aisg_verify_fix`
- `aisg_history`

---

## GitHub Actions Pull Request Gate

Install the merge gate workflow into any repository (asks explicit approval first):

```bash
node src/cli.js init-ci "/path/to/your-project"
```

The generated workflow from [templates/github-actions/aisg-gate.yml](templates/github-actions/aisg-gate.yml):

- Downloads pinned scanner versions (`Opengrep v2.1.0`, `Gitleaks v8.30.1`, `Trivy v0.76.2`) verified with SHA-256 checksums.
- Fails Pull Requests whenever confirmed or unverified (`needs_validation`) Critical/High findings lack a valid time-bound waiver.
- Warns Pull Request reviewers whenever `.aisg-exceptions.json` or workflow guard files are modified. Pair it with [templates/github-actions/CODEOWNERS.example](templates/github-actions/CODEOWNERS.example) to require security owner sign-off.

---

## Storage, Exceptions & License

- **Temporary Exceptions (Max 30 Days):** Run `node src/cli.js waive "/path/to/your-project"` (or copy [templates/exceptions/.aisg-exceptions.example.json](templates/exceptions/.aisg-exceptions.example.json)) to write `.aisg-exceptions.json` with an owner, reason, and expiration window between 1 and 30 days. Interactive mode previews changes and requires confirmation; waivers over 30 days or past expiration fail validation and re-block the gate.
- **Non-Python `env/` Protection:** Both root and nested non-Python `env/` folders are scanned by default while real Python virtual environments continue to be skipped per relative path, and skipped build outputs are reported transparently.
- **Protected CI Guard Files:** `.aisg-exceptions.json`, `.aisg-live.json`, `appveyor.yml`, `.github/workflows/*.yml`, `CODEOWNERS`, `rules/`, and real `.env` files are strictly blocked from automatic AI edits in every remediation mode.
- **Repository Cloud CI & Upstream Checks:** AiSG itself runs cross-platform Linux and Windows verification on AppVeyor via [appveyor.yml](appveyor.yml) (`npm run ci:verify` + `npm test`), and you can compare pinned scanner tags against upstream releases anytime with `npm run check-upstream`.
- **License:** Open source under the MIT License ([LICENSE](LICENSE)).
