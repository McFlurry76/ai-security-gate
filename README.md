# AiSG (AI Security Gate)

**AiSG** is an automated, zero-dependency Node.js security gate that checks AI-built web apps, APIs, e-commerce flows, and configs before you ship them to real users.

New to coding or security tools? Read the plain-language step-by-step guide in [docs/BEGINNER-GUIDE.md](docs/BEGINNER-GUIDE.md).

## Required & Optional Scanners

AiSG combines three mandatory local scanners:
- **Opengrep** (code pattern scanner using AiSG's own MIT-licensed rules in `rules/`)
- **Gitleaks** (secret, API key, and password leak detector)
- **Trivy** (third-party dependency CVE and Docker/config scanner)

Two optional Stage 3 layers are also supported:
- **OSV-Scanner** (second-layer open-source vulnerability check; never blocks audits when absent)
- **OWASP ZAP** (guarded live web/API scanner strictly limited to localhost or owner-approved staging hosts)

Requirement: **Node.js 20+**.

## Quick Commands

- Check scanner readiness:
  ```bash
  node src/cli.js check-tools
  ```
- Install missing scanners (always asks for explicit approval first):
  ```bash
  node src/cli.js setup
  ```
- Install AiSG as an Antigravity plugin in one step (asks approval first):
  ```bash
  node src/cli.js install-plugin
  ```
- Run a security audit on a project folder:
  ```bash
  node src/cli.js scan "/path/to/your-project"
  ```
- Run a guarded live scan against a locally running app or approved staging host (`localhost`, `127.0.0.1`, or `.aisg-live.json` with `--confirm-staging`):
  ```bash
  node src/cli.js scan-live "http://127.0.0.1:3000" --target "/path/to/your-project" --mode quick
  ```
- Preview a human-readable remediation plan with 3 permission modes (`strict`, default `balanced`, or `auto`) before touching any sensitive code:
  ```bash
  node src/cli.js fix-plan "/path/to/your-project" --fix-mode balanced
  ```
- Re-scan and run anti-regression verification after fixes are applied:
  ```bash
  node src/cli.js verify-fix "/path/to/your-project"
  ```
- View audit history and progress over time:
  ```bash
  node src/cli.js history "/path/to/your-project"
  ```
- Copy the GitHub Actions security gate workflow into a repository (asks approval first):
  ```bash
  node src/cli.js init-ci "/path/to/your-project"
  ```
- Re-evaluate the release gate (`PASSED` or `BLOCKED`) against time-bound exceptions:
  ```bash
  node src/cli.js gate "/path/to/your-project" --findings "/path/to/findings.json"
  ```

## Built-in MCP Server (For Antigravity & MCP Clients)

AiSG ships a zero-dependency stdio MCP server (`src/mcp/server.js`) registered via `mcp_config.json` exposing eight tools: `aisg_check_tools`, `aisg_scan`, `aisg_scan_live`, `aisg_check_gate`, `aisg_read_report`, `aisg_fix_plan`, `aisg_verify_fix`, and `aisg_history`.

## GitHub Actions Pull Request Gate

Copy [templates/github-actions/aisg-gate.yml](templates/github-actions/aisg-gate.yml) (or run `node src/cli.js init-ci "<project>"`) to automatically fail Pull Requests whenever open Critical or High findings lack an active time-bound exception. The workflow uses pinned open-source scanner versions (`Opengrep v2.1.0`, `Gitleaks v8.30.1`, `Trivy v0.76.2`) verified with SHA-256 checksums, and works either with a bundled `.aisg/` folder or by checking out the pinned `McFlurry76/ai-security-gate` release automatically.

## Where Reports Are Stored

Reports (`findings.json`, 4-block `REPORT.md`, and `history.json`) are stored outside your project tree under `~/.aisg/reports/<project-name>/` so sensitive audit outputs never pollute target repos or leak into Git.

## Temporary Exceptions & License

- To temporarily waive an urgent finding with an expiration date, copy [templates/exceptions/.aisg-exceptions.example.json](templates/exceptions/.aisg-exceptions.example.json) to `.aisg-exceptions.json` in your project root. Expired waivers automatically revoke themselves and re-block the gate.
- AiSG is open source under the MIT License ([LICENSE](LICENSE)).
