<!-- mcp-name: io.github.RIAEvangelist/roshi-chase-mcp -->

<p align="center">
  <a href="https://riaevangelist.github.io/roshi-chase-mcp/">
    <img src="assets/roshi-chase-mcp-header.png" alt="Roshi's Chase Bank MCP" width="100%" />
  </a>
</p>

<h1 align="center">Roshi's Chase Bank MCP</h1>

<p align="center">
  <strong>100% Local, Strictly Read-Only Chase Bank Archive · Zelle Activity &amp; Receipts · Official PDF Statements · Cleared Check Images · SQLite FTS5 Vault · SHA-256 Export Bundles</strong>
</p>

<p align="center">
  <a href="https://riaevangelist.github.io/roshi-chase-mcp/">Documentation Site</a> ·
  <a href="https://riaevangelist.github.io/roshi-chase-mcp/capabilities.html">Capabilities</a> ·
  <a href="https://riaevangelist.github.io/roshi-chase-mcp/setup.html">Setup &amp; CLI</a> ·
  <a href="https://riaevangelist.github.io/roshi-chase-mcp/security.html">Read-Only Security</a> ·
  <a href="https://github.com/RIAEvangelist/roshi-chase-mcp">GitHub Repository</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.1.3-d4a853?style=flat-square" alt="Version 0.1.3" />
  <img src="https://img.shields.io/badge/python-%3E%3D3.10-38bdf8?style=flat-square" alt="Python >= 3.10" />
  <img src="https://img.shields.io/badge/MCP-2.x%20stdio%20%7C%20HTTP-117aca?style=flat-square" alt="MCP 2.x" />
  <img src="https://img.shields.io/badge/AI%20Hosts-Hermes%20%7C%20Antigravity%20%7C%20Claude%20%7C%20Codex%20%7C%20VS%20Code-0d1728?style=flat-square" alt="Multi-AI Hosts" />
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-34d399?style=flat-square" alt="Platforms" />
  <img src="https://img.shields.io/badge/license-MIT-d4a853?style=flat-square" alt="MIT License" />
</p>

<p align="center">
  <strong>Available On:</strong>
  <a href="https://pypi.org/project/roshi-chase-mcp/">PyPI</a> ·
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.RIAEvangelist/roshi-chase-mcp">Official MCP Registry</a> ·
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-chase-mcp"><strong>Glama Directory</strong></a>
</p>

<p align="center">
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-chase-mcp">
    <img width="380" height="200" src="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-chase-mcp/badge" alt="Roshi's Chase Bank MCP on Glama" />
  </a>
</p>

> **Local-First Notice:** `roshi-chase-mcp` is designed to be **installed and run 100% locally on your own machine, device, or private server** — never a cloud SaaS. Your Chase statements, Zelle records, cleared check images, SQLite FTS5 vault, and session state stay strictly on hardware you control (`local_only` by default; optional authenticated Intranet/LAN hosting is opt-in only).

---

## Why Roshi's Chase Bank MCP?

Export **all-time** or **specific date-range** Chase Bank information into a fast, local, cryptographic chain-of-custody vault searchable by **Hermes**, **OpenClaw**, **Antigravity**, **Claude Code**, **Codex**, **VS Code**, **goose**, **Cline**, or plain CLI scripts:

- **Live Chrome Profile CDP Connector (`secure.chase.com`)** — attaches read-only to your already-signed-in Google Chrome session (zero external API signups, zero password scraping, zero 2FA bypass) to capture accounts, balances, transactions, **Zelle activity & confirmation numbers**, **official monthly PDF statements**, **cleared check images**, and **tax forms (`1099-INT`, `1098`)**.
- **Offline Multi-Format Importer** — drop in Chase Checking/Savings CSVs, Chase Credit Card CSVs, Quicken `.qfx`/`.ofx` files, downloaded PDF statements, check scans, or Zelle PDFs (single file or recursive folder) with deterministic SHA-256 deduplication and automatic Zelle extraction.
- **Unified SQLite + FTS5 Search Vault** — search across every transaction description, counterparty, Zelle memo, confirmation number, check number, AND extracted PDF statement text in milliseconds.
- **All-Time & Date-Range SHA-256 Export Bundles** — generate self-contained local archive folders containing `SUMMARY.md`, `accounts.json`, `transactions.csv/json`, `zelle_activity.csv/json`, matching archived PDFs/checks/receipts, and `MANIFEST_SHA256.json`.
- **100% Read-Only by Design (v1)** — hard-blocks navigation to transfer, Bill Pay, wire, or Zelle send/request submission flows. Includes a CLI-lockable privacy policy (`roshi-chase-cli policy lock`) and default account number masking (`••••1234`).
- **Modular Connector Architecture** — ships with `live_chrome_cdp` + `offline_import` today, with clean pluggable connector slots ready for official Plaid OAuth and SimpleFIN Bridge in v2.

---

## Quick Install & Multi-AI Host Setup

### 1. Zero-Config MCP (`stdio` — Hermes, Antigravity, Claude Code, Codex, VS Code, Cline, goose)

```json
{
  "mcpServers": {
    "roshi-chase-mcp": {
      "command": "python",
      "args": ["/path/to/roshi-chase-mcp/bootstrap_mcp.py"]
    }
  }
}
```

### 2. Standalone CLI (Hermes / Shell / Automation)

```bash
pip install -e .

# Inspect health, vault & Live Chrome CDP readiness
roshi-chase-cli doctor

# Attach read-only to signed-in Chrome on Chase Online
roshi-chase-cli connect

# Sync all-time or a specific date range
roshi-chase-cli sync
roshi-chase-cli sync --start-date 2025-01-01 --end-date 2025-12-31

# Offline import a Chase CSV, QFX/OFX, PDF statement, or entire folder
roshi-chase-cli import ~/Downloads/ChaseExports

# Search transactions & Zelle activity locally
roshi-chase-cli search "Zelle" --start-date 2025-01-01
roshi-chase-cli zelle --counterparty "Jane Doe"

# Export a SHA-256 verified archive bundle
roshi-chase-cli export --label 2025_chase_all --start-date 2025-01-01 --end-date 2025-12-31

# Launch the Studio Dashboard at https://roshi.chase.local/
roshi-chase-cli hosting open-dashboard

# Lock privacy policy from CLI so no AI agent can weaken ignore lists or masking
roshi-chase-cli policy lock
```

---

## MCP Tools Reference

| Tool | Purpose |
|---|---|
| `chase_doctor` | Health check, OS storage paths, Chrome CDP readiness, vault stats, policy lock & ecosystem status |
| `connect_chase_browser_session` | Attach read-only to your signed-in Chrome profile (`secure.chase.com`); guides native login/2FA if needed |
| `sync_chase` | Read-only live Chrome sync for all-time or `start_date`..`end_date` (`accounts`, `transactions`, `zelle`, `statements`, `checks`, `tax_docs`) |
| `import_chase_files` | Offline import of Chase Checking/Card CSV, `.qfx`/`.ofx`, PDF statements, check images, or folders |
| `list_accounts` | List vaulted Chase accounts with masked account numbers and balances |
| `search_transactions` | Full-text FTS5 + structured search across transactions and PDF statement text |
| `list_zelle_activity` | Search & total Zelle sent/received/requested records by date, counterparty, memo, or confirmation # |
| `list_documents` / `get_document_details` | Browse & inspect archived PDF statements, check images, Zelle receipts & tax docs with SHA-256 hashes |
| `summarize_cashflow` | Inflow, outflow, net cashflow & Zelle rollups grouped by `month`, `category`, `counterparty`, or `tx_type` |
| `export_chase_archive` | Build a self-contained SHA-256 archive bundle (`SUMMARY.md`, CSV/JSON, matching docs, `MANIFEST_SHA256.json`) |
| `manage_policy` | Inspect or update ignore/masking policy (blocked if locked via CLI) |
| `manage_hosting` | Local-Only (`127.0.0.1`) / Authenticated Intranet (LAN) hosting controls |
| `open_dashboard` | Launch `https://roshi.chase.local/` as a native chromeless desktop app / PWA |

---

## Storage & Roshi Ecosystem Integration

All user state, SQLite FTS5 databases, archived PDFs, cleared checks, and export bundles live strictly outside source repositories under the unified OS-native TWiN/Roshi storage root (overridable via `TWIN_ROSHI_HOME` or `ROSHI_CHASE_HOME`):

- **Windows**: `%LOCALAPPDATA%\TWiN\Roshi-MCP\chase\`
- **macOS**: `~/Library/Application Support/TWiN/Roshi-MCP/chase/`
- **Linux**: `${XDG_DATA_HOME:-~/.local/share}/TWiN/Roshi-MCP/chase/`

Registers automatically on-demand (`auto_start=False`) with `roshi-server-manager-mcp` at **https://roshi.chase.local/** and integrates cleanly with `roshi-environment-mcp`, `roshi-model-manager-mcp`, `roshi-agent-board-mcp`, and `roshi-speech-mcp`.

---

## Accessibility & Internationalization (WAI-ARIA 1.2 + 10 Locales)

The documentation site and local status/intranet UI ([`site/app.js`](site/app.js), [`chase_mcp/dashboard.py`](chase_mcp/dashboard.py), [`chase_mcp/hosting.py`](chase_mcp/hosting.py), [`chase_mcp/lan_share.py`](chase_mcp/lan_share.py)) provide accessible, localized interfaces:

- **WAI-ARIA 1.2 & Keyboard Ergonomics:** Semantic landmarks, skip-to-content navigation, accessible labels/status announcements, responsive mobile layouts, and keyboard focus management.
- **10 Languages with RTL Support (`Intl.Locale`):** Browser auto-detection and switcher support for `en`, `es`, `zh-Hans`, `hi`, `ar` (RTL `dir="rtl"`), `pt`, `fr`, `ja`, `ko`, `de`.

---

## The Wizard Nexus & Roshi Ecosystem

**Roshi's Chase Bank MCP** (`v0.1.3`) is built by **RIAEvangelist (Roshi)** as part of **The Wizard Nexus (TWiN)** strictly read-only local-first financial forensics and litigation transparency ecosystem:

- **The Wizard Nexus:** [https://thewizardnexus.com/](https://thewizardnexus.com/) | **Technology & Architecture:** [https://thewizardnexus.com/technology.html](https://thewizardnexus.com/technology.html)
- **Roshi MCP Environment & Storefront:** [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/)
- **Companion TWiN Platforms:** **Redress** ([https://redress.thewizardnexus.com/](https://redress.thewizardnexus.com/)) | **Sentinel** ([https://sentinel.thewizardnexus.com/](https://sentinel.thewizardnexus.com/)) | **PreCrisis** ([https://precrisis.ai/](https://precrisis.ai/))
- **Documentation Site:** [https://riaevangelist.github.io/roshi-chase-mcp/](https://riaevangelist.github.io/roshi-chase-mcp/)

## License

MIT License. See [LICENSE](LICENSE). Commercial storefront and ecosystem information: [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/).
