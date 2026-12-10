---
name: roshi-chase-mcp
description: >-
  100% local, strictly read-only Chase Bank archive, Zelle activity & receipts, official PDF
  statements, cleared check images, offline CSV/QFX/PDF importer, SQLite FTS5 full-text search,
  cashflow analytics, and SHA-256 verified export bundles (`https://roshi.chase.local/`). Use when
  the user wants to connect Chase via live Chrome, sync all-time or date-range Chase activity,
  search Chase/Zelle transactions locally, import Chase CSV/QFX/PDF files, or export payment-proof
  archive bundles.
---

# Roshi's Chase Bank MCP (`roshi-chase-mcp`)

## Core Workflow

1. **Check Health & Vault Status**:
   - Call `chase_doctor()` to inspect local vault counts, Chrome live-CDP readiness, policy lock, and canonical studio URL (`https://roshi.chase.local/`).
2. **Pull Data from Chase Online (Live Chrome CDP — Read-Only)**:
   - Call `connect_chase_browser_session()` to attach read-only to your real signed-in Chrome window on `secure.chase.com`.
   - If `status == "needs_login"`, ask the user to sign in natively inside Google Chrome (completing any 2FA), then continue.
   - Call `sync_chase()` with empty `start_date`/`end_date` for **all-time** extraction, or pass ISO `YYYY-MM-DD` bounds for a specific date range. Scopes default to `["accounts", "transactions", "zelle", "statements", "checks", "tax_docs"]`.
3. **Offline Import (Zero Browser Needed)**:
   - Call `import_chase_files(path=...)` on any single file or directory of Chase Checking/Savings CSVs, Chase Credit Card CSVs, Quicken `.qfx`/`.ofx` files, official PDF statements, tax forms (`1099-INT`/`1098`), check front/back scans, or Zelle PDFs.
4. **Search, Analyze & Export Local Proof Bundles**:
   - `list_accounts()` — masked account overview and balances.
   - `search_transactions(...)` — FTS5 + structured search across transactions and PDF statement text.
   - `list_zelle_activity(...)` — dedicated Zelle sent/received/requested search with automatic totals and confirmation numbers.
   - `list_documents(...)` / `get_document_details(...)` — inspect archived PDFs, check images, and tax docs with SHA-256 digests.
   - `summarize_cashflow(...)` — monthly, category, counterparty, or transaction-type rollups.
   - `export_chase_archive(...)` — build a self-contained folder with `SUMMARY.md`, `transactions.csv/json`, `zelle_activity.csv/json`, matching documents, and `MANIFEST_SHA256.json`.
5. **Studio Dashboard & CLI**:
   - Call `open_dashboard()` to open `https://roshi.chase.local/` as a standalone native desktop app.
   - CLI (`roshi-chase-cli`) supports Hermes, scripts, and CLI-locking privacy policies (`roshi-chase-cli policy lock`).
