"""Pre-lockout financial forensics & SHA-256 chain-of-custody analysis for Roshi's Bank & Chase Forensics Suite."""

from __future__ import annotations

import datetime as dt
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from .vault import ChaseVault, now_iso, sha256_file


def _month_range(start_iso: str, end_iso: str) -> list[str]:
    if not start_iso or not end_iso or len(start_iso) < 7 or len(end_iso) < 7:
        return []
    try:
        sy, sm = int(start_iso[:4]), int(start_iso[5:7])
        ey, em = int(end_iso[:4]), int(end_iso[5:7])
    except ValueError:
        return []
    if (sy, sm) > (ey, em):
        return []
    months: list[str] = []
    y, m = sy, sm
    while (y, m) <= (ey, em) and len(months) < 240:
        months.append(f"{y:04d}-{m:02d}")
        m += 1
        if m > 12:
            m = 1
            y += 1
    return months


def verify_vault_integrity(vault: ChaseVault, *, check_disk_files: bool = True) -> dict[str, Any]:
    """Verify SHA-256 digests and presence of all policy-allowed archived documents in the vault."""
    docs_res = vault.list_documents(limit=5000)
    docs = docs_res.get("documents", [])
    verified = 0
    missing: list[dict[str, Any]] = []
    mismatched: list[dict[str, Any]] = []
    unreadable: list[dict[str, Any]] = []

    for doc in docs:
        local_path = Path(str(doc.get("local_path") or ""))
        expected_sha = str(doc.get("sha256") or "")
        if not local_path.is_file():
            missing.append(
                {
                    "doc_uid": doc.get("doc_uid"),
                    "doc_type": doc.get("doc_type"),
                    "title": doc.get("title"),
                    "expected_sha256": expected_sha,
                    "local_path": str(local_path),
                }
            )
            continue
        if check_disk_files and expected_sha:
            try:
                actual_sha = sha256_file(local_path)
            except Exception as exc:
                unreadable.append({"doc_uid": doc.get("doc_uid"), "error": str(exc)})
                continue
            if actual_sha != expected_sha:
                mismatched.append(
                    {
                        "doc_uid": doc.get("doc_uid"),
                        "doc_type": doc.get("doc_type"),
                        "title": doc.get("title"),
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                    }
                )
                continue
        verified += 1

    return {
        "checked_at": now_iso(),
        "total_documents": len(docs),
        "verified_count": verified,
        "missing_files": missing,
        "mismatched_hashes": mismatched,
        "unreadable_files": unreadable,
        "chain_valid": len(missing) == 0 and len(mismatched) == 0 and len(unreadable) == 0,
    }


def analyze_financial_forensics(
    vault: ChaseVault,
    *,
    profile_label: str = "",
    account_key: str = "",
    start_date: str = "",
    end_date: str = "",
    large_tx_threshold: float = 500.0,
) -> dict[str, Any]:
    """Run read-only forensic analysis across vaulted multi-bank ledgers, Zelle, checks, and statements."""
    threshold = max(1.0, float(large_tx_threshold))
    accounts = vault.list_accounts(profile_label=profile_label)
    if account_key:
        accounts = [a for a in accounts if a.get("account_key") == account_key]

    tx_res = vault.search_transactions(
        profile_label=profile_label,
        account_key=account_key,
        start_date=start_date,
        end_date=end_date,
        limit=5000,
    )
    txs = tx_res.get("transactions", [])

    zelle_res = vault.list_zelle_activity(
        profile_label=profile_label,
        account_key=account_key,
        start_date=start_date,
        end_date=end_date,
        limit=5000,
    )
    zelles = zelle_res.get("zelle_activity", [])

    docs_res = vault.list_documents(
        profile_label=profile_label,
        account_key=account_key,
        start_date=start_date,
        end_date=end_date,
        limit=5000,
    )
    docs = docs_res.get("documents", [])

    # Sort transactions ascending per account to spot running-balance drops cleanly
    by_account: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for tx in txs:
        by_account[str(tx.get("account_key") or "unknown")].append(tx)

    rapid_drains: list[dict[str, Any]] = []
    daily_outflows: dict[tuple[str, str], float] = defaultdict(float)

    for acct_k, acct_txs in by_account.items():
        ordered = sorted(acct_txs, key=lambda r: (str(r.get("posting_date") or ""), str(r.get("tx_uid") or "")))
        prev_bal: float | None = None
        for tx in ordered:
            amt = float(tx.get("amount") or 0.0)
            pdate = str(tx.get("posting_date") or "")
            tx_type = str(tx.get("tx_type") or "")
            bal = tx.get("running_balance")
            bal_f = float(bal) if bal is not None else None
            reasons: list[str] = []

            if amt < 0:
                abs_amt = abs(amt)
                if pdate:
                    daily_outflows[(acct_k, pdate)] += abs_amt
                if abs_amt >= threshold:
                    reasons.append(f"large_outflow>=${threshold:,.0f}")
                if tx_type in ("wire", "atm", "zelle") and abs_amt >= max(100.0, threshold * 0.4):
                    reasons.append(f"high_velocity_{tx_type}")
                if prev_bal is not None and prev_bal > 0 and (abs_amt / prev_bal) >= 0.35 and abs_amt >= 200.0:
                    pct = round((abs_amt / prev_bal) * 100.0, 1)
                    reasons.append(f"balance_drop_{pct}pct")

            if reasons:
                rapid_drains.append(
                    {
                        "tx_uid": tx.get("tx_uid"),
                        "account_key": acct_k,
                        "posting_date": pdate,
                        "amount": amt,
                        "tx_type": tx_type,
                        "description": tx.get("description"),
                        "counterparty": tx.get("counterparty") or tx.get("clean_merchant") or "",
                        "running_balance": bal_f,
                        "source_file_sha256": tx.get("source_file_sha256") or "",
                        "reasons": reasons,
                    }
                )
            if bal_f is not None:
                prev_bal = bal_f

    burst_days = [
        {"account_key": k[0], "date": k[1], "total_outflow_usd": round(val, 2)}
        for k, val in daily_outflows.items()
        if val >= threshold
    ]
    burst_days.sort(key=lambda item: item["total_outflow_usd"], reverse=True)
    rapid_drains.sort(key=lambda item: abs(float(item["amount"])), reverse=True)

    # Check image preservation coverage
    archived_checks: set[str] = set()
    archived_statement_months: dict[str, set[str]] = defaultdict(set)
    for doc in docs:
        dtype = str(doc.get("doc_type") or "")
        cnum = str(doc.get("check_number") or "").strip()
        if dtype in ("check_front", "check_back", "check_bundle") and cnum:
            archived_checks.add(cnum)
        if dtype == "statement_pdf":
            acct_k = str(doc.get("account_key") or "")
            for df in (doc.get("period_end"), doc.get("period_start"), doc.get("doc_date")):
                ds = str(df or "")
                if len(ds) >= 7 and ds[:4].isdigit():
                    archived_statement_months[acct_k].add(ds[:7])
                    break

    missing_check_images: list[dict[str, Any]] = []
    seen_missing_checks: set[tuple[str, str]] = set()
    for tx in txs:
        cnum = str(tx.get("check_number") or "").strip()
        if cnum and cnum not in archived_checks:
            key = (str(tx.get("account_key") or ""), cnum)
            if key not in seen_missing_checks:
                seen_missing_checks.add(key)
                missing_check_images.append(
                    {
                        "account_key": tx.get("account_key"),
                        "check_number": cnum,
                        "posting_date": tx.get("posting_date"),
                        "amount": tx.get("amount"),
                        "tx_uid": tx.get("tx_uid"),
                        "description": tx.get("description"),
                    }
                )

    # Statement continuity gaps across months with ledger transactions
    statement_gaps: list[dict[str, Any]] = []
    for acct_k, acct_txs in by_account.items():
        dates = sorted(str(t.get("posting_date") or "") for t in acct_txs if len(str(t.get("posting_date") or "")) >= 7)
        if not dates:
            continue
        expected_months = _month_range(dates[0], dates[-1])
        have_months = archived_statement_months.get(acct_k, set())
        missing_months = [m for m in expected_months if m not in have_months]
        if missing_months:
            statement_gaps.append(
                {
                    "account_key": acct_k,
                    "ledger_start": dates[0],
                    "ledger_end": dates[-1],
                    "missing_statement_months": missing_months,
                    "missing_count": len(missing_months),
                }
            )

    # Top outflow counterparties (Zelle + transfers + wires)
    outflow_by_cp: dict[str, dict[str, Any]] = {}
    for tx in txs:
        amt = float(tx.get("amount") or 0.0)
        if amt >= 0:
            continue
        cp = str(tx.get("counterparty") or tx.get("clean_merchant") or tx.get("description") or "Unknown").strip()
        bucket = outflow_by_cp.setdefault(
            cp,
            {"counterparty": cp, "count": 0, "total_outflow_usd": 0.0, "tx_types": set(), "round_dollar_count": 0},
        )
        abs_amt = abs(amt)
        bucket["count"] += 1
        bucket["total_outflow_usd"] += abs_amt
        bucket["tx_types"].add(str(tx.get("tx_type") or "other"))
        if abs_amt >= 100.0 and abs(abs_amt - round(abs_amt)) < 0.005:
            bucket["round_dollar_count"] += 1

    top_outflows = sorted(
        [
            {
                "counterparty": v["counterparty"],
                "count": v["count"],
                "total_outflow_usd": round(v["total_outflow_usd"], 2),
                "tx_types": sorted(v["tx_types"]),
                "round_dollar_count": v["round_dollar_count"],
            }
            for v in outflow_by_cp.values()
        ],
        key=lambda item: item["total_outflow_usd"],
        reverse=True,
    )[:25]

    integrity = verify_vault_integrity(vault, check_disk_files=True)
    checks_in_ledger = len({str(t.get("check_number") or "").strip() for t in txs if str(t.get("check_number") or "").strip()})

    checklist = [
        {
            "id": "accounts_and_ledgers",
            "label": "Multi-bank CSV/OFX or live ledger snapshots archived",
            "ok": len(txs) > 0,
            "detail": f"{len(txs)} transactions across {len(accounts)} account(s)",
        },
        {
            "id": "check_images_preserved",
            "label": "Cleared check images archived for all check transactions",
            "ok": checks_in_ledger == 0 or len(missing_check_images) == 0,
            "detail": f"{checks_in_ledger - len(missing_check_images)}/{checks_in_ledger} check number(s) have check image files"
            if checks_in_ledger
            else "No check numbers in current filter",
        },
        {
            "id": "monthly_statements_complete",
            "label": "Monthly official PDF statements cover active ledger months",
            "ok": len(statement_gaps) == 0 and len(txs) > 0,
            "detail": f"{sum(g['missing_count'] for g in statement_gaps)} missing statement month(s) detected"
            if statement_gaps
            else "All active ledger months covered (or no missing ranges)",
        },
        {
            "id": "sha256_custody_valid",
            "label": "SHA-256 chain of custody verified on disk",
            "ok": bool(integrity["chain_valid"]),
            "detail": f"{integrity['verified_count']}/{integrity['total_documents']} documents SHA-256 verified",
        },
    ]

    return {
        "generated_at": now_iso(),
        "scope": {
            "profile_label": profile_label,
            "account_key": account_key,
            "start_date": start_date,
            "end_date": end_date,
            "large_tx_threshold_usd": threshold,
        },
        "summary": {
            "accounts_count": len(accounts),
            "transactions_count": len(txs),
            "zelle_count": len(zelles),
            "documents_count": len(docs),
            "rapid_drain_flags": len(rapid_drains),
            "burst_days_count": len(burst_days),
            "missing_check_images_count": len(missing_check_images),
            "statement_gap_months_total": sum(g["missing_count"] for g in statement_gaps),
            "chain_valid": integrity["chain_valid"],
        },
        "rapid_drains": rapid_drains[:100],
        "burst_days": burst_days[:50],
        "missing_check_images": missing_check_images,
        "statement_gaps": statement_gaps,
        "top_outflow_counterparties": top_outflows,
        "integrity": integrity,
        "pre_lockout_checklist": checklist,
    }


def export_forensic_dossier(
    vault: ChaseVault,
    *,
    scope_label: str = "forensic_dossier",
    profile_label: str = "",
    account_key: str = "",
    start_date: str = "",
    end_date: str = "",
    large_tx_threshold: float = 500.0,
    include_documents: bool = True,
    output_dir: str | None = None,
) -> dict[str, Any]:
    """Export an archival bundle plus a SHA-256-sealed forensic report & findings dossier."""
    bundle = vault.export_archive_bundle(
        scope_label=scope_label,
        profile_label=profile_label,
        start_date=start_date,
        end_date=end_date,
        account_key=account_key,
        include_documents=include_documents,
        output_dir=output_dir,
    )
    findings = analyze_financial_forensics(
        vault,
        profile_label=profile_label,
        account_key=account_key,
        start_date=start_date,
        end_date=end_date,
        large_tx_threshold=large_tx_threshold,
    )

    bundle_dir = Path(bundle["bundle_dir"])
    findings_json_path = bundle_dir / "FORENSIC_FINDINGS.json"
    findings_json_path.write_text(json.dumps(findings, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    s = findings["summary"]
    md = [
        f"# Financial & Bank Account Forensic Dossier - {scope_label}",
        "",
        f"- **Generated (UTC)**: `{findings['generated_at']}`",
        f"- **Read-Only Vault Integrity**: `{'VALID' if s['chain_valid'] else 'ISSUES FOUND'}` ({findings['integrity']['verified_count']}/{findings['integrity']['total_documents']} docs verified)",
        f"- **Accounts Covered**: `{s['accounts_count']}` | **Transactions**: `{s['transactions_count']}` | **Zelle**: `{s['zelle_count']}`",
        f"- **Rapid Drain / High-Velocity Events**: `{s['rapid_drain_flags']}` (threshold >= `${findings['scope']['large_tx_threshold_usd']:,.2f}`)",
        f"- **Checks Missing Archived Images**: `{s['missing_check_images_count']}`",
        f"- **Missing PDF Statement Months**: `{s['statement_gap_months_total']}`",
        "",
        "## Pre-Lockout Preservation Checklist",
        "",
    ]
    for item in findings["pre_lockout_checklist"]:
        mark = "[OK]" if item["ok"] else "[ACTION NEEDED]"
        md.append(f"- **{mark}** {item['label']}: {item['detail']}")

    if findings["rapid_drains"]:
        md.extend(
            [
                "",
                "## Flagged Rapid Drains & Large Outflows",
                "",
                "| Date | Account | Type | Amount | Counterparty / Description | Flags | Source SHA-256 |",
                "|---|---|---|---:|---|---|---|",
            ]
        )
        for rd in findings["rapid_drains"][:100]:
            flags = ", ".join(rd["reasons"])
            desc = str(rd.get("counterparty") or rd.get("description") or "").replace("|", "/")[:60]
            sha_short = (rd.get("source_file_sha256") or "")[:12] or "-"
            md.append(
                f"| {rd['posting_date']} | `{rd['account_key']}` | {rd['tx_type']} | ${abs(rd['amount']):,.2f} | {desc} | `{flags}` | `{sha_short}` |"
            )

    if findings["missing_check_images"]:
        md.extend(
            [
                "",
                "## Check Transactions Missing Archived Check Images",
                "",
                "| Date | Account | Check # | Amount | Description |",
                "|---|---|---|---:|---|",
            ]
        )
        for mc in findings["missing_check_images"]:
            desc = str(mc.get("description") or "").replace("|", "/")[:60]
            md.append(
                f"| {mc['posting_date']} | `{mc['account_key']}` | `{mc['check_number']}` | ${abs(float(mc['amount'] or 0)):,.2f} | {desc} |"
            )

    report_path = bundle_dir / "FORENSIC_REPORT.md"
    report_path.write_text("\n".join(md) + "\n", encoding="utf-8")

    # Reseal MANIFEST_SHA256.json so the new forensic files are covered by SHA-256 custody
    manifest_files: list[dict[str, Any]] = []
    for p in sorted(bundle_dir.rglob("*")):
        if p.is_file() and p.name != "MANIFEST_SHA256.json":
            manifest_files.append(
                {
                    "relative_path": str(p.relative_to(bundle_dir)).replace("\\", "/"),
                    "byte_size": p.stat().st_size,
                    "sha256": sha256_file(p),
                }
            )
    manifest_path = Path(bundle["manifest_path"])
    existing_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    existing_manifest["generated_at"] = now_iso()
    existing_manifest["forensic_summary"] = s
    existing_manifest["files"] = manifest_files
    manifest_path.write_text(json.dumps(existing_manifest, indent=2) + "\n", encoding="utf-8")

    return {
        **bundle,
        "forensic_report_path": str(report_path),
        "forensic_findings_path": str(findings_json_path),
        "forensic_summary": s,
    }
