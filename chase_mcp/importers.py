"""Offline Chase Bank file importers (CSV, OFX/QFX, PDF statements, check images, Zelle receipts).

Supports:
- Chase Checking / Savings CSV exports (`Details,Posting Date,Description,Amount,Type,Balance,Check or Slip #`)
- Chase Credit Card CSV exports (`Transaction Date,Post Date,Description,Category,Type,Amount,Memo`)
- Chase Quicken Web Connect (`.qfx` / `.ofx`) SGML & XML statements
- Official Chase PDF monthly statements, tax forms (`1099-INT`, `1098`, etc.), and Zelle PDF receipts
  (optional text extraction via PyMuPDF `fitz` when installed, zero hard requirement)
- Cleared check front/back image archives (`.png`, `.jpg`, `.jpeg`, `.webp`, `.tif`, `.tiff`)
- Recursive folder drop-imports with deterministic SHA-256 deduplication and resource-safe streaming.
"""

from __future__ import annotations

import csv
import io
import re
from pathlib import Path
from typing import Any

from .vault import (
    ChaseVault,
    normalize_iso_date,
    parse_amount,
    sha256_bytes,
)

SUPPORTED_EXTENSIONS: set[str] = {
    ".csv",
    ".qfx",
    ".ofx",
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".tif",
    ".tiff",
}


def _extract_pdf_text(data: bytes) -> str:
    """Extract text from PDF bytes using PyMuPDF if available; otherwise return empty string."""
    try:
        import fitz  # type: ignore

        parts: list[str] = []
        with fitz.open(stream=data, filetype="pdf") as doc:
            for page in doc:
                txt = page.get_text("text") or ""
                if txt.strip():
                    parts.append(txt.strip())
        return "\n\n".join(parts)
    except Exception:
        pass
    try:
        from pypdf import PdfReader  # type: ignore

        reader = PdfReader(io.BytesIO(data))
        return "\n\n".join((p.extract_text() or "").strip() for p in reader.pages if (p.extract_text() or "").strip())
    except Exception:
        return ""


def _infer_account_from_filename(filename: str) -> tuple[str, str, str]:
    """Infer `(account_key, account_name, mask)` from Chase export filenames like `Chase1234_Activity_20260101.CSV`."""
    stem = Path(filename).stem
    m = re.search(r"chase[_\-\s]*(\d{4})", stem, re.IGNORECASE)
    if m:
        mask = m.group(1)
        acct_type = "credit_card" if "card" in stem.lower() or "sapphire" in stem.lower() or "freedom" in stem.lower() else "checking"
        return (f"chase_{acct_type}_{mask}", f"Chase ••••{mask}", mask)
    m2 = re.search(r"(\d{4})(?:_statement|_activity|_checking|_savings)?", stem, re.IGNORECASE)
    if m2:
        mask = m2.group(1)
        if not (1990 <= int(mask) <= 2099):
            return (f"chase_account_{mask}", f"Chase ••••{mask}", mask)
    return ("chase_imported_default", "Chase Imported Account", "")


def _infer_pdf_metadata(filename: str, text: str) -> dict[str, Any]:
    """Detect whether a PDF is a Chase statement, tax form, Zelle receipt, or notice."""
    low_name = filename.lower()
    low_text = (text or "").lower()
    combined = f"{low_name}\n{low_text[:4000]}"

    doc_type = "statement_pdf"
    tax_form_type = ""
    tax_year = ""
    doc_date = ""
    period_start = ""
    period_end = ""

    # Tax form detection
    tm = re.search(r"\b(1099-[a-z]+|1098(?:-t|-e)?|5498)\b", combined, re.IGNORECASE)
    if tm or "tax" in low_name:
        doc_type = "tax_doc"
        tax_form_type = tm.group(1).upper() if tm else "TAX"
        ym = re.search(r"\b(20\d{2})\b", combined)
        if ym:
            tax_year = ym.group(1)
            doc_date = f"{tax_year}-12-31"
    elif "zelle" in low_name or ("zelle" in low_text[:1500] and ("confirmation" in low_text[:2000] or "receipt" in low_text[:2000])):
        doc_type = "zelle_receipt"
    elif "check" in low_name and ("front" in low_name or "back" in low_name or "image" in low_name):
        doc_type = "check_bundle"
    elif "notice" in low_name or "letter" in low_name:
        doc_type = "notice"

    # Statement period extraction e.g. "January 01, 2026 through January 31, 2026"
    pm = re.search(
        r"([A-Za-z]+\s+\d{1,2},\s+20\d{2})\s+(?:through|to|-)\s+([A-Za-z]+\s+\d{1,2},\s+20\d{2})",
        text[:3000],
        re.IGNORECASE,
    )
    if pm:
        period_start = normalize_iso_date(pm.group(1))
        period_end = normalize_iso_date(pm.group(2))
        doc_date = doc_date or period_end

    # Filename date fallback: 20260131 or 2026-01-31
    if not doc_date:
        dm = re.search(r"(20\d{2})[-_]?(\d{2})[-_]?(\d{2})", low_name)
        if dm:
            doc_date = f"{dm.group(1)}-{dm.group(2)}-{dm.group(3)}"
        else:
            dm2 = re.search(r"(20\d{2})[-_](\d{2})", low_name)
            if dm2:
                doc_date = f"{dm2.group(1)}-{dm2.group(2)}-01"

    return {
        "doc_type": doc_type,
        "doc_date": doc_date,
        "period_start": period_start,
        "period_end": period_end,
        "tax_form_type": tax_form_type,
        "tax_year": tax_year,
    }


def import_chase_csv_bytes(
    vault: ChaseVault,
    data: bytes,
    *,
    filename: str = "chase_activity.csv",
    account_key: str = "",
    account_name: str = "",
    account_type: str = "",
    mask: str = "",
) -> dict[str, Any]:
    """Parse Chase Checking/Savings OR Credit Card CSV bytes and ingest into the vault."""
    file_sha = sha256_bytes(data)
    text = data.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    headers = [h.strip() for h in (reader.fieldnames or []) if h]
    header_set = {h.lower() for h in headers}

    inferred_key, inferred_name, inferred_mask = _infer_account_from_filename(filename)
    is_credit_card = "transaction date" in header_set and "post date" in header_set
    acct_type = account_type or ("credit_card" if is_credit_card else "checking")
    acct_mask = mask or inferred_mask
    acct_key = account_key or inferred_key
    acct_name = account_name or inferred_name

    vault.upsert_account(
        account_key=acct_key,
        account_name=acct_name,
        account_type=acct_type,
        mask=acct_mask,
        source="csv_import",
    )

    added = 0
    updated = 0
    latest_balance: float | None = None
    latest_date = ""

    for raw_row in reader:
        # Normalize keys stripping whitespace
        row = {str(k).strip().lower(): (v.strip() if isinstance(v, str) else "") for k, v in raw_row.items() if k}
        if not any(row.values()):
            continue
        if is_credit_card:
            post_date = normalize_iso_date(row.get("post date") or row.get("transaction date"))
            tx_date = normalize_iso_date(row.get("transaction date") or post_date)
            desc = row.get("description") or ""
            amount = parse_amount(row.get("amount"))
            raw_type = row.get("type") or "credit_card"
            category = row.get("category") or ""
            memo = row.get("memo") or ""
            check_no = ""
            bal = None
        else:
            post_date = normalize_iso_date(row.get("posting date") or row.get("date"))
            tx_date = post_date
            desc = row.get("description") or ""
            amount = parse_amount(row.get("amount"))
            raw_type = row.get("type") or row.get("details") or ""
            category = row.get("category") or ""
            memo = row.get("memo") or ""
            check_no = row.get("check or slip #") or row.get("check number") or ""
            bal_raw = row.get("balance") or ""
            bal = parse_amount(bal_raw) if bal_raw else None
            if bal is not None and post_date >= latest_date:
                latest_date = post_date
                latest_balance = bal

        if not post_date and not desc:
            continue

        _, is_new = vault.upsert_transaction(
            account_key=acct_key,
            posting_date=post_date,
            transaction_date=tx_date,
            amount=amount,
            description=desc,
            raw_type=raw_type,
            category=category,
            memo=memo,
            check_number=check_no,
            running_balance=bal,
            source="csv_import",
            source_file_sha256=file_sha,
            raw=row,
        )
        if is_new:
            added += 1
        else:
            updated += 1

    if latest_balance is not None:
        vault.upsert_account(
            account_key=acct_key,
            account_name=acct_name,
            account_type=acct_type,
            mask=acct_mask,
            current_balance=latest_balance,
            source="csv_import",
        )

    doc_meta, _ = vault.archive_document_bytes(
        data=data,
        filename=filename,
        doc_type="csv_export",
        title=f"Chase CSV Export — {filename}",
        account_key=acct_key,
        doc_date=latest_date,
        mime_type="text/csv",
        source="csv_import",
    )
    return {
        "format": "chase_credit_csv" if is_credit_card else "chase_bank_csv",
        "account_key": acct_key,
        "transactions_added": added,
        "transactions_updated": updated,
        "archived_document": doc_meta,
    }


def _ofx_tag(block: str, tag: str) -> str:
    m = re.search(rf"<{tag}>([^<\r\n]+)", block, re.IGNORECASE)
    return m.group(1).strip() if m else ""


def import_chase_ofx_bytes(
    vault: ChaseVault,
    data: bytes,
    *,
    filename: str = "chase_statement.qfx",
    account_key: str = "",
    account_name: str = "",
) -> dict[str, Any]:
    """Parse Chase `.qfx` / `.ofx` Quicken Web Connect files with stdlib only."""
    file_sha = sha256_bytes(data)
    text = data.decode("utf-8", errors="replace")

    acct_id = _ofx_tag(text, "ACCTID")
    acct_type_raw = _ofx_tag(text, "ACCTTYPE").lower()
    if "<CREDITCARDMSGSRSV1" in text.upper() or "<CCSTMTRS" in text.upper():
        acct_type = "credit_card"
    elif "sav" in acct_type_raw:
        acct_type = "savings"
    else:
        acct_type = "checking"

    mask = "".join(ch for ch in acct_id if ch.isdigit())[-4:]
    inferred_key, inferred_name, inferred_mask = _infer_account_from_filename(filename)
    final_mask = mask or inferred_mask
    final_key = account_key or (f"chase_{acct_type}_{final_mask}" if final_mask else inferred_key)
    final_name = account_name or (f"Chase {acct_type.replace('_', ' ').title()} ••••{final_mask}" if final_mask else inferred_name)

    ledger_bal_raw = _ofx_tag(text, "BALAMT")
    ledger_bal = parse_amount(ledger_bal_raw) if ledger_bal_raw else None

    vault.upsert_account(
        account_key=final_key,
        account_name=final_name,
        account_type=acct_type,
        mask=final_mask,
        current_balance=ledger_bal,
        source="ofx_import",
    )

    blocks = re.findall(r"<STMTTRN>(.*?)</STMTTRN>", text, re.IGNORECASE | re.DOTALL)
    if not blocks:
        # SGML-style OFX without closing </STMTTRN>
        parts = re.split(r"<STMTTRN>", text, flags=re.IGNORECASE)[1:]
        blocks = [re.split(r"</BANKTRANLIST>|</STMTTRN>", p, maxsplit=1, flags=re.IGNORECASE)[0] for p in parts]

    added = 0
    updated = 0
    latest_date = ""
    for blk in blocks:
        dt_posted = normalize_iso_date(_ofx_tag(blk, "DTPOSTED")[:8])
        amt = parse_amount(_ofx_tag(blk, "TRNAMT"))
        fitid = _ofx_tag(blk, "FITID")
        name = _ofx_tag(blk, "NAME")
        memo = _ofx_tag(blk, "MEMO")
        chk = _ofx_tag(blk, "CHECKNUM")
        trntype = _ofx_tag(blk, "TRNTYPE")
        desc = " — ".join(p for p in (name, memo) if p) or trntype or "Chase Transaction"
        if dt_posted > latest_date:
            latest_date = dt_posted
        _, is_new = vault.upsert_transaction(
            account_key=final_key,
            posting_date=dt_posted,
            amount=amt,
            description=desc,
            raw_type=trntype,
            memo=memo,
            check_number=chk,
            reference_id=fitid,
            source="ofx_import",
            source_file_sha256=file_sha,
            raw={"fitid": fitid, "name": name, "memo": memo, "trntype": trntype},
        )
        if is_new:
            added += 1
        else:
            updated += 1

    doc_meta, _ = vault.archive_document_bytes(
        data=data,
        filename=filename,
        doc_type="ofx_export",
        title=f"Chase OFX/QFX Export — {filename}",
        account_key=final_key,
        doc_date=latest_date,
        mime_type="application/x-ofx",
        source="ofx_import",
    )
    return {
        "format": "ofx_qfx",
        "account_key": final_key,
        "transactions_added": added,
        "transactions_updated": updated,
        "archived_document": doc_meta,
    }


def import_path(
    vault: ChaseVault,
    target_path: Path | str,
    *,
    account_key: str = "",
    account_name: str = "",
    doc_type_override: str = "",
    recursive: bool = True,
) -> dict[str, Any]:
    """Import a single Chase file or an entire folder of CSV, QFX/OFX, PDF statements, check images, and Zelle receipts."""
    root = Path(target_path).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Import path not found: {root}")

    if root.is_file():
        files = [root]
    else:
        iterator = root.rglob("*") if recursive else root.glob("*")
        files = sorted(p for p in iterator if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS)

    run_id = vault.start_sync_run(connector="offline_import", scope_label=root.name)
    total_added = 0
    total_updated = 0
    total_docs = 0
    imported_files: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    for fpath in files:
        ext = fpath.suffix.lower()
        try:
            raw_bytes = fpath.read_bytes()
            if ext == ".csv":
                res = import_chase_csv_bytes(
                    vault,
                    raw_bytes,
                    filename=fpath.name,
                    account_key=account_key,
                    account_name=account_name,
                )
                total_added += res["transactions_added"]
                total_updated += res["transactions_updated"]
                total_docs += 1
                imported_files.append({"file": str(fpath), **res})
            elif ext in (".qfx", ".ofx"):
                res = import_chase_ofx_bytes(
                    vault,
                    raw_bytes,
                    filename=fpath.name,
                    account_key=account_key,
                    account_name=account_name,
                )
                total_added += res["transactions_added"]
                total_updated += res["transactions_updated"]
                total_docs += 1
                imported_files.append({"file": str(fpath), **res})
            elif ext == ".pdf":
                extracted = _extract_pdf_text(raw_bytes)
                inferred_key, inferred_name, inferred_mask = _infer_account_from_filename(fpath.name)
                acct_k = account_key or inferred_key
                meta = _infer_pdf_metadata(fpath.name, extracted)
                dtype = doc_type_override or meta["doc_type"]
                if acct_k and inferred_mask:
                    vault.upsert_account(
                        account_key=acct_k,
                        account_name=account_name or inferred_name,
                        mask=inferred_mask,
                        source="pdf_import",
                    )
                doc_meta, _ = vault.archive_document_bytes(
                    data=raw_bytes,
                    filename=fpath.name,
                    doc_type=dtype,
                    title=fpath.stem.replace("_", " "),
                    account_key=acct_k,
                    doc_date=meta["doc_date"],
                    period_start=meta["period_start"],
                    period_end=meta["period_end"],
                    tax_form_type=meta["tax_form_type"],
                    tax_year=meta["tax_year"],
                    mime_type="application/pdf",
                    extracted_text=extracted,
                    source="pdf_import",
                )
                total_docs += 1
                imported_files.append({"file": str(fpath), "format": "pdf", "archived_document": doc_meta})
            else:
                # Image file (check front/back or Zelle screenshot)
                low = fpath.name.lower()
                dtype = doc_type_override
                if not dtype:
                    if "back" in low and "check" in low:
                        dtype = "check_back"
                    elif "check" in low:
                        dtype = "check_front"
                    elif "zelle" in low:
                        dtype = "zelle_receipt"
                    else:
                        dtype = "other"
                chk_m = re.search(r"check[_\-\s#]*(\d{2,10})", low)
                inferred_key, _, _ = _infer_account_from_filename(fpath.name)
                doc_meta, _ = vault.archive_document_bytes(
                    data=raw_bytes,
                    filename=fpath.name,
                    doc_type=dtype,
                    title=fpath.stem.replace("_", " "),
                    account_key=account_key or inferred_key,
                    check_number=chk_m.group(1) if chk_m else "",
                    source="image_import",
                )
                total_docs += 1
                imported_files.append({"file": str(fpath), "format": "image", "archived_document": doc_meta})
        except Exception as exc:
            errors.append({"file": str(fpath), "error": str(exc)})

    vault.finish_sync_run(
        run_id,
        status="completed" if not errors else "completed_with_errors",
        transactions_added=total_added,
        transactions_updated=total_updated,
        documents_archived=total_docs,
        details={"files_scanned": len(files), "errors": errors},
    )
    return {
        "status": "completed" if not errors else "completed_with_errors",
        "run_id": run_id,
        "files_scanned": len(files),
        "transactions_added": total_added,
        "transactions_updated": total_updated,
        "documents_archived": total_docs,
        "imported_files": imported_files,
        "errors": errors,
    }
