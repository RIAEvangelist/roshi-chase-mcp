"""Synthetic tests for Multi-Bank CSV/OFX importers, Pre-Lockout Forensics, SHA-256 Chain Verification & Studio API."""

from __future__ import annotations

import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from chase_mcp import cli
from chase_mcp.dashboard import _make_handler
from chase_mcp.forensics import analyze_financial_forensics, export_forensic_dossier, verify_vault_integrity
from chase_mcp.importers import detect_bank_institution, import_chase_csv_bytes, import_chase_ofx_bytes, import_path
from chase_mcp.policy import ChasePolicy, save_policy
from chase_mcp.vault import ChaseVault

BOFA_CSV = """Description,,Summary Amt.
Beginning balance as of 01/01/2026,,4500.00
Total credits,,2500.00
Total debits,,-3200.00
Ending balance as of 01/31/2026,,3800.00

Date,Description,Amount,Running Bal.
01/01/2026,Beginning balance as of 01/01/2026,,4500.00
01/05/2026,PAYROLL DIRECT DEPOSIT,"2,500.00","7,000.00"
01/12/2026,WIRE TRANSFER TO UNKNOWN ACCOUNT,"-2,800.00","4,200.00"
01/20/2026,ATM WITHDRAWAL #042,-400.00,"3,800.00"
"""

WELLS_FARGO_HEADERLESS_CSV = """"01/10/2026","1500.00","*","","DIRECT DEPOSIT ACME INC"
"01/18/2026","-950.00","*","1088","CHECK 1088 CLEANED OUT"
"03/04/2026","-600.00","*","","ZELLE TO ALEX RIVERA CONF# WF998811"
"""

CITI_CREDIT_CSV = """Status,Date,Description,Debit,Credit
Cleared,02/02/2026,HARDWARE STORE PURCHASE,185.40,
Cleared,02/15/2026,ONLINE PAYMENT THANK YOU,,185.40
"""

VENMO_CSV = """ID,Datetime,Type,Status,Note,From,To,Amount (total)
99102030,2026-02-10T14:22:00,Payment,Complete,Rent reimbursement,Case User,Landlord Co,-1200.00
"""

BOFA_OFX = """OFXHEADER:100
DATA:OFXSGML
<OFX>
<SIGNONMSGSRSV1><SONRS><FI><ORG>Bank of America</ORG></FI></SONRS></SIGNONMSGSRSV1>
<BANKMSGSRSV1><STMTTRNRS><STMTRS>
<BANKACCTFROM><BANKID>026009593</BANKID><ACCTID>998877665432</ACCTID><ACCTTYPE>CHECKING</ACCTTYPE></BANKACCTFROM>
<BANKTRANLIST>
<STMTTRN><TRNTYPE>DEBIT</TRNTYPE><DTPOSTED>20260220120000</DTPOSTED><TRNAMT>-750.00</TRNAMT><FITID>BOFA20260220</FITID><NAME>Zelle payment to CASEY JORDAN</NAME><MEMO>Emergency draw</MEMO></STMTTRN>
</BANKTRANLIST>
<LEDGERBAL><BALAMT>3050.00</BALAMT></LEDGERBAL>
</STMTRS></STMTTRNRS></BANKMSGSRSV1>
</OFX>
"""


def test_detect_bank_institution_and_multi_bank_csv_ofx(tmp_path: Path) -> None:
    vault = ChaseVault(vault_dir=tmp_path / "vault", config_dir=tmp_path / "cfg")

    assert detect_bank_institution("bofa_checking_4411.csv", BOFA_CSV)[0] == "bofa"
    assert detect_bank_institution("wf_activity_2209.csv", WELLS_FARGO_HEADERLESS_CSV)[0] == "wells_fargo"
    assert detect_bank_institution("citi_card_7711.csv", CITI_CREDIT_CSV)[0] == "citi"
    assert detect_bank_institution("venmo_statement.csv", VENMO_CSV)[0] == "venmo"

    r_bofa = import_chase_csv_bytes(vault, BOFA_CSV.encode("utf-8"), filename="bofa_checking_4411.csv")
    assert r_bofa["institution"] == "bofa"
    assert r_bofa["transactions_added"] == 3  # Skips Beginning balance row + summary preamble

    r_wf = import_chase_csv_bytes(vault, WELLS_FARGO_HEADERLESS_CSV.encode("utf-8"), filename="wells_fargo_2209.csv")
    assert r_wf["institution"] == "wells_fargo"
    assert r_wf["transactions_added"] == 3

    r_citi = import_chase_csv_bytes(vault, CITI_CREDIT_CSV.encode("utf-8"), filename="citi_card_7711.csv")
    assert r_citi["institution"] == "citi"
    assert r_citi["transactions_added"] == 2
    citi_txs = vault.search_transactions(account_key=r_citi["account_key"])["transactions"]
    assert any(t["amount"] == -185.40 for t in citi_txs)
    assert any(t["amount"] == 185.40 for t in citi_txs)

    r_venmo = import_chase_csv_bytes(vault, VENMO_CSV.encode("utf-8"), filename="venmo_activity.csv")
    assert r_venmo["institution"] == "venmo"
    assert r_venmo["transactions_added"] == 1

    r_ofx = import_chase_ofx_bytes(vault, BOFA_OFX.encode("utf-8"), filename="stmt.qfx")
    assert r_ofx["institution"] == "bofa"
    assert r_ofx["transactions_added"] == 1


def test_forensics_drains_gaps_check_coverage_policy_and_tamper_detection(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    cfg_dir = tmp_path / "cfg"
    vault = ChaseVault(vault_dir=vault_dir, config_dir=cfg_dir)

    import_chase_csv_bytes(vault, BOFA_CSV.encode("utf-8"), filename="bofa_checking_4411.csv")
    import_chase_csv_bytes(vault, WELLS_FARGO_HEADERLESS_CSV.encode("utf-8"), filename="wells_fargo_2209.csv")

    report = analyze_financial_forensics(vault, large_tx_threshold=500.0)
    assert report["summary"]["accounts_count"] == 2
    assert report["summary"]["rapid_drain_flags"] >= 3
    assert report["summary"]["missing_check_images_count"] == 1
    assert report["missing_check_images"][0]["check_number"] == "1088"
    assert report["summary"]["statement_gap_months_total"] >= 3
    assert report["summary"]["chain_valid"] is True

    # Archiving the matching check front image clears the check-1088 evidence gap
    img_path = tmp_path / "wells_fargo_2209_check_1088_front.png"
    img_path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"synthetic-check-image")
    import_path(vault, img_path)

    report_after_img = analyze_financial_forensics(vault, large_tx_threshold=500.0)
    assert report_after_img["summary"]["missing_check_images_count"] == 0

    # Exporting forensic dossier produces FORENSIC_REPORT.md + FORENSIC_FINDINGS.json sealed in MANIFEST_SHA256.json
    dossier = export_forensic_dossier(vault, output_dir=str(tmp_path / "dossier_out"))
    manifest = json.loads(Path(dossier["manifest_path"]).read_text(encoding="utf-8"))
    rel_paths = {f["relative_path"] for f in manifest["files"]}
    assert "FORENSIC_REPORT.md" in rel_paths
    assert "FORENSIC_FINDINGS.json" in rel_paths
    assert "SUMMARY.md" in rel_paths

    # Policy ignore mask must strictly exclude hidden accounts from forensics
    save_policy(ChasePolicy(locked=True, ignored_account_masks=["2209"]), cfg_dir, from_cli=True)
    vault_pol = ChaseVault(vault_dir=vault_dir, config_dir=cfg_dir)
    filtered = analyze_financial_forensics(vault_pol, large_tx_threshold=500.0)
    assert filtered["summary"]["accounts_count"] == 1

    # Tampering with an archived file fails closed in verify_vault_integrity
    docs = vault_pol.list_documents(limit=50)["documents"]
    target_doc = Path(docs[0]["local_path"])
    target_doc.write_bytes(b"tampered-bytes")
    integrity = verify_vault_integrity(vault_pol, check_disk_files=True)
    assert integrity["chain_valid"] is False
    assert len(integrity["mismatched_hashes"]) == 1


def test_forensics_http_api_and_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ROSHI_CHASE_VAULT_DIR", str(tmp_path / "vault"))
    monkeypatch.setenv("ROSHI_CHASE_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ROSHI_CHASE_EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("ROSHI_SERVER_MANAGER_HOME", str(tmp_path / "sm"))
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin"))

    vault = ChaseVault(vault_dir=tmp_path / "vault", config_dir=tmp_path / "cfg")
    import_chase_csv_bytes(vault, BOFA_CSV.encode("utf-8"), filename="bofa_checking_4411.csv")

    assert cli.main(["forensics", "verify"]) == 0
    assert cli.main(["forensics", "analyze", "--threshold", "500"]) == 0

    handler = _make_handler(vault, port=0)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/forensics/summary?large_tx_threshold=500", timeout=5) as resp:
            assert resp.status == 200
            summary = json.loads(resp.read().decode("utf-8"))
            assert summary["summary"]["rapid_drain_flags"] >= 1

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/forensics/verify", timeout=5) as resp:
            assert resp.status == 200
            ver = json.loads(resp.read().decode("utf-8"))
            assert ver["chain_valid"] is True

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v1/forensics/export",
            data=json.dumps({"scope_label": "api_dossier"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            assert resp.status == 200
            exp = json.loads(resp.read().decode("utf-8"))
            assert Path(exp["forensic_report_path"]).is_file()
    finally:
        srv.shutdown()
        srv.server_close()
