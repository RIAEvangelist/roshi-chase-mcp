"""Synthetic-only unit & integration test suite for Roshi's Chase Bank MCP."""

from __future__ import annotations

import json
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from chase_mcp import CANONICAL_HOSTNAME, DEFAULT_DASHBOARD_PORT, SERVICE_ID
from chase_mcp.chase_cdp import _ChaseNetworkCollector, _assert_read_only_click, _assert_read_only_url
from chase_mcp.config import is_forbidden_write_action, is_forbidden_write_url, mask_account_number
from chase_mcp.crypto import SecretCryptoError, read_encrypted_json, write_encrypted_json
from chase_mcp.dashboard import _make_handler
from chase_mcp.hosting import authorize_request, disable_intranet, enable_intranet, get_hosting_status, rotate_token
from chase_mcp.importers import import_chase_csv_bytes, import_chase_ofx_bytes, import_path
from chase_mcp.policy import ChasePolicy, PolicyLockedError, PolicyViolationError, load_policy, save_policy
from chase_mcp.vault import ChaseVault, sha256_file


SYNTHETIC_CHECKING_CSV = """Details,Posting Date,Description,Amount,Type,Balance,Check or Slip #
DEBIT,01/15/2026,"Zelle payment to JANE DOE 9876543210",-250.00,QUICKPAY_DEBIT,4750.00,
CREDIT,01/18/2026,"Zelle payment from JOHN SMITH Conf# ABC12345",125.50,QUICKPAY_CREDIT,4875.50,
DEBIT,01/20/2026,"CHECK 1042",-400.00,CHECK_PAID,4475.50,1042
CREDIT,01/25/2026,"ORIG CO NAME: ACME PAYROLL ORIG ID: 123456",2500.00,ACH_CREDIT,6975.50,
DEBIT,02/02/2026,"CARD PURCHASE 02/01 CORNER COFFEE SHOP",-6.75,DEBIT_CARD,6968.75,
"""

SYNTHETIC_CREDIT_CSV = """Transaction Date,Post Date,Description,Category,Type,Amount,Memo
01/10/2026,01/12/2026,CLOUD HOSTING INC,Bills & Utilities,Sale,-49.99,Monthly server
01/19/2026,01/20/2026,GROCERY MARKET,Groceries,Sale,-84.20,
01/28/2026,01/28/2026,PAYMENT THANK YOU - WEB,,Payment,134.19,
"""

SYNTHETIC_QFX = """OFXHEADER:100
DATA:OFXSGML
<OFX>
<BANKMSGSRSV1>
<STMTTRNRS>
<STMTRS>
<BANKACCTFROM>
<BANKID>021000021</BANKID>
<ACCTID>000000123456</ACCTID>
<ACCTTYPE>CHECKING</ACCTTYPE>
</BANKACCTFROM>
<BANKTRANLIST>
<STMTTRN>
<TRNTYPE>DEBIT</TRNTYPE>
<DTPOSTED>20260301120000</DTPOSTED>
<TRNAMT>-75.00</TRNAMT>
<FITID>FIT2026030101</FITID>
<NAME>Zelle payment to ALEX RIVERA</NAME>
<MEMO>Utilities split</MEMO>
</STMTTRN>
</BANKTRANLIST>
<LEDGERBAL>
<BALAMT>6893.75</BALAMT>
</LEDGERBAL>
</STMTRS>
</STMTTRNRS>
</BANKMSGSRSV1>
</OFX>
"""


def test_identity_and_canonical_constants() -> None:
    assert SERVICE_ID == "roshi-chase-mcp"
    assert CANONICAL_HOSTNAME == "roshi.chase.local"
    assert DEFAULT_DASHBOARD_PORT == 8802
    assert mask_account_number("123456789012") == "••••9012"


def test_strict_read_only_url_and_action_guards() -> None:
    assert is_forbidden_write_url("https://secure.chase.com/web/auth/dashboard#/dashboard/quickpay/send")
    assert is_forbidden_write_url("https://secure.chase.com/payments/submit")
    assert not is_forbidden_write_url("https://secure.chase.com/web/auth/dashboard#/dashboard/oi-payments/quickpay/activity")
    assert is_forbidden_write_action("Send Zelle Now")
    assert is_forbidden_write_action("Confirm Transfer")
    assert not is_forbidden_write_action("Download account activity")

    with pytest.raises(PolicyViolationError):
        _assert_read_only_url("https://secure.chase.com/zelle/send")
    with pytest.raises(PolicyViolationError):
        _assert_read_only_click("Submit Payment")


def test_crypto_roundtrip_and_tamper_detection(tmp_path: Path) -> None:
    enc_path = tmp_path / "secret.enc"
    payload = {"connector": "test", "session_hint": "synthetic_value"}
    write_encrypted_json(enc_path, payload, config_dir=tmp_path)
    raw_text = enc_path.read_text(encoding="utf-8")
    assert "synthetic_value" not in raw_text
    assert read_encrypted_json(enc_path, config_dir=tmp_path) == payload

    # Corrupt ciphertext and verify integrity failure
    corrupted = json.loads(raw_text)
    if "ct" in corrupted:
        corrupted["ct"] = "AAAA"
    elif "blob" in corrupted:
        corrupted["blob"] = "AAAA"
    enc_path.write_text(json.dumps(corrupted), encoding="utf-8")
    with pytest.raises((SecretCryptoError, Exception)):
        read_encrypted_json(enc_path, config_dir=tmp_path)


def test_policy_lock_ignore_and_redaction(tmp_path: Path) -> None:
    pol = ChasePolicy(
        locked=True,
        ignored_account_masks=["9999"],
        ignored_payees=["Secret Vendor"],
    )
    save_policy(pol, tmp_path, from_cli=True)

    loaded = load_policy(tmp_path)
    assert loaded.locked is True
    assert loaded.read_only_mode is True
    assert loaded.is_ignored(account_mask="••••9999")
    assert loaded.is_ignored(payee="Payment to Secret Vendor LLC")
    assert "[REDACTED-SSN]" in loaded.redact_text("Taxpayer SSN 123-45-6789 on file")

    with pytest.raises(PolicyLockedError):
        save_policy(ChasePolicy(locked=False), tmp_path, from_cli=False)


def test_csv_ofx_folder_import_dedup_search_zelle_and_export(tmp_path: Path) -> None:
    vault = ChaseVault(vault_dir=tmp_path / "vault", config_dir=tmp_path / "state")

    # 1. Import Checking CSV twice -> verify deterministic deduplication + auto Zelle extraction
    r1 = import_chase_csv_bytes(vault, SYNTHETIC_CHECKING_CSV.encode("utf-8"), filename="Chase1234_Activity.CSV")
    assert r1["transactions_added"] == 5
    r2 = import_chase_csv_bytes(vault, SYNTHETIC_CHECKING_CSV.encode("utf-8"), filename="Chase1234_Activity.CSV")
    assert r2["transactions_added"] == 0
    assert r2["transactions_updated"] == 5

    # 2. Import Credit Card CSV
    rc = import_chase_csv_bytes(vault, SYNTHETIC_CREDIT_CSV.encode("utf-8"), filename="Chase5678_Card.CSV")
    assert rc["format"] == "chase_credit_csv"
    assert rc["transactions_added"] == 3

    # 3. Import QFX
    rq = import_chase_ofx_bytes(vault, SYNTHETIC_QFX.encode("utf-8"), filename="Chase3456.qfx")
    assert rq["transactions_added"] == 1

    # 4. Drop-folder import with synthetic check image & PDF statement bytes
    drop_dir = tmp_path / "drop"
    drop_dir.mkdir()
    (drop_dir / "check_1042_front.png").write_bytes(b"\x89PNG\r\n\x1a\nsynthetic_check_front")
    (drop_dir / "2026-01-31_Chase1234_Statement.pdf").write_bytes(b"%PDF-1.4\n%synthetic statement\n")
    rf = import_path(vault, drop_dir)
    assert rf["documents_archived"] == 2

    # 5. Query accounts (masked), FTS5 search, Zelle ledger & cashflow
    accts = vault.list_accounts()
    assert len(accts) >= 3
    assert any(a["mask_display"] == "••••1234" for a in accts)

    search_jan = vault.search_transactions(start_date="2026-01-01", end_date="2026-01-31")
    assert search_jan["total_matches"] == 7

    zelle = vault.list_zelle_activity()
    assert zelle["total_matches"] == 3
    assert zelle["totals"]["sent_usd"] == 325.00
    assert zelle["totals"]["received_usd"] == 125.50

    cf = vault.summarize_cashflow(group_by="month")
    assert cf["transaction_count"] == 9
    assert len(cf["groups"]) >= 2

    # 6. Export SHA-256 Archive Bundle for a specific date range
    exp = vault.export_archive_bundle(
        scope_label="jan_2026_proof",
        start_date="2026-01-01",
        end_date="2026-01-31",
        output_dir=tmp_path / "exports",
    )
    bundle = Path(exp["bundle_dir"])
    assert (bundle / "SUMMARY.md").is_file()
    assert (bundle / "transactions.csv").is_file()
    assert (bundle / "zelle_activity.csv").is_file()
    manifest = json.loads((bundle / "MANIFEST_SHA256.json").read_text(encoding="utf-8"))
    assert manifest["counts"]["transactions"] == 7
    assert manifest["counts"]["zelle_activity"] == 2
    for entry in manifest["files"]:
        fp = bundle / entry["relative_path"]
        assert fp.is_file()
        assert sha256_file(fp) == entry["sha256"]


def test_network_collector_parses_synthetic_chase_spa_json(tmp_path: Path) -> None:
    vault = ChaseVault(vault_dir=tmp_path / "vault", config_dir=tmp_path / "state")
    collector = _ChaseNetworkCollector(vault, start_date="2026-01-01", end_date="2026-12-31")
    collector._walk_payload(
        {
            "accountTiles": [
                {
                    "accountId": "ACC_SYN_01",
                    "nickname": "TOTAL CHECKING",
                    "mask": "4321",
                    "accountGroup": "CHECKING",
                    "currentBalance": 5120.45,
                    "availableBalance": 5000.00,
                }
            ],
            "transactions": [
                {
                    "accountId": "ACC_SYN_01",
                    "postingDate": "2026-02-14",
                    "amount": 180.00,
                    "creditDebitCode": "D",
                    "description": "Zelle payment to TAYLOR JORDAN 555666777",
                    "transactionReferenceNumber": "REF9988",
                }
            ],
        },
        "https://secure.chase.com/svc/rr/accounts/secure/v1/activity",
    )
    assert len(vault.list_accounts()) == 1
    assert vault.search_transactions()["total_matches"] == 1
    assert vault.list_zelle_activity()["total_matches"] == 1


def test_hosting_auth_and_live_dashboard_http(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    st = get_hosting_status(state_dir)
    assert st["mode"] == "local_only"
    ok_lan, _ = authorize_request("192.168.1.50", {}, state_dir=state_dir)
    assert ok_lan is False

    st_lan = enable_intranet(state_dir, require_auth=True)
    assert st_lan["mode"] == "intranet"
    assert st_lan["token_configured"] is True
    assert "rsh_" in st_lan["token_preview"]

    ok_no_tok, _ = authorize_request("192.168.1.50", {}, state_dir=state_dir)
    assert ok_no_tok is False
    ok_loop, _ = authorize_request("127.0.0.1", {}, state_dir=state_dir)
    assert ok_loop is True

    rotate_token(state_dir)
    st_off = disable_intranet(state_dir)
    assert st_off["mode"] == "local_only"

    # Spin up live dashboard HTTP handler on ephemeral port
    vault = ChaseVault(vault_dir=tmp_path / "vault", config_dir=state_dir)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(vault, 8802))
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        time.sleep(0.1)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}/api/v1/health", timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert data["status"] == "ok"
            assert data["read_only"] is True
            assert data["canonical_hostname"] == "roshi.chase.local"
        with opener.open(f"http://127.0.0.1:{port}/manifest.webmanifest", timeout=3) as resp:
            mf = json.loads(resp.read().decode("utf-8"))
            assert mf["display"] == "standalone"
    finally:
        httpd.shutdown()
        httpd.server_close()
