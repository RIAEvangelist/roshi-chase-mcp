"""Local secret encryption for Chase session metadata and optional connector tokens.

Uses native Windows DPAPI (CryptProtectData / CryptUnprotectData via stdlib ctypes)
on Windows so secrets are cryptographically bound to the current OS user profile with
zero third-party dependencies. On macOS/Linux (or when DPAPI is unavailable), uses
authenticated encryption backed by an owner-only (0600) machine key in
`<state_dir>/.vault_key` (PBKDF2-HMAC-SHA256 + HMAC-SHA256 authenticated stream cipher).

SECURITY CONTRACT:
- Never log, print, or include decrypted secrets or cookies in exception messages or return dicts.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import secrets
import sys
from pathlib import Path
from typing import Any

from .config import get_default_config_dir, ensure_private_dir, tighten_file_permissions


class SecretCryptoError(RuntimeError):
    """Raised when encrypting or decrypting local vault secrets fails."""


if sys.platform == "win32":

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", ctypes.c_uint32),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32
    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_wchar_p,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = ctypes.c_bool
    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = ctypes.c_bool
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p


def _dpapi_protect(plaintext: bytes, entropy: bytes = b"roshi-chase-mcp-v1") -> bytes:
    if sys.platform != "win32":
        raise SecretCryptoError("DPAPI is only available on Windows")
    in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    in_blob = _DATA_BLOB(len(plaintext), in_buf)
    ent_blob = _DATA_BLOB(len(entropy), ent_buf)
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "roshi-chase-mcp",
        ctypes.byref(ent_blob),
        None,
        None,
        0x01,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    )
    if not ok:
        raise SecretCryptoError("Windows DPAPI CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(ciphertext: bytes, entropy: bytes = b"roshi-chase-mcp-v1") -> bytes:
    if sys.platform != "win32":
        raise SecretCryptoError("DPAPI is only available on Windows")
    in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    in_blob = _DATA_BLOB(len(ciphertext), in_buf)
    ent_blob = _DATA_BLOB(len(entropy), ent_buf)
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        0x01,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    )
    if not ok:
        raise SecretCryptoError("Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def _load_or_create_master_key(config_dir: Path) -> bytes:
    ensure_private_dir(config_dir)
    key_path = config_dir / ".vault_key"
    if key_path.exists():
        raw = key_path.read_text(encoding="utf-8").strip()
        try:
            key = base64.urlsafe_b64decode(raw.encode("ascii"))
            if len(key) == 32:
                return key
        except Exception as exc:
            raise SecretCryptoError("Corrupt local vault key") from exc
    key = secrets.token_bytes(32)
    key_path.write_text(base64.urlsafe_b64encode(key).decode("ascii") + "\n", encoding="utf-8")
    tighten_file_permissions(key_path)
    return key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(enc_key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _hmac_stream_encrypt(plaintext: bytes, master_key: bytes) -> dict[str, str]:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", master_key, salt, 120_000, dklen=64)
    enc_key, mac_key = derived[:32], derived[32:]
    stream = _keystream(enc_key, nonce, len(plaintext))
    ct = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(mac_key, b"chase-v1" + salt + nonce + ct, hashlib.sha256).digest()
    return {
        "scheme": "hmac-ctr-sha256-v1",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }


def _hmac_stream_decrypt(envelope: dict[str, Any], master_key: bytes) -> bytes:
    salt = base64.b64decode(str(envelope["salt"]).encode("ascii"))
    nonce = base64.b64decode(str(envelope["nonce"]).encode("ascii"))
    ct = base64.b64decode(str(envelope["ct"]).encode("ascii"))
    tag = base64.b64decode(str(envelope["tag"]).encode("ascii"))
    derived = hashlib.pbkdf2_hmac("sha256", master_key, salt, 120_000, dklen=64)
    enc_key, mac_key = derived[:32], derived[32:]
    expected = hmac.new(mac_key, b"chase-v1" + salt + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, tag):
        raise SecretCryptoError("Encrypted payload failed integrity verification")
    stream = _keystream(enc_key, nonce, len(ct))
    return bytes(a ^ b for a, b in zip(ct, stream))


def encrypt_json_payload(payload: dict[str, Any], config_dir: Path | None = None) -> dict[str, Any]:
    cfg = Path(config_dir or get_default_config_dir())
    plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if sys.platform == "win32":
        try:
            protected = _dpapi_protect(plaintext)
            return {
                "scheme": "win32-dpapi-v1",
                "blob": base64.b64encode(protected).decode("ascii"),
            }
        except Exception:
            pass
    master_key = _load_or_create_master_key(cfg)
    return _hmac_stream_encrypt(plaintext, master_key)


def decrypt_json_payload(envelope: dict[str, Any], config_dir: Path | None = None) -> dict[str, Any]:
    cfg = Path(config_dir or get_default_config_dir())
    scheme = str(envelope.get("scheme") or "")
    if scheme == "win32-dpapi-v1":
        raw = base64.b64decode(str(envelope["blob"]).encode("ascii"))
        plaintext = _dpapi_unprotect(raw)
    elif scheme == "hmac-ctr-sha256-v1":
        master_key = _load_or_create_master_key(cfg)
        plaintext = _hmac_stream_decrypt(envelope, master_key)
    else:
        raise SecretCryptoError(f"Unsupported encryption scheme: {scheme!r}")
    data = json.loads(plaintext.decode("utf-8"))
    if not isinstance(data, dict):
        raise SecretCryptoError("Decrypted payload is not a JSON object")
    return data


def write_encrypted_json(path: Path, payload: dict[str, Any], config_dir: Path | None = None) -> None:
    ensure_private_dir(path.parent)
    envelope = encrypt_json_payload(payload, config_dir=config_dir or path.parent)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    tmp.replace(path)
    tighten_file_permissions(path)


def read_encrypted_json(path: Path, config_dir: Path | None = None) -> dict[str, Any]:
    envelope = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(envelope, dict):
        raise SecretCryptoError("Encrypted file does not contain a JSON envelope")
    return decrypt_json_payload(envelope, config_dir=config_dir or path.parent)
