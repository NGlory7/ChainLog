"""ChainLog v2 kriptografi katmanı.

- Log gizliliği: ECIES (X25519 + HKDF-SHA256 + AES-256-GCM). Her kayıt denetçinin
  X25519 GENEL anahtarına, kayıt başına üretilen geçici (ephemeral) anahtarla şifrelenir.
  Sunucu çözme anahtarına hiç sahip olmaz.
- Bütünlük / otorite: Ed25519 imzaları (alan ayrımlı önekler ile).
- Gizli anahtarların diskte saklanması: parola tabanlı anahtar türetme (scrypt veya
  tarayıcı uyumlu PBKDF2-SHA256) + AES-256-GCM ile sarma.

Buradaki tüm formatlar static/app.js içindeki WebCrypto kodu ile birebir uyumludur.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import unicodedata
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# Alan ayrımı (domain separation) etiketleri: bir bağlamda üretilen imza/özet
# başka bir bağlamda yeniden kullanılamaz.
RECORD_HKDF_INFO = b"chainlog/v2/record"
RECORD_SIG_DOMAIN = b"chainlog/v2/record-sig\x00"
BLOCK_SIG_DOMAIN = b"chainlog/v2/block-sig\x00"
CHECKPOINT_SIG_DOMAIN = b"chainlog/v2/checkpoint-sig\x00"
KEYBINDING_SIG_DOMAIN = b"chainlog/v2/key-binding\x00"
AUDITOR_KEY_AAD = b"chainlog/v2/auditor-key"
SIGNING_KEY_AAD = b"chainlog/v2/signing-key"
# v2.1 eklemeleri
AGENT_SIG_DOMAIN = b"chainlog/v3/agent-envelope\x00"
AGENT_REG_SIG_DOMAIN = b"chainlog/v3/agent-registration\x00"
KEY_ROTATION_SIG_DOMAIN = b"chainlog/v3/signing-key-rotation\x00"
ARCHIVE_ANCHOR_SIG_DOMAIN = b"chainlog/v3/archive-anchor\x00"
RECEIPT_SIG_DOMAIN = b"chainlog/v3/receipt\x00"

PAD_BLOCK = 256  # Şifreli metin uzunluğu 256 baytlık sınıflara yuvarlanır (boyut sızıntısını azaltır)


class CryptoError(Exception):
    """Kimlik doğrulaması başarısız şifre çözme veya bozuk anahtar materyali."""


class WrongPassphrase(CryptoError):
    """Parola yanlış ya da sarılmış anahtar dosyası kurcalanmış."""


# --- Yardımcılar ---


def canonical_json(data: Any) -> bytes:
    """Deterministik hash ve imza için kanonik JSON baytları."""
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"), validate=True)


def key_id(public_raw: bytes) -> str:
    """Genel anahtar parmak izi (16 hex)."""
    return sha256_hex(public_raw)[:16]


def normalize_passphrase(passphrase: str) -> bytes:
    """Tarayıcı ile aynı sonucu vermek için NFC normalizasyonu (Türkçe karakterler dahil)."""
    return unicodedata.normalize("NFC", passphrase).encode("utf-8")


def constant_time_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def hmac_sha256_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


# --- Dolgu (padding): ISO/IEC 7816-4 ---


def pad(data: bytes, block: int = PAD_BLOCK) -> bytes:
    padded_len = ((len(data) + 1 + block - 1) // block) * block
    return data + b"\x80" + b"\x00" * (padded_len - len(data) - 1)


def unpad(data: bytes) -> bytes:
    idx = data.rstrip(b"\x00")
    if not idx or idx[-1] != 0x80:
        raise CryptoError("Geçersiz dolgu.")
    return idx[:-1]


# --- ECIES: X25519 + HKDF-SHA256 + AES-256-GCM ---


def _derive_record_key(shared: bytes, epk_raw: bytes, recipient_raw: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=epk_raw + recipient_raw,
        info=RECORD_HKDF_INFO,
    ).derive(shared)


def ecies_encrypt(recipient_public_raw: bytes, plaintext: bytes, aad: bytes) -> dict[str, str]:
    """Veriyi alıcının X25519 genel anahtarına şifreler. Gönderen sonradan çözemez."""
    recipient = X25519PublicKey.from_public_bytes(recipient_public_raw)
    eph = X25519PrivateKey.generate()
    epk_raw = eph.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    key = _derive_record_key(eph.exchange(recipient), epk_raw, recipient_public_raw)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, pad(plaintext), aad)
    return {"epk_b64": b64e(epk_raw), "nonce_b64": b64e(nonce), "ct_b64": b64e(ct)}


def ecies_decrypt(
    private_key: X25519PrivateKey,
    epk_b64: str,
    nonce_b64: str,
    ct_b64: str,
    aad: bytes,
) -> bytes:
    try:
        epk_raw = b64d(epk_b64)
        recipient_raw = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        shared = private_key.exchange(X25519PublicKey.from_public_bytes(epk_raw))
        key = _derive_record_key(shared, epk_raw, recipient_raw)
        return unpad(AESGCM(key).decrypt(b64d(nonce_b64), b64d(ct_b64), aad))
    except (InvalidTag, ValueError) as exc:
        raise CryptoError(
            "Şifre çözme başarısız: anahtar yanlış veya şifreli veri/üstveri kurcalanmış."
        ) from exc


# --- Ed25519 ---


def generate_signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def ed25519_public_raw(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def sign(private_key: Ed25519PrivateKey, domain: bytes, message: bytes) -> str:
    return b64e(private_key.sign(domain + message))


def verify(public_raw: bytes, domain: bytes, message: bytes, signature_b64: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_raw).verify(b64d(signature_b64), domain + message)
        return True
    except (InvalidSignature, ValueError):
        return False


# --- Parola ile anahtar sarma ---

SCRYPT_DEFAULT = {"n": 2**17, "r": 8, "p": 1}
PBKDF2_DEFAULT_ITERATIONS = 600_000


def _wrap(kek: bytes, secret: bytes, aad: bytes) -> tuple[str, str]:
    nonce = os.urandom(12)
    return b64e(nonce), b64e(AESGCM(kek).encrypt(nonce, secret, aad))


def _unwrap(kek: bytes, nonce_b64: str, ct_b64: str, aad: bytes) -> bytes:
    try:
        return AESGCM(kek).decrypt(b64d(nonce_b64), b64d(ct_b64), aad)
    except (InvalidTag, ValueError) as exc:
        raise WrongPassphrase("Parola yanlış veya anahtar dosyası kurcalanmış.") from exc


def wrap_with_scrypt(
    secret: bytes, passphrase: str, aad: bytes, params: dict[str, int] | None = None
) -> dict[str, Any]:
    p = params or SCRYPT_DEFAULT
    salt = os.urandom(16)
    kek = Scrypt(salt=salt, length=32, n=p["n"], r=p["r"], p=p["p"]).derive(
        normalize_passphrase(passphrase)
    )
    nonce_b64, ct_b64 = _wrap(kek, secret, aad)
    return {
        "kdf": "scrypt",
        "n": p["n"],
        "r": p["r"],
        "p": p["p"],
        "salt_b64": b64e(salt),
        "nonce_b64": nonce_b64,
        "ct_b64": ct_b64,
    }


def wrap_with_pbkdf2(
    secret: bytes, passphrase: str, aad: bytes, iterations: int = PBKDF2_DEFAULT_ITERATIONS
) -> dict[str, Any]:
    salt = os.urandom(16)
    kek = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations
    ).derive(normalize_passphrase(passphrase))
    nonce_b64, ct_b64 = _wrap(kek, secret, aad)
    return {
        "kdf": "pbkdf2-sha256",
        "iterations": iterations,
        "salt_b64": b64e(salt),
        "nonce_b64": nonce_b64,
        "ct_b64": ct_b64,
    }


def unwrap(blob: dict[str, Any], passphrase: str, aad: bytes) -> bytes:
    pw = normalize_passphrase(passphrase)
    salt = b64d(blob["salt_b64"])
    if blob["kdf"] == "scrypt":
        kek = Scrypt(salt=salt, length=32, n=blob["n"], r=blob["r"], p=blob["p"]).derive(pw)
    elif blob["kdf"] == "pbkdf2-sha256":
        kek = PBKDF2HMAC(
            algorithm=hashes.SHA256(), length=32, salt=salt, iterations=blob["iterations"]
        ).derive(pw)
    else:
        raise CryptoError(f"Desteklenmeyen KDF: {blob['kdf']}")
    return _unwrap(kek, blob["nonce_b64"], blob["ct_b64"], aad)


def hkdf_subkey(ikm: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ikm)
