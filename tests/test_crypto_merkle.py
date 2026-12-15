from __future__ import annotations

import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization

from chainlog import crypto
from chainlog.merkle import inclusion_proof, merkle_root, verify_inclusion


def _x25519():
    k = X25519PrivateKey.generate()
    return k, k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def test_ecies_roundtrip_wrong_key_and_aad():
    k, pub = _x25519()
    blob = crypto.ecies_encrypt(pub, b'{"m":"gizli"}', b"aad-1")
    assert crypto.ecies_decrypt(k, blob["epk_b64"], blob["nonce_b64"], blob["ct_b64"], b"aad-1") == b'{"m":"gizli"}'
    other, _ = _x25519()
    with pytest.raises(crypto.CryptoError):
        crypto.ecies_decrypt(other, blob["epk_b64"], blob["nonce_b64"], blob["ct_b64"], b"aad-1")
    with pytest.raises(crypto.CryptoError):
        crypto.ecies_decrypt(k, blob["epk_b64"], blob["nonce_b64"], blob["ct_b64"], b"aad-2")


def test_padding_hides_exact_length():
    _, pub = _x25519()
    lens = {len(crypto.b64d(crypto.ecies_encrypt(pub, b"x" * n, b"")["ct_b64"])) for n in (1, 50, 200, 254)}
    assert lens == {256 + 16}
    assert crypto.unpad(crypto.pad(b"abc\x80\x00")) == b"abc\x80\x00"


def test_passphrase_wrap_and_nfc():
    blob = crypto.wrap_with_pbkdf2(b"secret", "Şifre-ğüşİ", b"ctx", iterations=1000)
    import unicodedata
    assert crypto.unwrap(blob, unicodedata.normalize("NFD", "Şifre-ğüşİ"), b"ctx") == b"secret"
    with pytest.raises(crypto.WrongPassphrase):
        crypto.unwrap(blob, "yanlis", b"ctx")
    blob2 = crypto.wrap_with_scrypt(b"s2", "parola-uzun-1", b"ctx", {"n": 2**10, "r": 8, "p": 1})
    with pytest.raises(crypto.WrongPassphrase):
        crypto.unwrap(blob2, "parola-uzun-1", b"baska-ctx")


def test_signature_domain_separation():
    sk = crypto.generate_signing_key()
    pub = crypto.ed25519_public_raw(sk)
    sig = crypto.sign(sk, crypto.RECORD_SIG_DOMAIN, b"m")
    assert crypto.verify(pub, crypto.RECORD_SIG_DOMAIN, b"m", sig)
    assert not crypto.verify(pub, crypto.BLOCK_SIG_DOMAIN, b"m", sig)


def test_merkle_rfc6962_vectors_and_proofs():
    # RFC 6962 yapısı: 3 yaprak = H(1 || H(1||l0||l1) || l2)
    items = [bytes([i]) * 32 for i in range(7)]
    l = [hashlib.sha256(b"\x00" + i).digest() for i in items]
    n = lambda a, b: hashlib.sha256(b"\x01" + a + b).digest()
    assert merkle_root(items[:3]) == n(n(l[0], l[1]), l[2]).hex()
    assert merkle_root([]) == hashlib.sha256(b"").hexdigest()
    for size in range(1, 8):
        root = merkle_root(items[:size])
        for i in range(size):
            proof = inclusion_proof(items[:size], i)
            assert verify_inclusion(items[i], i, size, proof, root)
            assert not verify_inclusion(items[i], i, size, proof, "00" * 32)


def test_merkle_duplicate_last_leaf_changes_root():
    """v1 açığı #1 (CVE-2012-2459): [a,b,c] ve [a,b,c,c] aynı kökü vermemeli."""
    a, b, c = (bytes([i]) * 32 for i in range(3))
    assert merkle_root([a, b, c]) != merkle_root([a, b, c, c])


def test_canonical_json_is_deterministic():
    assert crypto.canonical_json({"b": 1, "a": "ç"}) == '{"a":"ç","b":1}'.encode()
    with pytest.raises(ValueError):
        crypto.canonical_json({"x": float("nan")})
    json.loads(crypto.canonical_json({"k": [1, 2]}))
