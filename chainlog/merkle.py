"""RFC 6962 / RFC 9162 Merkle ağacı ve kapsama (inclusion) kanıtları.

v1'deki "tek kalan düğümü kopyala" kuralı kaldırıldı: o kural [a,b,c] ile [a,b,c,c]
listelerine aynı kökü veriyordu (CVE-2012-2459). RFC 6962'de ağaç, 2'nin kuvvetlerine
göre bölünür ve hiçbir düğüm kopyalanmaz.
"""

from __future__ import annotations

import hashlib

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def _split(n: int) -> int:
    """n'den küçük en büyük 2'nin kuvveti."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _root(leaves: list[bytes]) -> bytes:
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return node_hash(_root(leaves[:k]), _root(leaves[k:]))


def merkle_root(items: list[bytes]) -> str:
    """Öğelerin (ör. kayıt özetleri) Merkle kökü, hex. Boş ağaç = SHA-256('')."""
    if not items:
        return hashlib.sha256(b"").hexdigest()
    return _root([leaf_hash(i) for i in items]).hex()


def _path(index: int, leaves: list[bytes]) -> list[bytes]:
    if len(leaves) <= 1:
        return []
    k = _split(len(leaves))
    if index < k:
        return _path(index, leaves[:k]) + [_root(leaves[k:])]
    return _path(index - k, leaves[k:]) + [_root(leaves[:k])]


def inclusion_proof(items: list[bytes], index: int) -> list[str]:
    if not 0 <= index < len(items):
        raise IndexError("Geçersiz kayıt indeksi.")
    return [h.hex() for h in _path(index, [leaf_hash(i) for i in items])]


def verify_inclusion(item: bytes, index: int, tree_size: int, proof: list[str], root_hex: str) -> bool:
    """RFC 9162 §2.1.3.2 doğrulama algoritması."""
    if not 0 <= index < tree_size:
        return False
    fn, sn = index, tree_size - 1
    r = leaf_hash(item)
    try:
        path = [bytes.fromhex(p) for p in proof]
    except ValueError:
        return False
    for p in path:
        if sn == 0:
            return False
        if fn % 2 == 1 or fn == sn:
            r = node_hash(p, r)
            if fn % 2 == 0:
                while fn % 2 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r.hex() == root_hex
