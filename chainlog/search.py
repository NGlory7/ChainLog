"""Denetçi tarafı şifreli arama.

Sunucu içeriği bilmediği için sunucuda arama yapılamaz (bu bilinçli bir tasarım kararı).
Arama denetçinin makinesinde yapılır:

1. Defter kök genel anahtarla doğrulanır (bozuk defter üzerinde indeks güncellenmez).
2. Yalnızca indekste olmayan YENİ mühürlü kayıtlar denetçi anahtar(lar)ıyla çözülür.
3. İndeks, denetçinin özel anahtarından HKDF ile türetilen bir anahtarla AES-256-GCM ile
   şifrelenmiş tek bir dosyada tutulur: indeks dosyası çalınsa bile okunamaz.
4. Bekleyen (henüz mühürlenmemiş) kayıtlar her aramada ayrıca çözülür, indekse yazılmaz.

İndeks defterle bağlıdır: son indekslenen kaydın özeti defterdekiyle eşleşmezse (defter
değişmiş/başka defter) indeks baştan kurulur. Arşive taşınmış bloklar indekste kalmaya
devam eder: saklama süresi dolan veri sunucudan kalkar ama denetçi geçmişte arayabilir.
"""

from __future__ import annotations

import gzip
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import crypto
from .keyring import load_auditor_private
from .models import Block, EncryptedRecord
from .records import aad_for, parse_ts
from .storage import Layout, atomic_write_json, read_json
from .verifier import verify_store

INDEX_AAD = b"chainlog/v3/search-index"
LEVEL_ORDER = {"DEBUG": 0, "INFO": 1, "AUDIT": 1, "WARNING": 2, "ERROR": 3, "CRITICAL": 4}


class SearchError(Exception):
    pass


# --- Denetçi anahtarları ---


def load_auditor_keys(paths: Iterable[Path], passphrase_for: Callable[[Path], str]) -> dict[str, X25519PrivateKey]:
    """kid -> özel anahtar. Rotasyon sonrası eski ve yeni anahtar dosyaları birlikte verilebilir."""
    keys: dict[str, X25519PrivateKey] = {}
    for p in paths:
        p = Path(p)
        kid = read_json(p).get("kid", "")
        keys[kid] = load_auditor_private(p, passphrase_for(p))
    return keys


def decrypt_record(keys: dict[str, X25519PrivateKey], rec: EncryptedRecord) -> dict[str, Any]:
    key = keys.get(rec.kid)
    if key is None:
        raise crypto.CryptoError(f"kid {rec.kid} için denetçi anahtarı verilmedi.")
    pt = crypto.ecies_decrypt(key, rec.epk_b64, rec.nonce_b64, rec.ct_b64, aad_for(rec))
    return json.loads(pt)


def _row(rec: EncryptedRecord, block: int | None, keys: dict[str, X25519PrivateKey]) -> dict[str, Any]:
    row: dict[str, Any] = {"seq": rec.seq, "block": block, "ingested_at": rec.ingested_at,
                           "agent_id": rec.agent_id, "record_hash": rec.record_hash}
    try:
        row["log"] = decrypt_record(keys, rec)
    except crypto.CryptoError as err:
        row["error"] = str(err)
    return row


# --- Şifreli indeks dosyası ---


def _index_key(keys: dict[str, X25519PrivateKey], kid: str) -> bytes:
    raw = keys[kid].private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    return crypto.hkdf_subkey(raw, INDEX_AAD)


def _read_index(path: Path, keys: dict[str, X25519PrivateKey]) -> dict[str, Any] | None:
    if not path.exists():
        return None
    blob = read_json(path)
    if blob.get("key_kid") not in keys:
        raise SearchError(f"İndeks kid {blob.get('key_kid')} anahtarıyla şifrelenmiş; o anahtar dosyasını da verin.")
    try:
        pt = AESGCM(_index_key(keys, blob["key_kid"])).decrypt(crypto.b64d(blob["nonce_b64"]), crypto.b64d(blob["ct_b64"]), INDEX_AAD)
    except Exception as exc:  # noqa: BLE001
        raise SearchError("İndeks çözülemedi (anahtar yanlış veya dosya kurcalanmış).") from exc
    data = json.loads(gzip.decompress(pt))
    data["_kid"] = blob["key_kid"]
    return data


def _write_index(path: Path, keys: dict[str, X25519PrivateKey], kid: str, data: dict[str, Any]) -> None:
    nonce = os.urandom(12)
    ct = AESGCM(_index_key(keys, kid)).encrypt(nonce, gzip.compress(crypto.canonical_json(data)), INDEX_AAD)
    atomic_write_json(path, {"v": 1, "type": "chainlog-search-index", "key_kid": kid,
                             "nonce_b64": crypto.b64e(nonce), "ct_b64": crypto.b64e(ct)})


@dataclass
class IndexResult:
    rows: list[dict[str, Any]]
    added: int
    rebuilt: bool
    pending_rows: list[dict[str, Any]]
    ledger_valid: bool


def update_index(
    data_dir: Path,
    root_public_raw: bytes,
    keys: dict[str, X25519PrivateKey],
    index_path: Path,
    force: bool = False,
) -> IndexResult:
    layout = Layout(Path(data_dir))
    index_path = Path(index_path)
    try:
        index_path.resolve().relative_to(layout.root.resolve())
        raise SearchError("İndeks dosyası sunucunun veri klasörüne yazılamaz (çözülmüş içerik barındırır).")
    except ValueError:
        pass
    state = verify_store(layout.root, root_public_raw, load_blocks=False)
    assert state.report is not None
    if not state.report.valid and not force:
        raise SearchError(f"Defter doğrulaması başarısız ({len(state.report.issues)} ihlal); indeks güncellenmedi. "
                          "Yine de aramak için --force kullanın.")
    kid = sorted(keys)[0]
    idx = _read_index(index_path, keys)
    rebuilt = False
    if idx is not None:
        kid = idx["_kid"]
        rows = idx["rows"]
        if rows:
            last = rows[-1]
            summary = next((s for s in state.summaries if s.first_seq <= last["seq"] < s.first_seq + s.record_count), None)
            if summary is not None:
                blk = Block.model_validate(read_json(layout.block_path(summary.index)))
                if blk.records[last["seq"] - summary.first_seq].record_hash != last["record_hash"]:
                    rows, rebuilt = [], True  # Defter değişmiş: baştan kur
    else:
        rows = []
    next_seq = rows[-1]["seq"] + 1 if rows else 0
    added = 0
    for s in state.summaries:
        if s.first_seq + s.record_count <= next_seq:
            continue
        blk = Block.model_validate(read_json(layout.block_path(s.index)))
        for rec in blk.records:
            if rec.seq >= next_seq:
                rows.append(_row(rec, s.index, keys))
                added += 1
    if added or rebuilt or idx is None:
        _write_index(index_path, keys, kid, {"rows": rows})
    pending_rows = [_row(r, None, keys) for r in state.pending]
    return IndexResult(rows, added, rebuilt, pending_rows, state.report.valid)


# --- Sorgu ---


@dataclass
class Query:
    text: str | None = None
    regex: str | None = None
    level: str | None = None  # bu seviye ve üstü
    source: str | None = None
    event_type: str | None = None
    actor: str | None = None
    agent: str | None = None
    since: datetime | None = None
    until: datetime | None = None
    limit: int = 100


def _when(row: dict[str, Any]) -> datetime | None:
    log = row.get("log") or {}
    return parse_ts(log.get("occurred_at") or "") or parse_ts(row["ingested_at"])


def matches(row: dict[str, Any], q: Query) -> bool:
    log = row.get("log")
    if log is None:
        return False
    if q.level and LEVEL_ORDER.get(log.get("level", "INFO"), 1) < LEVEL_ORDER.get(q.level.upper(), 0):
        return False
    if q.source and q.source.lower() not in log.get("source", "").lower():
        return False
    if q.event_type and q.event_type.lower() not in log.get("event_type", "").lower():
        return False
    if q.actor and q.actor.lower() not in log.get("actor", "").lower():
        return False
    if q.agent and row.get("agent_id") != q.agent:
        return False
    if q.since or q.until:
        t = _when(row)
        if t is None or (q.since and t < q.since) or (q.until and t > q.until):
            return False
    hay = None
    if q.text or q.regex:
        hay = f"{log.get('message', '')}\n{json.dumps(log.get('metadata', {}), ensure_ascii=False)}"
    if q.text and q.text.lower() not in hay.lower():  # type: ignore[union-attr]
        return False
    if q.regex and not re.search(q.regex, hay or "", re.IGNORECASE):
        return False
    return True


def search(rows: list[dict[str, Any]], q: Query) -> list[dict[str, Any]]:
    hits = [r for r in rows if matches(r, q)]
    return hits[-q.limit:] if q.limit else hits
