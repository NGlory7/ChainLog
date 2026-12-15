"""Kayıt / blok / checkpoint için özet ve imza mesajlarının tek kaynağı."""

from __future__ import annotations

from datetime import datetime, timezone

from . import crypto
from .models import AgentEnvelope, AgentRegistration, ArchiveAnchor, BlockHeader, Checkpoint, EncryptedRecord, KeyTransition

GENESIS_PREV_HASH = "0" * 64


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def parse_ts(ts: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(ts)
    except ValueError:
        return None
    return dt if dt.tzinfo else None


def record_aad(seq: int, ingested_at: str, kid: str) -> bytes:
    """GCM AAD: şifreli metni sırasına, zamanına ve alıcısına bağlar (tarayıcıyla aynı format)."""
    return f"chainlog/v2|{seq}|{ingested_at}|{kid}".encode("utf-8")


def agent_aad(agent_id: str, agent_seq: int, kid: str) -> bytes:
    """v3 (kaynakta şifreleme) AAD'si: agent seq'i bilmediği global seq yerine kendi sırasını bağlar."""
    return f"chainlog/v3/agent|{agent_id}|{agent_seq}|{kid}".encode("utf-8")


def aad_for(rec: EncryptedRecord) -> bytes:
    if rec.v == 3:
        assert rec.agent_id is not None and rec.agent_seq is not None
        return agent_aad(rec.agent_id, rec.agent_seq, rec.kid)
    return record_aad(rec.seq, rec.ingested_at, rec.kid)


def agent_envelope_message(env: AgentEnvelope | EncryptedRecord) -> bytes:
    return crypto.canonical_json(
        {
            "v": 3,
            "agent_id": env.agent_id,
            "agent_seq": env.agent_seq,
            "sent_at": env.sent_at,
            "kid": env.kid,
            "epk_b64": env.epk_b64,
            "nonce_b64": env.nonce_b64,
            "ct_b64": env.ct_b64,
        }
    )


def compute_record_hash(rec: EncryptedRecord) -> str:
    body = {
        "v": rec.v,
        "seq": rec.seq,
        "ingested_at": rec.ingested_at,
        "kid": rec.kid,
        "epk_b64": rec.epk_b64,
        "nonce_b64": rec.nonce_b64,
        "ct_b64": rec.ct_b64,
    }
    if rec.v == 3:
        body.update(
            agent_id=rec.agent_id, agent_seq=rec.agent_seq, sent_at=rec.sent_at, agent_sig_b64=rec.agent_sig_b64
        )
    return crypto.sha256_hex(crypto.canonical_json(body))


def record_sig_message(record_hash: str) -> bytes:
    return bytes.fromhex(record_hash)


def compute_block_hash(header: BlockHeader) -> str:
    return crypto.sha256_hex(crypto.canonical_json(header.model_dump()))


def checkpoint_message(cp: Checkpoint) -> bytes:
    return crypto.canonical_json(cp.model_dump(exclude={"sig_b64"}))


def registration_message(reg: AgentRegistration) -> bytes:
    return crypto.canonical_json(
        {
            "agent_id": reg.agent_id,
            "public_b64": reg.public_b64,
            "label": reg.label,
            "registered_at": reg.registered_at,
            "signer_kid": reg.signer_kid,
        }
    )


def revocation_message(reg: AgentRegistration) -> bytes:
    return crypto.canonical_json(
        {"agent_id": reg.agent_id, "public_b64": reg.public_b64, "revoked_at": reg.revoked_at}
    )


def transition_message(t: KeyTransition) -> bytes:
    return crypto.canonical_json(t.model_dump(exclude={"sig_old_b64", "sig_new_b64"}))


def anchor_message(a: ArchiveAnchor) -> bytes:
    return crypto.canonical_json(a.model_dump(exclude={"sig_b64"}))


def receipt_message(receipt: dict) -> bytes:
    return crypto.canonical_json({k: receipt[k] for k in ("agent_id", "agent_seq", "seq", "record_hash", "ingested_at")})
