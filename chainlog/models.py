"""Pydantic veri modelleri (v2.1: agent zarfları, anahtar rotasyonu, arşiv çapası)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_serializer, model_validator

from .crypto import canonical_json

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL", "AUDIT"]
Role = Literal["agent", "ingestor", "auditor", "admin"]

AGENT_ID_PATTERN = r"^[A-Za-z0-9_.-]{1,64}$"
MAX_CT_B64 = 65536

MAX_METADATA_BYTES = 4096


class LogInput(BaseModel):
    """Ham log girişi. Tamamı (kaynak ve seviye dahil) şifrelenir; düz metin alan kalmaz."""

    model_config = ConfigDict(extra="forbid")

    source: str = Field(..., min_length=1, max_length=128)
    level: LogLevel = "INFO"
    event_type: str = Field(..., min_length=1, max_length=128)
    actor: str = Field(default="system", max_length=128)
    message: str = Field(..., min_length=1, max_length=8000)
    occurred_at: str | None = Field(default=None, max_length=64)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("metadata")
    @classmethod
    def _metadata_size(cls, v: dict[str, Any]) -> dict[str, Any]:
        try:
            size = len(canonical_json(v))
        except (TypeError, ValueError) as exc:
            raise ValueError("metadata JSON olarak serileştirilebilir olmalı.") from exc
        if size > MAX_METADATA_BYTES:
            raise ValueError(f"metadata en fazla {MAX_METADATA_BYTES} bayt olabilir.")
        return v


class EncryptedRecord(BaseModel):
    """Defterde saklanan şifreli kayıt.

    v=2: sunucu tarafında şifrelenmiş (POST /api/logs).
    v=3: agent tarafında, KAYNAKTA şifrelenmiş ve agent anahtarıyla imzalanmış; sunucu içeriği hiç görmez.
    Görünür olanlar: seq, zaman, alıcı anahtar kimliği; v3'te ek olarak agent kimliği ve agent sırası.
    """

    model_config = ConfigDict(extra="forbid")

    v: Literal[2, 3] = 2
    seq: int = Field(..., ge=0)
    ingested_at: str
    kid: str  # Denetçi genel anahtar parmak izi (anahtar rotasyonu için)
    epk_b64: str  # Geçici X25519 genel anahtarı
    nonce_b64: str
    ct_b64: str = Field(..., max_length=MAX_CT_B64)  # AES-256-GCM şifreli metin + etiket (dolgulu)
    # --- yalnızca v3 ---
    agent_id: str | None = Field(default=None, pattern=AGENT_ID_PATTERN)
    agent_seq: int | None = Field(default=None, ge=0)
    sent_at: str | None = Field(default=None, max_length=64)
    agent_sig_b64: str | None = None
    # ---
    record_hash: str
    sig_b64: str  # Kayıt alındığı anda atılan Ed25519 imzası (sunucu)

    @model_validator(mode="after")
    def _version_fields(self) -> "EncryptedRecord":
        agent = (self.agent_id, self.agent_seq, self.sent_at, self.agent_sig_b64)
        if self.v == 3 and any(x is None for x in agent):
            raise ValueError("v3 kaydında agent alanları eksik.")
        if self.v == 2 and any(x is not None for x in agent):
            raise ValueError("v2 kaydında agent alanı olamaz.")
        return self

    @model_serializer(mode="wrap")
    def _drop_empty_agent_fields(self, handler):
        data = handler(self)
        if self.v == 2:
            for k in ("agent_id", "agent_seq", "sent_at", "agent_sig_b64"):
                data.pop(k, None)
        return data


class AgentEnvelope(BaseModel):
    """Agent'ın kaynakta şifreleyip imzaladığı zarf. Sunucu yalnızca doğrular ve deftere ekler."""

    model_config = ConfigDict(extra="forbid")

    v: Literal[3] = 3
    agent_id: str = Field(..., pattern=AGENT_ID_PATTERN)
    agent_seq: int = Field(..., ge=0)
    sent_at: str = Field(..., max_length=64)
    kid: str = Field(..., max_length=32)
    epk_b64: str = Field(..., max_length=64)
    nonce_b64: str = Field(..., max_length=32)
    ct_b64: str = Field(..., max_length=MAX_CT_B64)
    agent_sig_b64: str = Field(..., max_length=128)


class AgentBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelopes: list[AgentEnvelope] = Field(..., min_length=1, max_length=200)


class AgentRegistration(BaseModel):
    """Sunucu imza anahtarıyla imzalanmış agent kaydı: doğrulayıcı agent imzalarını buna göre kontrol eder."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(..., pattern=AGENT_ID_PATTERN)
    public_b64: str
    label: str = Field(default="", max_length=128)
    registered_at: str
    signer_kid: str
    reg_sig_b64: str
    revoked_at: str | None = None
    revoke_signer_kid: str | None = None
    revoke_sig_b64: str | None = None


class KeyTransition(BaseModel):
    """İmza anahtarı rotasyonu: eski anahtar yeni anahtarı imzalar, yeni anahtar sahipliğini kanıtlar."""

    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = 1
    prev_kid: str
    new_public_b64: str
    new_kid: str
    from_height: int = Field(..., ge=1)  # Bu yükseklikten itibaren bloklar yeni anahtarla imzalanır
    from_seq: int = Field(..., ge=0)  # Bu seq'ten itibaren kayıtlar yeni anahtarla imzalanır
    timestamp: str
    sig_old_b64: str = ""
    sig_new_b64: str = ""


class ArchiveAnchor(BaseModel):
    """Arşive taşınan blokların imzalı özeti. Doğrulama genesis yerine buradan devam eder."""

    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = 1
    through_index: int = Field(..., ge=0)  # Arşivlenen son blok
    head_hash: str  # O bloğun block_hash'i
    next_seq: int = Field(..., ge=0)
    last_record_hash: str | None
    last_record_ts: str | None
    last_block_ts: str
    agent_next_seq: dict[str, int] = Field(default_factory=dict)
    archived_blocks: int
    manifest_sha256: str
    prev_anchor_sha256: str | None = None
    created_at: str
    signer_kid: str
    sig_b64: str = ""


class BlockHeader(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: Literal[2] = 2
    index: int = Field(..., ge=0)
    timestamp: str
    previous_hash: str
    merkle_root: str
    first_seq: int = Field(..., ge=0)
    record_count: int = Field(..., ge=0)
    signer_kid: str


class Block(BaseModel):
    model_config = ConfigDict(extra="forbid")

    header: BlockHeader
    records: list[EncryptedRecord]
    block_hash: str
    sig_b64: str


class Checkpoint(BaseModel):
    """Defterin imzalı son durumu. Harici bir tanığa kopyalanırsa kuyruk kesmeyi kanıtlar."""

    model_config = ConfigDict(extra="forbid")

    v: Literal[2] = 2
    height: int  # Blok sayısı
    head_hash: str  # Son bloğun block_hash'i
    next_seq: int  # Toplam kayıt sayısı (mühürlü + bekleyen)
    last_record_hash: str | None  # seq = next_seq - 1 olan kaydın özeti
    timestamp: str
    signer_kid: str
    sig_b64: str = ""


class Issue(BaseModel):
    scope: Literal["block", "pending", "checkpoint", "storage", "keys", "agents", "archive"]
    check: str
    detail: str
    block_index: int | None = None
    seq: int | None = None


class BlockStatus(BaseModel):
    block_index: int
    valid: bool
    checks: dict[str, bool]


class VerificationReport(BaseModel):
    valid: bool
    root_signing_kid: str = ""
    current_signing_kid: str = ""
    archived_through: int | None = None
    checked_at: str
    total_blocks: int
    sealed_records: int
    pending_records: int
    checkpoint_ok: bool
    pending_ok: bool
    issues: list[Issue]
    block_statuses: list[BlockStatus]
    agents: dict[str, int] = Field(default_factory=dict)  # agent_id -> sonraki beklenen agent_seq


class TamperRequest(BaseModel):
    action: Literal[
        "modify_ciphertext",
        "delete_record",
        "duplicate_record",
        "modify_timestamp",
        "delete_block",
        "truncate_tail",
        "delete_pending",
        "forge_rehash",
    ]
    block_index: int = Field(default=1, ge=1)
    record_pos: int = Field(default=0, ge=0)
