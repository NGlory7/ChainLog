"""ChainLog v2 defter motoru (sunucu tarafı).

İlkeler:
- Sunucu logları ŞİFRELER ama ÇÖZEMEZ (yalnızca denetçinin genel anahtarı vardır).
- Her kayıt alındığı anda imzalanır ve global ardışık `seq` alır (mempool korunur).
- Depolama append-only: bloklar bir kez yazılır, pending yalnızca sona eklenir.
  Böylece kurcalama izleri sonraki yazmalarla silinmez.
- Mühürleme öncesi diskteki tüm defter doğrulanır; bozuksa mühürleme reddedilir (fail-closed).
- Her değişiklikten sonra imzalı checkpoint güncellenir (kuyruk kesme tespiti).
- v2.1: agent zarfları (kaynakta şifrelenmiş + agent imzalı) kabul edilir; sunucu içerik görmez.
- v2.1: saat monotondur (geri giden sunucu saati kayıt zamanlarını bozamaz) ve agent saatleriyle
  karşılaştırılır; aşırı sapma reddedilir.
- v2.1: doğrulama içerik özeti tabanlı önbellekle artımlıdır (bkz. verifier.py).
"""

from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from . import crypto
from .keyring import AgentRegistry, ServerKeys
from .merkle import inclusion_proof, verify_inclusion
from .models import AgentEnvelope, Block, BlockHeader, Checkpoint, EncryptedRecord, LogInput, VerificationReport
from .records import (
    GENESIS_PREV_HASH,
    agent_envelope_message,
    checkpoint_message,
    compute_block_hash,
    compute_record_hash,
    parse_ts,
    receipt_message,
    record_aad,
    record_sig_message,
    utc_now_iso,
)
from .merkle import merkle_root
from .storage import (
    Layout,
    append_line,
    append_lines,
    atomic_write_bytes,
    atomic_write_json,
    read_pending_lines,
    write_new_json,
)
from .verifier import LoadedState, VerifyCache, verify_store


class LedgerError(Exception):
    pass


class ChainTampered(LedgerError):
    """Defter bütünlüğü bozuk: değiştirici işlem reddedildi."""


class PendingFull(LedgerError):
    pass


class ClockError(LedgerError):
    """Sunucu saati son kayıttan belirgin şekilde geriye gitti: zaman damgaları güvenilmez."""


class AgentRejected(LedgerError):
    def __init__(self, message: str, code: str, expected_agent_seq: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.expected_agent_seq = expected_agent_seq


CLOCK_CLAMP = timedelta(seconds=2)  # Bu kadarlık geri sıçrama (NTP düzeltmesi) yutulur
DEFAULT_MAX_SKEW = timedelta(minutes=5)


class Ledger:
    def __init__(
        self,
        data_dir: str | Path,
        keys: ServerKeys,
        max_pending: int = 10_000,
        block_max_records: int = 500,
        on_change: Callable[["Ledger"], None] | None = None,
        max_clock_skew: timedelta = DEFAULT_MAX_SKEW,
    ) -> None:
        self.layout = Layout(Path(data_dir))
        self.keys = keys
        self.max_pending = max_pending
        self.block_max_records = block_max_records
        self.on_change = on_change
        self.max_clock_skew = max_clock_skew
        self._lock = threading.RLock()
        self._cache = VerifyCache()
        self.registry = AgentRegistry(self.layout, keys)
        self.next_seq = 0
        self.pending_count = 0
        self._last_ts: datetime | None = None
        self._agent_next: dict[str, int] = {}
        self._agent_last: dict[str, dict[str, Any]] = {}  # agent_id -> son makbuz (idempotent yeniden gönderim)
        self.clock_status = "ok"
        # Checkpoint'in zincir başı bilgisi bellekte tutulur. Diskteki bloklardan TÜRETİLMEZ:
        # aksi halde kuyruğu kesilmiş bir defterde yeni checkpoint kanıtı silerdi.
        self._cp_height = 0
        self._cp_head = GENESIS_PREV_HASH

        if not self.layout.blocks.exists() or not any(self.layout.blocks.iterdir()):
            raise LedgerError("Defter bulunamadı. Önce `python -m chainlog init` çalıştırın.")
        self._recover_after_crash()
        self._reload_counters()

    # --- Başlatma / kurtarma ---

    @classmethod
    def initialize(cls, data_dir: str | Path, keys: ServerKeys, **kwargs: Any) -> "Ledger":
        """Boş bir defter için genesis bloğu ve ilk checkpoint'i oluşturur."""
        layout = Layout(Path(data_dir))
        if layout.blocks.exists() and any(layout.blocks.iterdir()):
            raise LedgerError("Defter zaten var; genesis yeniden oluşturulmaz.")
        create_genesis(layout, keys)
        return cls(data_dir, keys, **kwargs)

    def _recover_after_crash(self) -> None:
        """Blok yazıldı ama pending temizlenemeden çökme olduysa, zaten mühürlenmiş
        (özeti bloktakiyle birebir aynı) bekleyen kayıtları güvenle atar."""
        state = self.load()
        if not state.pending or state.pending[0].seq >= state.sealed_next_seq:
            return
        sealed: dict[int, str] = {}
        for s in reversed(state.summaries):
            if s.first_seq + s.record_count <= state.pending[0].seq:
                break
            blk = Block.model_validate_json(self.layout.block_path(s.index).read_text(encoding="utf-8"))
            sealed.update({r.seq: r.record_hash for r in blk.records})
        keep = [r for r in state.pending if sealed.get(r.seq) != r.record_hash]
        if len(keep) == len(state.pending):
            return
        atomic_write_bytes(self.layout.pending, "".join(r.model_dump_json() + "\n" for r in keep).encode("utf-8"))

    def _reload_counters(self) -> None:
        state = self.load()
        # Defter bozuk olsa bile seq çakışması olmasın diye görülen en büyük değerden devam edilir.
        seqs = [r.seq for r in state.pending] + [state.sealed_next_seq - 1]
        self.next_seq = max(seqs, default=-1) + 1
        cp = state.checkpoint
        sched = state.schedule
        cp_sig_ok = (
            cp is not None
            and sched is not None
            and any(
                e.kid == cp.signer_kid
                and crypto.verify(e.public_raw, crypto.CHECKPOINT_SIG_DOMAIN, checkpoint_message(cp), cp.sig_b64)
                for e in sched.epochs
            )
        )
        if cp is not None and cp_sig_ok:
            self.next_seq = max(self.next_seq, cp.next_seq)
            self._cp_height, self._cp_head = cp.height, cp.head_hash
        elif state.summaries:
            last = state.summaries[-1]
            self._cp_height, self._cp_head = last.index + 1, last.block_hash
        self.pending_count = len(read_pending_lines(self.layout))
        self._last_ts = state.last_ts
        self._agent_next = dict(state.agent_next_seq)

    # --- Okuma / doğrulama (her zaman diskten) ---

    def load(self, load_blocks: bool = False) -> LoadedState:
        """Diskteki defteri doğrular. Sunucu içi kullanımda blok içerikleri belleğe alınmaz ve
        değişmemiş blokların iç doğrulaması önbellekten gelir (artımlı doğrulama)."""
        return verify_store(self.layout.root, self.keys.root, cache=self._cache, load_blocks=load_blocks)

    def _now(self) -> str:
        """Monoton UTC zaman damgası. Saat küçük miktarda geri giderse son zamana yapışır;
        belirgin geri sıçramada yazma reddedilir (fail-closed) — zaman damgaları yalan söylemez."""
        now = datetime.now(timezone.utc)
        if self._last_ts is not None and now <= self._last_ts:
            if self._last_ts - now > CLOCK_CLAMP:
                self.clock_status = "regression"
                raise ClockError(
                    f"Sunucu saati son kayıttan {(self._last_ts - now).total_seconds():.1f} sn geride. "
                    "Saat düzeltilene kadar yazma reddediliyor (agent'lar kuyrukta bekletir)."
                )
            now = self._last_ts + timedelta(microseconds=1)
        self.clock_status = "ok"
        self._last_ts = now
        return now.isoformat(timespec="microseconds")

    def verify(self) -> VerificationReport:
        with self._lock:
            report = self.load().report
            assert report is not None
            return report

    # --- Yazma ---

    def ingest(self, log_input: LogInput) -> EncryptedRecord:
        with self._lock:
            if self.pending_count >= self.max_pending:
                raise PendingFull("Bekleyen kayıt kuyruğu dolu; önce blok mühürlenmeli.")
            seq = self.next_seq
            ingested_at = self._now()
            kid = self.keys.auditor_kid
            enc = crypto.ecies_encrypt(
                self.keys.auditor_public_raw,
                crypto.canonical_json(log_input.model_dump()),
                record_aad(seq, ingested_at, kid),
            )
            draft = EncryptedRecord(
                seq=seq, ingested_at=ingested_at, kid=kid, record_hash="", sig_b64="", **enc
            )
            record = self._sign_record(draft)
            self._append(record)
            return record

    def _append(self, record: EncryptedRecord) -> None:
        # Yalnızca sona ekleme: mevcut (belki kurcalanmış) içerik asla yeniden yazılmaz.
        append_line(self.layout.pending, record.model_dump_json())
        self.next_seq += 1
        self.pending_count += 1
        self._update_checkpoint_after_ingest(record)
        self._changed()

    def _sign_record(self, draft: EncryptedRecord) -> EncryptedRecord:
        rec_hash = compute_record_hash(draft)
        msg = record_sig_message(rec_hash)
        sig = crypto.sign(self.keys.signing_key, crypto.RECORD_SIG_DOMAIN, msg)
        self._cache.remember_own(self.keys.signing_public_raw, crypto.RECORD_SIG_DOMAIN, msg, sig)
        return draft.model_copy(update={"record_hash": rec_hash, "sig_b64": sig})

    def _receipt(self, record: EncryptedRecord) -> dict[str, Any]:
        r = {
            "agent_id": record.agent_id,
            "agent_seq": record.agent_seq,
            "seq": record.seq,
            "record_hash": record.record_hash,
            "ingested_at": record.ingested_at,
            "signer_kid": self.keys.signing_kid,
        }
        r["sig_b64"] = crypto.sign(self.keys.signing_key, crypto.RECEIPT_SIG_DOMAIN, receipt_message(r))
        return r

    def expected_agent_seq(self, agent_id: str) -> int:
        with self._lock:
            return self._agent_next.get(agent_id, 0)

    def ingest_envelope(self, env: AgentEnvelope, token_agent_id: str | None) -> dict[str, Any]:
        """Tek zarf. Hata durumunda AgentRejected / PendingFull / ClockError fırlatır."""
        receipts, error = self.ingest_envelopes([env], token_agent_id)
        if error is not None:
            raise error
        return receipts[0]

    def ingest_envelopes(
        self, envs: list[AgentEnvelope], token_agent_id: str | None
    ) -> tuple[list[dict[str, Any]], LedgerError | None]:
        """Zarf partisini sırayla doğrular ve GRUP COMMIT ile deftere ekler: tüm kayıtlar tek
        yazma + tek fsync ile diske iner, checkpoint bir kez güncellenir. Makbuzlar ancak veri
        diske yazıldıktan sonra döner (dayanıklılık korunur). İlk hatalı zarfta durur; ondan
        önceki zarflar kabul edilmiş olur."""
        with self._lock:
            saved = (self.next_seq, self.pending_count, dict(self._agent_next), dict(self._agent_last), self._last_ts)
            staged: list[EncryptedRecord] = []
            receipts: list[dict[str, Any]] = []
            self.registry.refresh()  # parti başına bir kez (iptaller yine anında etkili)
            error: LedgerError | None = None
            for env in envs:
                try:
                    receipts.append(self._accept_envelope(env, token_agent_id, staged))
                except (AgentRejected, PendingFull, ClockError) as err:
                    error = err
                    break
            if staged:
                try:
                    append_lines(self.layout.pending, [r.model_dump_json() for r in staged])
                except BaseException:
                    self.next_seq, self.pending_count, self._agent_next, self._agent_last, self._last_ts = saved
                    raise
                self._update_checkpoint_after_ingest(staged[-1])
                self._changed()
            return receipts, error

    def _accept_envelope(self, env: AgentEnvelope, token_agent_id: str | None, staged: list[EncryptedRecord]) -> dict[str, Any]:
        """Agent zarfını doğrular ve kayda dönüştürür (diske yazmaz). Sunucu içeriği çözemez;
        yalnızca kimliği, imzayı, sırayı ve saati kontrol eder. İmzalı makbuz döner."""
        with self._lock:
            if token_agent_id != env.agent_id:
                raise AgentRejected("Token bu agent kimliğine ait değil.", "agent_mismatch")
            reg = self.registry.get(env.agent_id, refresh=False)
            if reg is None:
                raise AgentRejected(f"Agent '{env.agent_id}' kayıtlı değil.", "unknown_agent")
            if reg.revoked_at:
                raise AgentRejected(f"Agent '{env.agent_id}' iptal edilmiş.", "revoked")
            if not self._cache.verify(
                crypto.b64d(reg.public_b64), crypto.AGENT_SIG_DOMAIN, agent_envelope_message(env), env.agent_sig_b64
            ):
                raise AgentRejected("Agent imzası geçersiz.", "bad_signature")
            if not self.keys.accepts_auditor_kid(env.kid):
                raise AgentRejected(f"Bilinmeyen denetçi anahtarı (kid {env.kid}).", "unknown_kid")

            expected = self._agent_next.get(env.agent_id, 0)
            if env.agent_seq < expected:
                last = self._agent_last.get(env.agent_id)
                if last and last["agent_seq"] == env.agent_seq:
                    return {**last, "duplicate": True}
                raise AgentRejected("Bu agent_seq zaten kabul edilmiş.", "duplicate", expected)
            if env.agent_seq > expected:
                raise AgentRejected(
                    f"Agent sırasında boşluk: beklenen {expected}, gelen {env.agent_seq}.", "gap", expected
                )

            sent = parse_ts(env.sent_at)
            if sent is None:
                raise AgentRejected("sent_at geçersiz (saat dilimli ISO-8601 olmalı).", "bad_time")
            if self.pending_count >= self.max_pending:
                raise PendingFull("Bekleyen kayıt kuyruğu dolu; önce blok mühürlenmeli.")
            ingested_at = self._now()
            skew = abs(parse_ts(ingested_at) - sent)  # type: ignore[operator]
            if skew > self.max_clock_skew:
                raise AgentRejected(
                    f"Agent ile sunucu saati arasında {skew.total_seconds():.0f} sn fark var "
                    f"(izin verilen {self.max_clock_skew.total_seconds():.0f} sn). Saatleri NTP ile eşitleyin.",
                    "clock_skew",
                    expected,
                )
            draft = EncryptedRecord(
                v=3,
                seq=self.next_seq,
                ingested_at=ingested_at,
                kid=env.kid,
                epk_b64=env.epk_b64,
                nonce_b64=env.nonce_b64,
                ct_b64=env.ct_b64,
                agent_id=env.agent_id,
                agent_seq=env.agent_seq,
                sent_at=env.sent_at,
                agent_sig_b64=env.agent_sig_b64,
                record_hash="",
                sig_b64="",
            )
            record = self._sign_record(draft)
            staged.append(record)
            self.next_seq += 1
            self.pending_count += 1
            self._agent_next[env.agent_id] = env.agent_seq + 1
            receipt = self._receipt(record)
            self._agent_last[env.agent_id] = receipt
            return receipt

    def seal(self) -> Block:
        with self._lock:
            state = self.load()
            assert state.report is not None
            if not state.report.valid:
                raise ChainTampered(
                    "Defter bütünlüğü bozuk; kurcalanmış zincirin üzerine blok eklenmez. "
                    f"{len(state.report.issues)} ihlal inceleniyor olmalı."
                )
            if not state.pending:
                raise LedgerError("Mühürlenecek bekleyen kayıt yok.")
            batch = state.pending[: self.block_max_records]
            rest = state.pending[self.block_max_records :]
            prev = state.summaries[-1]
            block = _build_block(
                self.keys,
                index=prev.index + 1,
                previous_hash=prev.block_hash,
                first_seq=batch[0].seq,
                records=batch,
                timestamp=self._now(),
            )
            write_new_json(self.layout.block_path(block.header.index), block.model_dump())
            atomic_write_bytes(
                self.layout.pending, "".join(r.model_dump_json() + "\n" for r in rest).encode("utf-8")
            )
            self.pending_count = len(rest)
            last = rest[-1] if rest else batch[-1]
            self._cp_height, self._cp_head = block.header.index + 1, block.block_hash
            _write_checkpoint(
                self.layout,
                self.keys,
                height=block.header.index + 1,
                head_hash=block.block_hash,
                next_seq=last.seq + 1,
                last_record_hash=last.record_hash,
            )
            self._changed()
            return block

    def should_autoseal(self) -> bool:
        return self.pending_count >= self.block_max_records

    def _update_checkpoint_after_ingest(self, record: EncryptedRecord) -> None:
        _write_checkpoint(
            self.layout, self.keys, height=self._cp_height, head_hash=self._cp_head,
            next_seq=record.seq + 1, last_record_hash=record.record_hash,
        )

    def _read_checkpoint(self) -> Checkpoint | None:
        try:
            return Checkpoint.model_validate_json(self.layout.checkpoint.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _changed(self) -> None:
        if self.on_change:
            self.on_change(self)

    # --- Sorgular ---

    def checkpoint(self) -> Checkpoint | None:
        with self._lock:
            return self._read_checkpoint()

    def read_block(self, block_index: int) -> Block | None:
        path = self.layout.block_path(block_index)
        if block_index < 0 or not path.exists():
            return None
        return Block.model_validate_json(path.read_text(encoding="utf-8"))

    def chain_page(self, limit: int = 50, before: int | None = None) -> dict[str, Any]:
        """Panel/API için sayfalı zincir: tüm defteri tek yanıtta göndermez (ölçeklenme)."""
        with self._lock:
            state = self.load()
            assert state.report is not None
            indexes = [s.index for s in state.summaries]
            if before is not None:
                indexes = [i for i in indexes if i < before]
            page = indexes[-limit:] if limit > 0 else []
            blocks = [b.model_dump() for i in page if (b := self.read_block(i)) is not None]
            return {
                "blocks": blocks,
                "pending": [r.model_dump() for r in state.pending],
                "verification": state.report.model_dump(),
                "page": {"limit": limit, "first_index": page[0] if page else None,
                         "total_blocks": len(indexes) if before is None else len(state.summaries),
                         "archived_through": state.report.archived_through},
            }

    def proof(self, block_index: int, seq: int) -> dict[str, Any]:
        with self._lock:
            state = self.load()
            if not state.report or not state.report.valid:
                raise KeyError("Defter doğrulanmadan kanıt üretilmez.")
            block = self.read_block(block_index)
            if block is None:
                raise KeyError(f"Blok #{block_index} bulunamadı.")
            pos = next((i for i, r in enumerate(block.records) if r.seq == seq), None)
            if pos is None:
                raise KeyError(f"Blok #{block_index} içinde seq {seq} yok.")
            leaves = [bytes.fromhex(compute_record_hash(r)) for r in block.records]
            path = inclusion_proof(leaves, pos)
            return {
                "block_index": block_index,
                "seq": seq,
                "leaf_index": pos,
                "tree_size": len(leaves),
                "record_hash": block.records[pos].record_hash,
                "merkle_root": block.header.merkle_root,
                "proof": path,
                "valid": verify_inclusion(leaves[pos], pos, len(leaves), path, block.header.merkle_root),
            }


# --- Yardımcılar ---


def create_genesis(layout: Layout, keys: ServerKeys) -> Block:
    layout.blocks.mkdir(parents=True, exist_ok=True)
    genesis = _build_block(keys, index=0, previous_hash=GENESIS_PREV_HASH, first_seq=0, records=[])
    write_new_json(layout.block_path(0), genesis.model_dump())
    atomic_write_bytes(layout.pending, b"")
    _write_checkpoint(layout, keys, height=1, head_hash=genesis.block_hash, next_seq=0, last_record_hash=None)
    return genesis


def _build_block(
    keys: ServerKeys,
    index: int,
    previous_hash: str,
    first_seq: int,
    records: list[EncryptedRecord],
    timestamp: str | None = None,
) -> Block:
    header = BlockHeader(
        index=index,
        timestamp=timestamp or utc_now_iso(),
        previous_hash=previous_hash,
        merkle_root=merkle_root([bytes.fromhex(r.record_hash) for r in records]),
        first_seq=first_seq,
        record_count=len(records),
        signer_kid=keys.signing_kid,
    )
    block_hash = compute_block_hash(header)
    return Block(
        header=header,
        records=records,
        block_hash=block_hash,
        sig_b64=crypto.sign(keys.signing_key, crypto.BLOCK_SIG_DOMAIN, bytes.fromhex(block_hash)),
    )


def _write_checkpoint(
    layout: Layout,
    keys: ServerKeys,
    height: int,
    head_hash: str,
    next_seq: int,
    last_record_hash: str | None,
) -> Checkpoint:
    cp = Checkpoint(
        height=height,
        head_hash=head_hash,
        next_seq=next_seq,
        last_record_hash=last_record_hash,
        timestamp=utc_now_iso(),
        signer_kid=keys.signing_kid,
    )
    cp.sig_b64 = crypto.sign(keys.signing_key, crypto.CHECKPOINT_SIG_DOMAIN, checkpoint_message(cp))
    atomic_write_json(layout.checkpoint, cp.model_dump())
    return cp
