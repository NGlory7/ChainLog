"""Bağımsız, salt-okunur doğrulayıcı.

- Her zaman DİSKTEN okur (v1'de bellek doğrulanıyordu, disk değişikliği görünmüyordu).
- Yalnızca KÖK imza genel anahtarına ihtiyaç duyar; rotasyonlar keyring.json'daki imzalı
  zincirden izlenir. Parola veya şifre çözme anahtarı gerekmez.
- v3 (agent) kayıtlarında agent imzası ve agent başına kesintisiz sıra da doğrulanır: sunucu
  bir agent'ın logunu sessizce düşüremez veya agent adına log uyduramaz.
- Arşiv çapası varsa doğrulama genesis yerine imzalı çapadan devam eder.

Ölçeklenme (artımlı doğrulama): blok dosyasının SHA-256 özeti önbellekte varsa, o bloğun
pahalı iç kontrolleri (imzalar, Merkle) yeniden yapılmaz. Önbellek anahtarı dosya içeriğinin
özetidir (mtime değil): diske yazabilen biri dosyayı değiştirirse özet değişir ve blok baştan
doğrulanır. Bağlamsal kontroller (zincir bağı, sıra, checkpoint) her seferinde yapılır.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pydantic import ValidationError

from . import crypto
from .merkle import merkle_root
from .models import (
    AgentRegistration,
    ArchiveAnchor,
    Block,
    BlockStatus,
    Checkpoint,
    EncryptedRecord,
    Issue,
    VerificationReport,
)
from .records import (
    GENESIS_PREV_HASH,
    agent_envelope_message,
    anchor_message,
    checkpoint_message,
    compute_block_hash,
    compute_record_hash,
    parse_ts,
    record_sig_message,
    registration_message,
    revocation_message,
    utc_now_iso,
)
from .schedule import KeySchedule, load_schedule
from .storage import Layout, list_block_files, read_json, read_pending_lines

BLOCK_CHECKS = (
    "sequence",
    "previous_hash_link",
    "record_hashes",
    "record_signatures",
    "agent_signatures",
    "agent_sequence",
    "merkle_root",
    "block_hash",
    "block_signature",
    "timestamps",
)

FUTURE_TOLERANCE = timedelta(minutes=5)


@dataclass
class AgentKey:
    public_raw: bytes
    revoked_at: datetime | None


@dataclass
class BlockSummary:
    """Bir bloğun iç doğrulama sonucu (önbelleğe alınır)."""

    index: int
    block_hash: str
    previous_hash: str
    first_seq: int
    record_count: int
    ts: datetime | None
    first_rec_ts: datetime | None
    last_rec_ts: datetime | None
    last_record_hash: str | None
    agent_spans: dict[str, tuple[int, int]]
    checks: dict[str, bool]
    issues: list[Issue]


@dataclass
class VerifyCache:
    """Sunucu tarafı artımlı doğrulama önbelleği.

    - entries: blok dosyası içerik özeti -> blok özeti
    - sig_ok : (genel anahtar, alan, mesaj, imza) baytlarının özeti -> imza geçerli mi
      Aynı imza kabulde, mühürleme öncesinde ve blok doğrulamasında tekrar tekrar
      doğrulanmaz. Anahtar TAM baytlardan türetildiği için tek bir bayt değişikliği
      önbelleği atlatır; güvenlik zayıflamaz.
    """

    entries: dict[str, BlockSummary] = field(default_factory=dict)
    sig_ok: dict[bytes, bool] = field(default_factory=dict)
    hits: int = 0
    misses: int = 0
    max_sigs: int = 500_000

    def clear(self) -> None:
        self.entries.clear()
        self.sig_ok.clear()

    @staticmethod
    def _sig_key(public_raw: bytes, domain: bytes, message: bytes, signature_b64: str) -> bytes:
        return hashlib.sha256(
            len(public_raw).to_bytes(2, "big") + public_raw + len(domain).to_bytes(2, "big") + domain
            + len(message).to_bytes(4, "big") + message + signature_b64.encode("ascii", "replace")
        ).digest()

    def remember_own(self, public_raw: bytes, domain: bytes, message: bytes, signature_b64: str) -> None:
        """Sunucunun az önce KENDİ attığı imza: geçerli olduğu bilinir, yeniden doğrulanmaz."""
        if len(self.sig_ok) >= self.max_sigs:
            self.sig_ok.clear()
        self.sig_ok[self._sig_key(public_raw, domain, message, signature_b64)] = True

    def verify(self, public_raw: bytes, domain: bytes, message: bytes, signature_b64: str) -> bool:
        key = self._sig_key(public_raw, domain, message, signature_b64)
        hit = self.sig_ok.get(key)
        if hit is not None:
            return hit
        ok = crypto.verify(public_raw, domain, message, signature_b64)
        if len(self.sig_ok) >= self.max_sigs:
            self.sig_ok.clear()
        self.sig_ok[key] = ok
        return ok


def _verifier(cache: "VerifyCache | None"):
    return cache.verify if cache is not None else crypto.verify


@dataclass
class LoadedState:
    """Diskten okunan ham durum (doğrulama sonucuyla birlikte)."""

    blocks: list[Block] = field(default_factory=list)  # yalnızca load_blocks=True ise dolu
    summaries: list[BlockSummary] = field(default_factory=list)
    pending: list[EncryptedRecord] = field(default_factory=list)
    checkpoint: Checkpoint | None = None
    anchor: ArchiveAnchor | None = None
    schedule: KeySchedule | None = None
    agents: dict[str, AgentKey] = field(default_factory=dict)
    agent_next_seq: dict[str, int] = field(default_factory=dict)
    sealed_next_seq: int = 0  # mühürlü kayıtlardan sonraki seq
    next_seq: int = 0  # mühürlü + bekleyen sonrası
    last_ts: datetime | None = None  # en son kayıt/blok zamanı (monoton saat için)
    report: VerificationReport | None = None


# --- Agent kayıtları ---


def load_agent_keys(layout: Layout, schedule: KeySchedule, add) -> dict[str, AgentKey]:
    out: dict[str, AgentKey] = {}
    if not layout.agents.exists():
        return out
    try:
        raw = read_json(layout.agents).get("agents", [])
    except (OSError, ValueError):
        add("agents", "parse", "agents.json okunamadı.")
        return out
    for item in raw:
        try:
            reg = AgentRegistration.model_validate(item)
            pub = crypto.b64d(reg.public_b64)
        except (ValidationError, ValueError):
            add("agents", "parse", "agents.json içinde şema dışı kayıt.")
            continue
        epoch = schedule.by_kid(reg.signer_kid)
        if epoch is None or not crypto.verify(
            epoch.public_raw, crypto.AGENT_REG_SIG_DOMAIN, registration_message(reg), reg.reg_sig_b64
        ):
            add("agents", "registration", f"Agent '{reg.agent_id}' kaydının sunucu imzası geçersiz (sahte agent kaydı).")
            continue
        revoked = None
        if reg.revoked_at is not None:
            rep = schedule.by_kid(reg.revoke_signer_kid or "")
            if rep is None or not crypto.verify(
                rep.public_raw, crypto.AGENT_REG_SIG_DOMAIN, revocation_message(reg), reg.revoke_sig_b64 or ""
            ):
                add("agents", "registration", f"Agent '{reg.agent_id}' iptal kaydının imzası geçersiz.")
            revoked = parse_ts(reg.revoked_at)
        out[reg.agent_id] = AgentKey(pub, revoked)
    return out


def registry_fingerprint(layout: Layout) -> str:
    try:
        return hashlib.sha256(layout.agents.read_bytes()).hexdigest()
    except OSError:
        return "-"


# --- Kayıt kontrolleri ---


def _check_record(rec: EncryptedRecord, schedule: KeySchedule, vfy=crypto.verify) -> tuple[bool, bool]:
    # İmza, saklanan değil YENİDEN HESAPLANAN özet üzerinden doğrulanır: içerik değişirse imza da kırılır.
    recomputed = compute_record_hash(rec)
    hash_ok = recomputed == rec.record_hash
    pub = schedule.for_seq(rec.seq).public_raw
    sig_ok = vfy(pub, crypto.RECORD_SIG_DOMAIN, record_sig_message(recomputed), rec.sig_b64)
    return hash_ok, sig_ok


def _check_agent(rec: EncryptedRecord, agents: dict[str, AgentKey], vfy=crypto.verify) -> str | None:
    """None = sorun yok; aksi halde açıklama."""
    if rec.v != 3:
        return None
    key = agents.get(rec.agent_id or "")
    if key is None:
        return f"seq {rec.seq}: agent '{rec.agent_id}' kayıtlı değil."
    if not vfy(key.public_raw, crypto.AGENT_SIG_DOMAIN, agent_envelope_message(rec), rec.agent_sig_b64 or ""):
        return f"seq {rec.seq}: agent imzası geçersiz (içerik değişmiş veya agent adına sahte kayıt)."
    if key.revoked_at is not None:
        ts = parse_ts(rec.ingested_at)
        if ts is None or ts > key.revoked_at:
            return f"seq {rec.seq}: agent '{rec.agent_id}' iptal edildikten sonra kabul edilmiş."
    return None


def _summarize_block(block: Block, schedule: KeySchedule, agents: dict[str, AgentKey], vfy=crypto.verify) -> BlockSummary:
    """Bağlamdan bağımsız (önbelleğe alınabilir) blok kontrolleri."""
    h = block.header
    idx = h.index
    checks = dict.fromkeys(BLOCK_CHECKS, True)
    issues: list[Issue] = []

    def add(check, detail, seq=None):
        checks[check] = False
        issues.append(Issue(scope="block", check=check, detail=detail, block_index=idx, seq=seq))

    if h.record_count != len(block.records):
        add("sequence", f"Başlıkta {h.record_count} kayıt yazıyor, blokta {len(block.records)} kayıt var (ekleme/silme).")
    for i, rec in enumerate(block.records):
        if rec.seq != h.first_seq + i:
            add("sequence", f"Kayıt #{i} seq={rec.seq}, beklenen {h.first_seq + i} (tekrar/silme/yer değiştirme).", rec.seq)
            break

    spans: dict[str, tuple[int, int]] = {}
    for rec in block.records:
        hash_ok, sig_ok = _check_record(rec, schedule, vfy)
        if not hash_ok:
            add("record_hashes", f"seq {rec.seq}: şifreli içerik/üstveri değiştirilmiş (özet uyuşmuyor).", rec.seq)
        if not sig_ok:
            add("record_signatures", f"seq {rec.seq}: kayıt imzası geçersiz.", rec.seq)
        problem = _check_agent(rec, agents, vfy)
        if problem:
            add("agent_signatures", problem, rec.seq)
        if rec.v == 3:
            aid, aseq = rec.agent_id or "", rec.agent_seq or 0
            if aid in spans:
                first, last = spans[aid]
                if aseq != last + 1:
                    add("agent_sequence", f"Agent '{aid}' sırası blok içinde kopuk: {last} -> {aseq}.", rec.seq)
                spans[aid] = (first, aseq)
            else:
                spans[aid] = (aseq, aseq)

    try:
        leaves = [bytes.fromhex(compute_record_hash(r)) for r in block.records]
        if merkle_root(leaves) != h.merkle_root:
            raise ValueError
    except ValueError:
        add("merkle_root", "Merkle kökü uyuşmuyor: blok içeriği değiştirilmiş, eklenmiş veya silinmiş.")

    recomputed = compute_block_hash(h)
    if recomputed != block.block_hash:
        add("block_hash", "Blok başlık özeti uyuşmuyor (başlık alanları kurcalanmış).")

    epoch = schedule.for_block(idx)
    if h.signer_kid != epoch.kid or not crypto.verify(
        epoch.public_raw, crypto.BLOCK_SIG_DOMAIN, bytes.fromhex(recomputed), block.sig_b64
    ):
        add("block_signature", "Ed25519 blok imzası geçersiz: özetler yeniden hesaplansa bile imza anahtarı olmadan geçilemez.")

    ts = parse_ts(h.timestamp)
    first_ts = last_ts = None
    if ts is None:
        add("timestamps", "Blok zaman damgası geçersiz.")
    for rec in block.records:
        rts = parse_ts(rec.ingested_at)
        if rts is None or (ts is not None and rts > ts) or (last_ts is not None and rts < last_ts):
            add("timestamps", f"seq {rec.seq}: kayıt zamanı geçersiz, blok zamanından sonra veya geriye gidiyor.", rec.seq)
            break
        first_ts = first_ts or rts
        last_ts = rts

    return BlockSummary(
        index=idx,
        block_hash=block.block_hash,
        previous_hash=h.previous_hash,
        first_seq=h.first_seq,
        record_count=h.record_count,
        ts=ts,
        first_rec_ts=first_ts,
        last_rec_ts=last_ts,
        last_record_hash=block.records[-1].record_hash if block.records else None,
        agent_spans=spans,
        checks=checks,
        issues=issues,
    )


def _load_anchor(path: Path, schedule: KeySchedule, add, label: str) -> ArchiveAnchor | None:
    if not path.exists():
        return None
    try:
        anchor = ArchiveAnchor.model_validate(read_json(path))
    except (ValidationError, ValueError, OSError):
        add("archive", "parse", f"{label} okunamadı.")
        return None
    epoch = schedule.by_kid(anchor.signer_kid)
    if epoch is None or not crypto.verify(epoch.public_raw, crypto.ARCHIVE_ANCHOR_SIG_DOMAIN, anchor_message(anchor), anchor.sig_b64):
        add("archive", "signature", f"{label} imzası geçersiz (sahte arşiv çapası).")
        return None
    return anchor


def verify_store(
    root: Path,
    signing_public_raw: bytes,
    trusted_checkpoint: Checkpoint | None = None,
    *,
    cache: VerifyCache | None = None,
    load_blocks: bool = True,
    archive_mode: bool = False,
    now: datetime | None = None,
) -> LoadedState:
    """`signing_public_raw` KÖK imza genel anahtarıdır (init çıktısındaki)."""
    layout = Layout(Path(root))
    issues: list[Issue] = []
    statuses: list[BlockStatus] = []
    state = LoadedState()
    now = now or datetime.now(timezone.utc)
    future_limit = now + FUTURE_TOLERANCE

    def add(scope, check, detail, block_index=None, seq=None):
        issues.append(Issue(scope=scope, check=check, detail=detail, block_index=block_index, seq=seq))

    schedule = load_schedule(layout, signing_public_raw)
    state.schedule = schedule
    for err in schedule.errors:
        add("keys", "rotation", err)
    agents = load_agent_keys(layout, schedule, add)
    state.agents = agents
    ctx = f"{schedule.fingerprint()}|{registry_fingerprint(layout)}"

    # --- Başlangıç noktası: genesis veya arşiv çapası ---
    anchor_path = layout.root / ("opening_anchor.json" if archive_mode else "archive_anchor.json")
    anchor = _load_anchor(anchor_path, schedule, add, "Arşiv çapası")
    state.anchor = anchor
    if anchor is not None:
        start_index = anchor.through_index + 1
        expected_seq = anchor.next_seq
        prev_hash = anchor.head_hash
        prev_block_ts = parse_ts(anchor.last_block_ts)
        prev_rec_ts = parse_ts(anchor.last_record_ts) if anchor.last_record_ts else None
        agent_next = dict(anchor.agent_next_seq)
    else:
        start_index, expected_seq, prev_hash = 0, 0, GENESIS_PREV_HASH
        prev_block_ts = prev_rec_ts = None
        agent_next = {}

    files = list_block_files(layout)
    if not files and anchor is None:
        add("storage", "genesis", "Hiç blok bulunamadı (genesis eksik).")

    def advance_agents(spans: dict[str, tuple[int, int]], scope: str, idx=None, seq=None) -> bool:
        ok = True
        for aid, (first, last) in spans.items():
            exp = agent_next.get(aid, 0)
            if first != exp:
                ok = False
                add(scope, "agent_sequence",
                    f"Agent '{aid}' sırası kopuk: beklenen {exp}, bulunan {first} (agent logu düşürülmüş/tekrarlanmış).",
                    idx, seq)
            agent_next[aid] = last + 1
        return ok

    used_keys: set[str] = set()
    for position, (file_no, path) in enumerate(files):
        try:
            raw = path.read_bytes()
        except OSError as exc:
            add("storage", "read", f"{path.name} okunamadı: {exc}", block_index=file_no)
            continue
        key = f"{hashlib.sha256(raw).hexdigest()}|{ctx}"
        used_keys.add(key)
        summary = cache.entries.get(key) if cache is not None else None
        block = None
        if summary is None or load_blocks:
            try:
                block = Block.model_validate(json.loads(raw.decode("utf-8")))
            except (ValueError, ValidationError, UnicodeDecodeError) as exc:
                add("storage", "parse", f"{path.name} okunamadı / şema dışı: {str(exc)[:200]}", block_index=file_no)
                statuses.append(BlockStatus(block_index=file_no, valid=False, checks=dict.fromkeys(BLOCK_CHECKS, False)))
                prev_hash = "<okunamadı>"
                continue
        if summary is None:
            assert block is not None
            summary = _summarize_block(block, schedule, agents, _verifier(cache))
            if cache is not None:
                cache.entries[key] = summary
                cache.misses += 1
        elif cache is not None:
            cache.hits += 1
        if load_blocks and block is not None:
            state.blocks.append(block)
        state.summaries.append(summary)

        checks = dict(summary.checks)
        issues.extend(summary.issues)
        idx = summary.index

        # Bağlamsal kontroller (önbelleğe alınmaz)
        expected_index = start_index + position
        if not (idx == expected_index == file_no):
            checks["sequence"] = False
            add("block", "sequence", f"Blok numarası tutarsız: beklenen #{expected_index}, dosya #{file_no}, başlık #{idx} (blok silinmiş/taşınmış).", idx)
        if summary.first_seq != expected_seq:
            checks["sequence"] = False
            add("block", "sequence", f"Kayıt sırası kopuk: beklenen ilk seq {expected_seq}, başlıkta {summary.first_seq}.", idx)
        expected_seq = summary.first_seq + summary.record_count

        if summary.previous_hash != prev_hash:
            checks["previous_hash_link"] = False
            add("block", "previous_hash_link", "previous_hash önceki bloğun özetiyle eşleşmiyor (zincir bağı kopuk).", idx)

        if not advance_agents(summary.agent_spans, "block", idx):
            checks["agent_sequence"] = False

        ts = summary.ts
        if ts is not None:
            if prev_block_ts is not None and ts < prev_block_ts:
                checks["timestamps"] = False
                add("block", "timestamps", "Blok zaman damgası önceki bloktan eski.", idx)
            if ts > future_limit:
                checks["timestamps"] = False
                add("block", "timestamps", "Blok zaman damgası gelecekte (sunucu saati ileri alınmış olabilir).", idx)
            prev_block_ts = ts
        if summary.first_rec_ts is not None and prev_rec_ts is not None and summary.first_rec_ts < prev_rec_ts:
            checks["timestamps"] = False
            add("block", "timestamps", "Kayıt zamanları önceki bloğun kayıtlarına göre geriye gidiyor.", idx)
        if summary.last_rec_ts is not None:
            prev_rec_ts = summary.last_rec_ts

        prev_hash = summary.block_hash
        statuses.append(BlockStatus(block_index=idx, valid=all(checks.values()), checks=checks))

    if cache is not None:  # artık diskte olmayan blokların özetlerini at
        for stale in set(cache.entries) - used_keys:
            del cache.entries[stale]

    sealed = sum(s.record_count for s in state.summaries)
    state.sealed_next_seq = expected_seq
    height = start_index + len(state.summaries)

    # --- Arşiv modu: kapanış çapasıyla eşleşme ---
    if archive_mode:
        closing = _load_anchor(layout.root / "closing_anchor.json", schedule, add, "Kapanış çapası")
        if closing is None:
            add("archive", "missing", "closing_anchor.json yok veya geçersiz.")
        else:
            if closing.through_index != height - 1 or closing.head_hash != prev_hash or closing.next_seq != expected_seq:
                add("archive", "mismatch", "Arşivdeki bloklar kapanış çapasıyla eşleşmiyor (arşiv eksik/değiştirilmiş).")
            try:
                manifest_bytes = (layout.root / "manifest.json").read_bytes()
                if hashlib.sha256(manifest_bytes).hexdigest() != closing.manifest_sha256:
                    add("archive", "manifest", "manifest.json kapanış çapasındaki özetle eşleşmiyor.")
                for name, digest in json.loads(manifest_bytes).get("blocks", {}).items():
                    fp = layout.blocks / name
                    if not fp.exists() or hashlib.sha256(fp.read_bytes()).hexdigest() != digest:
                        add("archive", "manifest", f"{name} manifestteki özetle eşleşmiyor veya eksik.")
            except (OSError, ValueError):
                add("archive", "manifest", "manifest.json okunamadı.")
        state.agent_next_seq = agent_next
        state.next_seq = expected_seq
        state.report = _report(state, issues, statuses, len(files), sealed, True, True, schedule, anchor, agent_next)
        return state

    # --- Bekleyen kayıtlar ---
    pending_ok = True
    pending_hashes: dict[int, str] = {}
    for line_no, line in enumerate(read_pending_lines(layout)):
        try:
            rec = EncryptedRecord.model_validate_json(line)
        except ValidationError:
            pending_ok = False
            add("pending", "parse", f"pending.jsonl satır {line_no + 1} bozuk.")
            continue
        state.pending.append(rec)
        pending_hashes[rec.seq] = rec.record_hash
        hash_ok, sig_ok = _check_record(rec, schedule, _verifier(cache))
        if not hash_ok or not sig_ok:
            pending_ok = False
            add("pending", "record_integrity", f"Bekleyen kayıt seq {rec.seq}: özet veya imza geçersiz.", seq=rec.seq)
        problem = _check_agent(rec, agents, _verifier(cache))
        if problem:
            pending_ok = False
            add("pending", "agent_signatures", problem, seq=rec.seq)
        if rec.v == 3 and not advance_agents(
            {rec.agent_id or "": (rec.agent_seq or 0, rec.agent_seq or 0)}, "pending", seq=rec.seq
        ):
            pending_ok = False
        if rec.seq != expected_seq:
            pending_ok = False
            add("pending", "sequence", f"Bekleyen kayıtlarda sıra kopuk: beklenen seq {expected_seq}, bulunan {rec.seq} (kayıt silinmiş/eklenmiş).", seq=rec.seq)
        rts = parse_ts(rec.ingested_at)
        if rts is None or (prev_rec_ts is not None and rts < prev_rec_ts):
            pending_ok = False
            add("pending", "timestamps", f"Bekleyen kayıt seq {rec.seq}: zaman damgası geriye gidiyor.", seq=rec.seq)
        elif rts > future_limit:
            pending_ok = False
            add("pending", "timestamps", f"Bekleyen kayıt seq {rec.seq}: zaman damgası gelecekte.", seq=rec.seq)
        else:
            prev_rec_ts = rts
        expected_seq = rec.seq + 1

    state.next_seq = expected_seq
    state.agent_next_seq = agent_next
    state.last_ts = max([t for t in (prev_rec_ts, prev_block_ts) if t is not None], default=None)

    # --- Checkpoint (kuyruk kesme tespiti) ---
    def record_hash_at(seq: int) -> str | None:
        if seq in pending_hashes:
            return pending_hashes[seq]
        if anchor is not None and seq == anchor.next_seq - 1:
            return anchor.last_record_hash
        for s in reversed(state.summaries):
            if s.first_seq <= seq < s.first_seq + s.record_count:
                if seq == s.first_seq + s.record_count - 1:
                    return s.last_record_hash
                try:
                    blk = Block.model_validate(read_json(layout.block_path(s.index)))
                    return blk.records[seq - s.first_seq].record_hash
                except (OSError, ValueError, ValidationError, IndexError):
                    return None
        return None

    def block_hash_at(index: int) -> str | None:
        if anchor is not None and index == anchor.through_index:
            return anchor.head_hash
        pos = index - start_index
        if 0 <= pos < len(state.summaries):
            return state.summaries[pos].block_hash
        return None

    archived_until = anchor.through_index if anchor else -1

    def check_cp(cp: Checkpoint, label: str) -> bool:
        ok = True
        keys = [e for e in schedule.for_height(cp.height) if e.kid == cp.signer_kid]
        if not keys or not crypto.verify(keys[0].public_raw, crypto.CHECKPOINT_SIG_DOMAIN, checkpoint_message(cp), cp.sig_b64):
            add("checkpoint", "signature", f"{label} imzası geçersiz.")
            return False
        if cp.height > height:
            ok = False
            add("checkpoint", "truncation", f"{label} {cp.height} blok bildiriyor, diskte {height} blok var: zincirin sonu silinmiş!")
        elif cp.height > 0 and cp.height - 1 >= archived_until and block_hash_at(cp.height - 1) != cp.head_hash:
            ok = False
            add("checkpoint", "head_mismatch", f"{label} içindeki blok #{cp.height - 1} özeti diskteki ile uyuşmuyor.")
        if cp.next_seq > expected_seq:
            ok = False
            add("checkpoint", "truncation", f"{label} {cp.next_seq} kayıt bildiriyor, diskte {expected_seq} kayıt var: kayıt(lar) silinmiş!")
        elif cp.next_seq > 0 and (anchor is None or cp.next_seq >= anchor.next_seq):
            if record_hash_at(cp.next_seq - 1) != cp.last_record_hash:
                ok = False
                add("checkpoint", "head_mismatch", f"{label} son kayıt özeti (seq {cp.next_seq - 1}) diskteki ile uyuşmuyor.")
        return ok

    checkpoint_ok = True
    if layout.checkpoint.exists():
        try:
            state.checkpoint = Checkpoint.model_validate(read_json(layout.checkpoint))
            checkpoint_ok = check_cp(state.checkpoint, "Yerel checkpoint")
        except (ValueError, ValidationError):
            checkpoint_ok = False
            add("checkpoint", "parse", "checkpoint.json okunamadı.")
    else:
        checkpoint_ok = False
        add("checkpoint", "missing", "checkpoint.json eksik (silinmiş olabilir).")

    if trusted_checkpoint is not None:
        checkpoint_ok = check_cp(trusted_checkpoint, "Harici (güvenilir) checkpoint") and checkpoint_ok

    state.report = _report(state, issues, statuses, len(files), sealed, checkpoint_ok, pending_ok, schedule, anchor, agent_next)
    return state


def _report(state, issues, statuses, total_files, sealed, checkpoint_ok, pending_ok, schedule, anchor, agent_next) -> VerificationReport:
    return VerificationReport(
        valid=not issues,
        root_signing_kid=schedule.root.kid,
        current_signing_kid=schedule.current.kid,
        archived_through=anchor.through_index if anchor else None,
        checked_at=utc_now_iso(),
        total_blocks=total_files,
        sealed_records=sealed,
        pending_records=len(state.pending),
        checkpoint_ok=checkpoint_ok,
        pending_ok=pending_ok,
        issues=issues,
        block_statuses=statuses,
        agents=dict(agent_next),
    )
