"""ChainLog agent çekirdeği.

Akış (her olay için):
  kaynak -> maskeleme -> LogInput doğrulama -> ECIES ile DENETÇİYE şifreleme -> agent imzası
  -> şifreli kuyruğa (spool) fsync'li ekleme -> imleç ilerletme -> sunucuya gönderim
  -> imzalı makbuzun doğrulanması -> kuyruktan silme

Güvenlik özellikleri:
- Kaynakta şifreleme: sunucu, ağ ve kuyruk dosyası yalnızca şifreli metin görür.
- Agent imzası: sunucu agent adına log uyduramaz; doğrulayıcı agent başına kesintisiz sırayı
  denetler, bu yüzden sunucu agent logunu sessizce düşüremez.
- Makbuz doğrulama: sunucunun döndürdüğü record_hash agent tarafında yeniden hesaplanır ve
  sunucu imzası sabitlenmiş kök anahtar zincirine göre doğrulanır.
- En az bir kez teslim: imleç yalnızca şifreli olay kuyruğa yazıldıktan sonra ilerler.
- Kalp atışı / başlangıç / durma olayları: agent'ın susturulması defterde boşluk olarak görünür.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import signal
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from .. import __version__, crypto
from ..models import AgentEnvelope, EncryptedRecord, LogInput, MAX_METADATA_BYTES
from ..records import agent_aad, agent_envelope_message, compute_record_hash, receipt_message
from ..schedule import KeySchedule
from ..storage import append_line, atomic_write_bytes, atomic_write_json, read_json
from .config import AgentConfig
from .protect import protection_method, read_secret, write_secret
from .redact import Redactor
from .sources import Source, SourceError, build_sources

log = logging.getLogger("chainlog.agent")

KEY_FILE = "agent_key.bin"
TOKEN_FILE = "token.bin"
STATE_FILE = "state.json"
SPOOL_FILE = "spool.jsonl"
RECEIPTS_FILE = "receipts.jsonl"
ENV_TOKEN = "CHAINLOG_AGENT_TOKEN"


class AgentError(Exception):
    pass


class FatalAgentError(AgentError):
    """Yeniden denemenin anlamı olmayan durum (iptal edilmiş agent, sıra boşluğu, sahte makbuz)."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def new_agent_id() -> str:
    # Opak kimlik: defterde görünür olduğundan makine adı vb. sızdırmaz
    return "ag_" + secrets.token_hex(6)


# --- Kimlik ---


def create_identity(state_dir: Path, machine_scope: bool = False) -> str:
    state_dir.mkdir(parents=True, exist_ok=True)
    path = state_dir / KEY_FILE
    if path.exists():
        raise AgentError(f"{path} zaten var; mevcut agent anahtarı üzerine yazılmaz.")
    key = Ed25519PrivateKey.generate()
    from cryptography.hazmat.primitives import serialization

    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    write_secret(path, raw, machine_scope)
    return crypto.b64e(crypto.ed25519_public_raw(key))


def load_identity(state_dir: Path) -> Ed25519PrivateKey:
    path = state_dir / KEY_FILE
    if not path.exists():
        raise FatalAgentError(f"Agent anahtarı yok ({path}). Önce `python -m chainlog agent init` çalıştırın.")
    return Ed25519PrivateKey.from_private_bytes(read_secret(path))


def store_token(state_dir: Path, token: str, machine_scope: bool = False) -> None:
    if not token.startswith("clk_age_"):
        raise AgentError("Bu bir agent token'ı değil (clk_age_ ile başlamalı).")
    write_secret(state_dir / TOKEN_FILE, token.encode("utf-8"), machine_scope)


def load_token(state_dir: Path) -> str:
    env = os.environ.get(ENV_TOKEN)
    if env:
        return env
    path = state_dir / TOKEN_FILE
    if not path.exists():
        raise FatalAgentError(f"Agent token'ı yok. `python -m chainlog agent set-token` ile kaydedin veya {ENV_TOKEN} verin.")
    return read_secret(path).decode("utf-8")


# --- Zarf ---


def _fit_metadata(meta: dict[str, Any]) -> dict[str, Any]:
    """metadata 4096 bayt sınırını aşarsa büyük alanlardan başlayarak kırpar (log reddedilmez)."""
    meta = dict(meta)
    while len(crypto.canonical_json(meta)) > MAX_METADATA_BYTES and meta:
        biggest = max(meta, key=lambda k: len(crypto.canonical_json(meta[k])))
        val = meta[biggest]
        if isinstance(val, str) and len(val) > 64:
            meta[biggest] = val[: len(val) // 2] + "…"
        else:
            meta.pop(biggest)
            meta["_truncated"] = True
    return meta


def normalize_event(ev: dict[str, Any], redactor: Redactor) -> LogInput:
    msg = redactor.text(str(ev.get("message") or "(boş)"))
    if len(msg) > 8000:
        msg = msg[:7980] + " …[kırpıldı]"
    meta = _fit_metadata(redactor.value(ev.get("metadata") or {}))
    data = {
        "source": str(ev.get("source") or "unknown")[:128],
        "level": ev.get("level", "INFO"),
        "event_type": str(ev.get("event_type") or "LOG")[:128],
        "actor": redactor.text(str(ev.get("actor") or "system"))[:128],
        "message": msg,
        "metadata": meta,
    }
    if ev.get("occurred_at"):
        data["occurred_at"] = str(ev["occurred_at"])[:64]
    try:
        return LogInput(**data)
    except ValidationError:
        data["level"] = "INFO"
        data["metadata"] = {"_invalid_metadata": True}
        return LogInput(**data)


def make_envelope(
    key: Ed25519PrivateKey, agent_id: str, agent_seq: int, auditor_pub: bytes, log_input: LogInput
) -> AgentEnvelope:
    kid = crypto.key_id(auditor_pub)
    enc = crypto.ecies_encrypt(auditor_pub, crypto.canonical_json(log_input.model_dump()), agent_aad(agent_id, agent_seq, kid))
    env = AgentEnvelope(agent_id=agent_id, agent_seq=agent_seq, sent_at=utc_now(), kid=kid, agent_sig_b64="", **enc)
    env.agent_sig_b64 = crypto.sign(key, crypto.AGENT_SIG_DOMAIN, agent_envelope_message(env))
    return env


def verify_receipt(receipt: dict[str, Any], env: AgentEnvelope, schedule: KeySchedule) -> None:
    """Sunucu makbuzu: (1) zarfın birebir deftere girdiğini (record_hash yeniden hesaplanır),
    (2) sabitlenmiş kök anahtar zincirinden bir anahtarla imzalandığını doğrular."""
    if receipt.get("agent_id") != env.agent_id or receipt.get("agent_seq") != env.agent_seq:
        raise FatalAgentError("Makbuz başka bir zarfa ait.")
    rec = EncryptedRecord(
        v=3, seq=receipt["seq"], ingested_at=receipt["ingested_at"], kid=env.kid, epk_b64=env.epk_b64,
        nonce_b64=env.nonce_b64, ct_b64=env.ct_b64, agent_id=env.agent_id, agent_seq=env.agent_seq,
        sent_at=env.sent_at, agent_sig_b64=env.agent_sig_b64, record_hash="", sig_b64="",
    )
    if compute_record_hash(rec) != receipt.get("record_hash"):
        raise FatalAgentError("Makbuzdaki record_hash zarfla eşleşmiyor: sunucu içeriği değiştirmiş olabilir!")
    epoch = schedule.by_kid(receipt.get("signer_kid", ""))
    if epoch is None or not crypto.verify(epoch.public_raw, crypto.RECEIPT_SIG_DOMAIN, receipt_message(receipt), receipt.get("sig_b64", "")):
        raise FatalAgentError("Makbuz imzası sabitlenmiş sunucu anahtarıyla doğrulanamadı (sahte sunucu?).")


# --- Durum ve kuyruk ---


class AgentState:
    def __init__(self, state_dir: Path, agent_id: str) -> None:
        self.dir = state_dir
        self.path = state_dir / STATE_FILE
        self.spool = state_dir / SPOOL_FILE
        data = read_json(self.path) if self.path.exists() else {}
        if data and data.get("agent_id") != agent_id:
            raise FatalAgentError("state.json başka bir agent kimliğine ait.")
        self.agent_id = agent_id
        self.next_agent_seq: int = data.get("next_agent_seq", 0)
        self.acked_upto: int = data.get("acked_upto", 0)  # Bu değerin altındaki agent_seq'ler sunucuda
        self.cursors: dict[str, Any] = data.get("cursors", {})
        self.last_receipt: dict[str, Any] | None = data.get("last_receipt")
        self.receipts: int = data.get("receipts", 0)
        self.last_heartbeat: float = 0.0
        self._recover_from_spool()

    def _recover_from_spool(self) -> None:
        """Çökme: olay kuyruğa yazıldı ama state.json güncellenmedi -> kuyruğun son satırı esastır."""
        lines = self.spool_lines()
        if lines:
            last = lines[-1]
            if last["next"] > self.next_agent_seq:
                self.next_agent_seq = last["next"]
                self.cursors = last["cur"]

    def save(self) -> None:
        atomic_write_json(self.path, {
            "agent_id": self.agent_id, "next_agent_seq": self.next_agent_seq, "acked_upto": self.acked_upto,
            "cursors": self.cursors, "last_receipt": self.last_receipt, "receipts": self.receipts,
        })

    def spool_lines(self) -> list[dict[str, Any]]:
        if not self.spool.exists():
            return []
        out = []
        for ln in self.spool.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                try:
                    out.append(json.loads(ln))
                except ValueError:
                    log.error("Kuyrukta bozuk satır atlandı.")
        return out

    def spool_bytes(self) -> int:
        return self.spool.stat().st_size if self.spool.exists() else 0

    def append(self, env: AgentEnvelope, cursors: dict[str, Any]) -> None:
        append_line(self.spool, json.dumps({"env": env.model_dump(), "next": env.agent_seq + 1, "cur": cursors},
                                           ensure_ascii=False, separators=(",", ":")))

    def compact(self) -> None:
        keep = [ln for ln in self.spool_lines() if ln["env"]["agent_seq"] >= self.acked_upto]
        atomic_write_bytes(self.spool, "".join(json.dumps(x, ensure_ascii=False, separators=(",", ":")) + "\n" for x in keep).encode("utf-8"))


# --- Agent ---


class Agent:
    def __init__(self, cfg: AgentConfig, client: Any = None) -> None:
        self.cfg = cfg
        self.key = load_identity(cfg.state_dir)
        self.state = AgentState(cfg.state_dir, cfg.id)
        self.redactor = Redactor(cfg.redact_enabled, cfg.redact_patterns)
        self.sources: list[Source] = build_sources(cfg)
        for s in self.sources:
            if s.id in self.state.cursors:
                s.cursor = self.state.cursors[s.id]
        self.schedule = KeySchedule.build(cfg.server_root_raw, [])
        self._client = client
        self.stop_event = threading.Event()
        self.stats = {"read": 0, "sent": 0, "redacted": 0, "errors": 0}
        self.fatal: str | None = None

    # HTTP
    def client(self):
        if self._client is None:
            import httpx

            self._client = httpx.Client(
                base_url=self.cfg.server.rstrip("/"),
                verify=self.cfg.ca_file or True,
                timeout=30,
                headers={"Authorization": f"Bearer {load_token(self.cfg.state_dir)}",
                         "User-Agent": f"chainlog-agent/{__version__}"},
            )
        return self._client

    def sync_config(self) -> dict[str, Any]:
        r = self.client().get("/api/agent/config")
        if r.status_code in (401, 403):
            raise FatalAgentError(f"Sunucu agent token'ını reddetti (HTTP {r.status_code}): iptal edilmiş olabilir.")
        r.raise_for_status()
        data = r.json()
        if data.get("root_signing_public_b64") != self.cfg.server_root_public_b64:
            raise FatalAgentError("Sunucunun kök imza anahtarı sabitlenen anahtarla eşleşmiyor (yanlış/sahte sunucu?).")
        sched = KeySchedule.build(self.cfg.server_root_raw, data.get("signing_history", []))
        if sched.errors:
            raise FatalAgentError("Sunucunun anahtar rotasyon zinciri doğrulanamadı: " + "; ".join(sched.errors))
        self.schedule = sched
        if data.get("current_auditor_kid") != self.cfg.auditor_kid:
            log.warning("Sunucunun güncel denetçi anahtarı (%s) sabitlenen anahtardan (%s) farklı. Loglar sabitlenen "
                        "anahtara şifrelenmeye devam ediyor; rotasyon yapıldıysa yapılandırmadaki "
                        "auditor_public_b64 değerini güncelleyin.", data.get("current_auditor_kid"), self.cfg.auditor_kid)
        return data

    # Toplama
    def _emit(self, ev: dict[str, Any], source_id: str | None, cursor: dict[str, Any] | None) -> None:
        before = self.redactor.count
        li = normalize_event(ev, self.redactor)
        self.stats["redacted"] += self.redactor.count - before
        env = make_envelope(self.key, self.cfg.id, self.state.next_agent_seq, self.cfg.auditor_public_raw, li)
        cursors = dict(self.state.cursors)
        if source_id is not None and cursor is not None:
            cursors[source_id] = cursor
        self.state.append(env, cursors)  # ÖNCE kuyruğa (fsync), SONRA imleç
        self.state.next_agent_seq += 1
        self.state.cursors = cursors

    def agent_event(self, event_type: str, message: str, level: str = "INFO", **meta: Any) -> None:
        self._emit({
            "source": "chainlog-agent", "level": level, "event_type": event_type, "message": message,
            "metadata": {"mode": self.cfg.mode, "version": __version__, "host": socket.gethostname(),
                         "sources": [s.describe() for s in self.sources], **meta},
        }, None, None)
        self.state.save()

    def collect(self) -> int:
        if self.state.spool_bytes() > self.cfg.spool_max_mb * 1024 * 1024:
            log.warning("Kuyruk %d MB sınırında; sunucuya ulaşılana kadar okuma durduruldu (imleçler ilerlemez, log kaybı yok).",
                        self.cfg.spool_max_mb)
            return 0
        n = 0
        for src in self.sources:
            try:
                src.initialize(self.cfg.backfill)
                for ev, cur in src.poll(self.cfg.batch_size):
                    if ev is None:  # filtrelenen olay: yalnızca imleç
                        self.state.cursors = {**self.state.cursors, src.id: cur}
                        continue
                    self._emit(ev, src.id, cur)
                    n += 1
                self.state.cursors = {**self.state.cursors, src.id: src.cursor}
            except SourceError as err:
                self.stats["errors"] += 1
                log.error("Kaynak %s okunamadı: %s", src.describe(), err)
        self.stats["read"] += n
        self.state.save()
        return n

    # Gönderim
    def flush(self) -> int:
        lines = [ln for ln in self.state.spool_lines() if ln["env"]["agent_seq"] >= self.state.acked_upto]
        sent = 0
        while lines and not self.fatal:
            batch = lines[: self.cfg.batch_size]
            envs = [AgentEnvelope.model_validate(ln["env"]) for ln in batch]
            r = self.client().post("/api/agent/ingest", json={"envelopes": [e.model_dump() for e in envs]})
            if r.status_code in (401, 403):
                raise FatalAgentError(f"Sunucu agent token'ını reddetti (HTTP {r.status_code}).")
            if r.status_code not in (200, 409, 503):
                r.raise_for_status()
            body = r.json()
            by_seq = {e.agent_seq: e for e in envs}
            for receipt in body.get("accepted", []):
                env = by_seq.get(receipt.get("agent_seq"))
                if env is None:
                    raise FatalAgentError("Sunucu gönderilmeyen bir zarf için makbuz döndürdü.")
                verify_receipt(receipt, env, self.schedule)
                self.state.acked_upto = max(self.state.acked_upto, env.agent_seq + 1)
                self.state.last_receipt = receipt
                self.state.receipts += 1
                append_line(self.cfg.state_dir / RECEIPTS_FILE, json.dumps(receipt, separators=(",", ":")))
                sent += 1
            err = body.get("error")
            if err:
                code = err.get("code")
                expected = body.get("expected_agent_seq", 0)
                if code == "duplicate" and expected > self.state.acked_upto:
                    log.warning("Sunucu agent_seq < %d olanları zaten kabul ettiğini bildirdi; kuyruktan düşülüyor "
                                "(doğrulayıcı boşluk varsa yakalar).", expected)
                    self.state.acked_upto = expected
                elif code in ("clock_skew", "unavailable"):
                    log.warning("Sunucu geçici olarak reddetti (%s): %s", code, err.get("detail"))
                    break
                else:
                    raise FatalAgentError(f"Sunucu reddetti ({code}): {err.get('detail')}")
            self.state.save()
            self.state.compact()
            lines = [ln for ln in self.state.spool_lines() if ln["env"]["agent_seq"] >= self.state.acked_upto]
            if err and not body.get("accepted"):
                break
        self.stats["sent"] += sent
        return sent

    def once(self) -> dict[str, Any]:
        self.sync_config()
        read = self.collect()
        sent = self.flush()
        return {"read": read, "sent": sent, "queued": len(self.state.spool_lines()), "redacted": self.stats["redacted"]}

    def run(self) -> None:
        def _stop(*_):
            self.stop_event.set()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, _stop)
            except (ValueError, OSError):
                pass
        backoff = 1.0
        try:
            self.sync_config()
        except FatalAgentError:
            raise
        except Exception as err:  # noqa: BLE001 - sunucu kapalı olabilir; kuyrukta biriktir
            log.warning("Sunucuya ulaşılamadı (%s); loglar şifreli kuyrukta biriktiriliyor.", err)
        self.agent_event("AGENT_START", f"ChainLog agent başladı ({self.cfg.mode} modu).",
                         protection=protection_method(), redaction=self.cfg.redact_enabled)
        self.state.last_heartbeat = time.monotonic()
        while not self.stop_event.is_set():
            try:
                self.collect()
                if time.monotonic() - self.state.last_heartbeat >= self.cfg.heartbeat_seconds:
                    self.agent_event("AGENT_HEARTBEAT", "Agent çalışıyor.", queued=len(self.state.spool_lines()),
                                     **{k: v for k, v in self.stats.items()})
                    self.state.last_heartbeat = time.monotonic()
                self.flush()
                backoff = 1.0
                self.stop_event.wait(self.cfg.poll_seconds)
            except FatalAgentError as err:
                self.fatal = str(err)
                log.critical("Agent durdu: %s", err)
                raise
            except Exception as err:  # noqa: BLE001
                self.stats["errors"] += 1
                log.warning("Gönderim başarısız (%s); %.0f sn sonra yeniden denenecek. Loglar kuyrukta güvende.", err, backoff)
                self.stop_event.wait(backoff)
                backoff = min(backoff * 2, 300)
        self.agent_event("AGENT_STOP", "ChainLog agent durduruldu.", level="WARNING")
        try:
            self.flush()
        except Exception as err:  # noqa: BLE001
            log.warning("Son gönderim yapılamadı (%s); kuyruk bir sonraki başlatmada gönderilir.", err)

    def status(self) -> dict[str, Any]:
        return {
            "agent_id": self.cfg.id,
            "mode": self.cfg.mode,
            "server": self.cfg.server,
            "sources": [s.describe() for s in self.sources],
            "next_agent_seq": self.state.next_agent_seq,
            "acked_upto": self.state.acked_upto,
            "queued": len(self.state.spool_lines()),
            "receipts": self.state.receipts,
            "last_receipt_seq": (self.state.last_receipt or {}).get("seq"),
            "secret_protection": protection_method(),
            "auditor_kid": self.cfg.auditor_kid,
        }
