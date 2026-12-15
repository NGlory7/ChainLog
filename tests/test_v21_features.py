"""v2.1: agent (kaynakta şifreleme), token iptali, anahtar rotasyonu, arşiv, artımlı doğrulama,
saat güvenliği ve denetçi tarafı arama."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from chainlog import crypto
from chainlog.admin import AdminError, archive_blocks, rotate_auditor_key, rotate_signing_key, verify_archive
from chainlog.agent.config import load_config, render_config
from chainlog.agent.core import Agent, FatalAgentError, create_identity, make_envelope, normalize_event
from chainlog.agent.redact import Redactor
from chainlog.agent.sources import FileSource, parse_journal_entry, parse_line, parse_windows_events
from chainlog.api import Settings, create_app
from chainlog.keyring import AgentRegistry, AuthStore, load_server_keys
from chainlog.ledger import AgentRejected, ClockError, Ledger
from chainlog.models import AgentEnvelope, EncryptedRecord, LogInput
from chainlog.records import compute_record_hash, record_sig_message
from chainlog.search import Query, load_auditor_keys, search, update_index
from chainlog.storage import ServerRunning, acquire_server_lock, atomic_write_bytes, release_server_lock
from chainlog.verifier import VerifyCache, verify_store

from .conftest import AUDITOR_PW, FAST_PBKDF2, FAST_SCRYPT, SERVER_PW, build_chain, log

NEW_PW = "new-server-passphrase-x"
NEW_AUD_PW = "new-auditor-passphrase-x"


def _checks(report) -> set[str]:
    return {f"{i.scope}:{i.check}" for i in report.issues}


def _reload(env):
    return load_server_keys(env.layout, SERVER_PW)


# --- Agent yardımcıları ---


def _agent_setup(env, tmp_path: Path, mode="app", files=None):
    state = tmp_path / "agent" / "state"
    pub = create_identity(state)
    logf = tmp_path / "app.log"
    logf.write_text("", encoding="utf-8")
    cfg_path = tmp_path / "agent" / "agent.toml"
    agent_id = "ag_test01"
    cfg_path.write_text(render_config(
        agent_id, "test", mode, "http://127.0.0.1:8000", crypto.b64e(env.keys.root),
        crypto.b64e(env.keys.auditor_public_raw), "state", "shop", files or [str(logf)], [], [], ["System"], "INFO",
    ), encoding="utf-8")
    keys = _reload(env)
    AgentRegistry(env.layout, keys).register(agent_id, pub, "test")
    token = AuthStore(env.layout, keys).issue("agent", agent_id=agent_id)
    app = create_app(Settings(data_dir=env.layout.root, keys=keys, auto_seal_seconds=0))
    client = TestClient(app)
    client.headers["Authorization"] = f"Bearer {token}"
    cfg = load_config(cfg_path)
    cfg.heartbeat_seconds = 10**6
    return cfg, client, app, logf, token


def test_agent_end_to_end_source_encryption(env, tmp_path):
    cfg, client, app, logf, _ = _agent_setup(env, tmp_path)
    agent = Agent(cfg, client=client)
    agent.sync_config()
    agent.collect()  # ilk çalıştırma: dosya sonundan başlar (geçmiş alınmaz)
    with open(logf, "a", encoding="utf-8") as fh:
        fh.write("2026-12-15T10:00:00Z ERROR ödeme başarısız password=hunter2 kart 4111 1111 1111 1111\n")
        fh.write('{"level":"warn","msg":"yavaş sorgu","user":"ayşe","token":"abc"}\n')
        fh.write("yarım satır")  # henüz bitmemiş satır okunmaz
    res = agent.once()
    assert res["read"] == 2 and res["sent"] == 2 and res["queued"] == 0
    assert agent.state.receipts == 2

    ledger: Ledger = app.state.ledger
    state = ledger.load()
    assert state.report.valid and state.report.agents == {"ag_test01": 2}
    recs = [r for r in state.pending if r.v == 3]
    assert len(recs) == 2
    # Sunucu diskinde ve kuyrukta düz metin yok
    blob = "".join(p.read_text(encoding="utf-8", errors="ignore") for p in env.layout.root.rglob("*") if p.is_file())
    spool = (cfg.state_dir / "spool.jsonl").read_text(encoding="utf-8") if (cfg.state_dir / "spool.jsonl").exists() else ""
    for needle in ("ödeme", "hunter2", "yavaş", "ayşe"):
        assert needle not in blob and needle not in spool
    # Denetçi çözer; sırlar maskelenmiş
    keys = load_auditor_keys([env.auditor_key], lambda p: AUDITOR_PW)
    from chainlog.search import decrypt_record

    first = decrypt_record(keys, recs[0])
    assert first["level"] == "ERROR" and "hunter2" not in first["message"] and "[REDACTED" in first["message"]
    assert "4111" not in first["message"]
    second = decrypt_record(keys, recs[1])
    assert second["level"] == "WARNING" and second["message"] == "yavaş sorgu"
    assert second["metadata"]["token"] == "abc"  # yapılandırılmış alan adı 'token' -> değer metin değil, maskelenmez
    # yarım satır tamamlanınca okunur
    with open(logf, "a", encoding="utf-8") as fh:
        fh.write(" tamamlandı\n")
    assert agent.once()["sent"] == 1


def test_agent_spool_survives_server_outage(env, tmp_path):
    cfg, client, app, logf, token = _agent_setup(env, tmp_path)
    agent = Agent(cfg, client=client)
    agent.collect()

    class Down:
        def post(self, *a, **k):
            raise ConnectionError("sunucu kapalı")

        get = post

    agent._client = Down()
    with open(logf, "a", encoding="utf-8") as fh:
        fh.write("INFO bir\nINFO iki\n")
    agent.collect()
    with pytest.raises(ConnectionError):
        agent.flush()
    assert len(agent.state.spool_lines()) == 2
    # Yeni süreç (çökme sonrası) aynı kuyruktan devam eder
    agent2 = Agent(cfg, client=client)
    agent2.sync_config()
    assert agent2.flush() == 2 and agent2.state.spool_lines() == []
    assert app.state.ledger.verify().valid


def test_envelope_rejections(env, tmp_path):
    cfg, client, app, logf, _ = _agent_setup(env, tmp_path)
    ledger: Ledger = app.state.ledger
    from chainlog.agent.core import load_identity

    key = load_identity(cfg.state_dir)
    aud = env.keys.auditor_public_raw
    env0 = make_envelope(key, "ag_test01", 0, aud, LogInput(source="s", event_type="e", message="m"))
    with pytest.raises(AgentRejected) as e:
        ledger.ingest_envelope(env0, "ag_other")
    assert e.value.code == "agent_mismatch"
    bad = env0.model_copy(update={"ct_b64": env0.ct_b64[:-4] + "AAAA"})
    with pytest.raises(AgentRejected) as e:
        ledger.ingest_envelope(bad, "ag_test01")
    assert e.value.code == "bad_signature"
    gap = make_envelope(key, "ag_test01", 5, aud, LogInput(source="s", event_type="e", message="m"))
    with pytest.raises(AgentRejected) as e:
        ledger.ingest_envelope(gap, "ag_test01")
    assert e.value.code == "gap" and e.value.expected_agent_seq == 0
    r1 = ledger.ingest_envelope(env0, "ag_test01")
    assert ledger.ingest_envelope(env0, "ag_test01")["duplicate"] is True  # idempotent yeniden gönderim
    assert r1["seq"] == 0
    # Saat sapması
    late = make_envelope(key, "ag_test01", 1, aud, LogInput(source="s", event_type="e", message="m"))
    late = late.model_copy(update={"sent_at": (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()})
    from chainlog.records import agent_envelope_message

    late.agent_sig_b64 = crypto.sign(key, crypto.AGENT_SIG_DOMAIN, agent_envelope_message(late))
    with pytest.raises(AgentRejected) as e:
        ledger.ingest_envelope(late, "ag_test01")
    assert e.value.code == "clock_skew"
    # Bilinmeyen denetçi anahtarı
    other = crypto.ed25519_public_raw(crypto.generate_signing_key())  # 32 bayt, X25519 olarak da geçerli
    wrong = make_envelope(key, "ag_test01", 1, other, LogInput(source="s", event_type="e", message="m"))
    with pytest.raises(AgentRejected) as e:
        ledger.ingest_envelope(wrong, "ag_test01")
    assert e.value.code == "unknown_kid"
    # İptal edilen agent
    ledger.registry.revoke("ag_test01")
    ok = make_envelope(key, "ag_test01", 1, aud, LogInput(source="s", event_type="e", message="m"))
    with pytest.raises(AgentRejected) as e:
        ledger.ingest_envelope(ok, "ag_test01")
    assert e.value.code == "revoked"
    assert ledger.verify().valid  # iptalden ÖNCEKİ kayıt geçerli kalır


def test_agent_api_requires_agent_token(env, tmp_path):
    cfg, client, app, logf, token = _agent_setup(env, tmp_path)
    keys = _reload(env)
    ingest = AuthStore(env.layout, keys).issue("ingestor")
    c = TestClient(app)
    assert c.get("/api/agent/config", headers={"Authorization": f"Bearer {ingest}"}).status_code == 403
    # agent token'ı başka uç noktaları kullanamaz
    assert c.post("/api/logs", json={"source": "s", "event_type": "e", "message": "m"},
                  headers={"Authorization": f"Bearer {token}"}).status_code == 403
    assert c.get("/api/chain", headers={"Authorization": f"Bearer {token}"}).status_code == 403


def _forge_pending(env, mutate):
    """Sunucu imza anahtarına sahip KÖTÜ NİYETLİ sunucuyu simüle eder: bekleyen kayıtları
    değiştirip seq'leri yeniden numaralar ve tüm sunucu imzalarını yeniden atar."""
    lines = [EncryptedRecord.model_validate_json(l) for l in env.layout.pending.read_text(encoding="utf-8").splitlines() if l]
    recs = mutate(lines)
    keys = _reload(env)
    out = []
    first = recs[0].seq if recs else 0
    for i, r in enumerate(recs):
        r = r.model_copy(update={"seq": first + i})
        h = compute_record_hash(r)
        out.append(r.model_copy(update={"record_hash": h, "sig_b64": crypto.sign(keys.signing_key, crypto.RECORD_SIG_DOMAIN, record_sig_message(h))}))
    atomic_write_bytes(env.layout.pending, "".join(r.model_dump_json() + "\n" for r in out).encode())
    from chainlog.ledger import _write_checkpoint

    _write_checkpoint(env.layout, keys, height=1, head_hash=Ledger(env.layout.root, keys).load().summaries[-1].block_hash,
                      next_seq=out[-1].seq + 1, last_record_hash=out[-1].record_hash)


def test_malicious_server_cannot_drop_or_forge_agent_logs(env, tmp_path):
    cfg, client, app, logf, _ = _agent_setup(env, tmp_path)
    agent = Agent(cfg, client=client)
    agent.collect()
    with open(logf, "a", encoding="utf-8") as fh:
        fh.write("INFO a\nERROR saldırı izi\nINFO c\n")
    agent.once()
    assert app.state.ledger.verify().valid

    # 1) Sunucu agent'ın bir logunu sessizce düşürür (her şeyi yeniden imzalasa bile)
    _forge_pending(env, lambda rs: [r for r in rs if r.agent_seq != 1])
    rep = verify_store(env.layout.root, env.keys.root).report
    assert not rep.valid and "pending:agent_sequence" in _checks(rep)


def test_malicious_server_cannot_forge_agent_record(env, tmp_path):
    cfg, client, app, logf, _ = _agent_setup(env, tmp_path)
    agent = Agent(cfg, client=client)
    agent.collect()
    with open(logf, "a", encoding="utf-8") as fh:
        fh.write("INFO gerçek\n")
    agent.once()

    def forge(rs):
        fake_key = crypto.generate_signing_key()
        fake = make_envelope(fake_key, "ag_test01", 1, env.keys.auditor_public_raw, LogInput(source="s", event_type="e", message="uydurma"))
        r = rs[0].model_copy(update={**fake.model_dump(exclude={"v"}), "v": 3})
        return rs + [r]

    _forge_pending(env, forge)
    rep = verify_store(env.layout.root, env.keys.root).report
    assert "pending:agent_signatures" in _checks(rep)


def test_agent_detects_tampered_receipt(env, tmp_path):
    cfg, client, app, logf, _ = _agent_setup(env, tmp_path)
    agent = Agent(cfg, client=client)
    agent.sync_config()
    agent.collect()
    with open(logf, "a", encoding="utf-8") as fh:
        fh.write("INFO x\n")
    agent.collect()

    class Liar:
        def __init__(self, real):
            self.real = real

        def get(self, *a, **k):
            return self.real.get(*a, **k)

        def post(self, *a, **k):
            r = self.real.post(*a, **k)
            body = r.json()
            body["accepted"][0]["record_hash"] = "00" * 32

            class R:
                status_code = 200

                def json(self_inner):
                    return body

            return R()

    agent._client = Liar(client)
    with pytest.raises(FatalAgentError):
        agent.flush()


# --- Token yönetimi ---


def test_token_revoke_and_expiry_live(env):
    keys = _reload(env)
    store = AuthStore(env.layout, keys)
    adm = store.issue("admin")
    aud = store.issue("auditor")
    app = create_app(Settings(data_dir=env.layout.root, keys=keys, auto_seal_seconds=0))
    c = TestClient(app)
    H = lambda t: {"Authorization": f"Bearer {t}"}
    assert c.get("/api/verify", headers=H(aud)).status_code == 200
    tid = next(t["id"] for t in c.get("/api/tokens", headers=H(adm)).json() if t["role"] == "auditor" and not t.get("revoked_at") and t.get("label") == "")
    assert "hash" not in c.get("/api/tokens", headers=H(adm)).json()[0]
    # Sunucu açıkken CLI (ayrı süreç) iptal eder -> sunucu dosya değişikliğini görür
    time.sleep(0.01)
    AuthStore(env.layout, keys).revoke(tid)
    assert c.get("/api/verify", headers=H(aud)).status_code == 401
    # Süresi dolmuş token
    store2 = AuthStore(env.layout, keys)
    tok = store2.issue("auditor", ttl_days=1)
    for t in store2.items:
        if t["role"] == "auditor" and t.get("expires_at"):
            t["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    store2._save()
    assert c.get("/api/verify", headers=H(tok)).status_code == 401
    # auth.json kurcalanırsa sunucu herkesi reddeder (fail-closed)
    data = json.loads(env.layout.auth.read_text(encoding="utf-8"))
    data["tokens"][1]["role"] = "admin"  # auditor token kendini admin yapmaya çalışır
    env.layout.auth.write_text(json.dumps(data), encoding="utf-8")
    assert c.get("/api/whoami", headers=H(adm)).status_code == 401


# --- Anahtar rotasyonu ---


def test_signing_key_rotation(env, monkeypatch):
    ledger = Ledger(env.layout.root, env.keys)
    build_chain(ledger, sizes=(2, 2), pending=1)
    root = env.keys.root
    res = rotate_signing_key(env.layout, SERVER_PW, NEW_PW, FAST_SCRYPT)
    assert res["from_height"] == 4  # bekleyen kayıt eski anahtarla mühürlendi (genesis + 3 blok)
    with pytest.raises(Exception):
        load_server_keys(env.layout, SERVER_PW)  # eski parola/anahtar artık yok
    keys2 = load_server_keys(env.layout, NEW_PW)
    assert keys2.signing_kid != env.keys.signing_kid and keys2.root == root
    l2 = Ledger(env.layout.root, keys2)
    l2.ingest(log(99))
    l2.seal()
    rep = verify_store(env.layout.root, root).report
    assert rep.valid and rep.current_signing_kid == keys2.signing_kid
    # Token'lar yeni anahtarla yeniden mühürlendi
    AuthStore(env.layout, keys2)

    # Saldırı: ele geçirilmiş ESKİ anahtarla rotasyon sonrası blok imzalamak
    from chainlog.ledger import _build_block

    state = l2.load()
    old_keys = env.keys
    l2.ingest(log(100))
    pend = l2.load().pending
    forged = _build_block(old_keys, index=state.summaries[-1].index + 1, previous_hash=state.summaries[-1].block_hash,
                          first_seq=pend[0].seq, records=pend)
    env.layout.block_path(forged.header.index).write_text(forged.model_dump_json(), encoding="utf-8")
    rep = verify_store(env.layout.root, root).report
    assert "block:block_signature" in _checks(rep)
    env.layout.block_path(forged.header.index).unlink()

    # Saldırı: rotasyon geçmişini keyring'den silmek -> sessizce geçmez
    kr = json.loads(env.layout.keyring.read_text(encoding="utf-8"))
    kr["signing_history"] = []
    env.layout.keyring.write_text(json.dumps(kr), encoding="utf-8")
    assert not verify_store(env.layout.root, root).report.valid


def test_rotation_refused_while_server_running(env):
    acquire_server_lock(env.layout)
    try:
        with pytest.raises(ServerRunning):
            rotate_signing_key(env.layout, SERVER_PW, NEW_PW, FAST_SCRYPT)
        with pytest.raises(ServerRunning):
            acquire_server_lock(env.layout)  # ikinci sunucu aynı klasörü açamaz
    finally:
        release_server_lock(env.layout)


def test_auditor_key_rotation(env, tmp_path):
    ledger = Ledger(env.layout.root, env.keys)
    build_chain(ledger, sizes=(2,))
    new_path = tmp_path / "offline" / "auditor_key_2.json"
    res = rotate_auditor_key(env.layout, SERVER_PW, NEW_AUD_PW, new_path, FAST_PBKDF2)
    keys2 = _reload(env)
    assert keys2.auditor_kid == res["new_kid"] and keys2.accepts_auditor_kid(res["old_kid"])
    l2 = Ledger(env.layout.root, keys2)
    l2.ingest(log(5))
    l2.seal()
    pw = {env.auditor_key: AUDITOR_PW, new_path: NEW_AUD_PW}
    keys = load_auditor_keys([env.auditor_key, new_path], lambda p: pw[p])
    idx = update_index(env.layout.root, env.keys.root, keys, tmp_path / "idx.json")
    assert [r["log"]["message"][:7] for r in idx.rows] == ["giriş #", "giriş #", "giriş #"]
    assert {r.get("error") for r in idx.rows} == {None}
    # Yalnızca yeni anahtarla: eski loglar okunamaz (kripto-imha)
    only_new = load_auditor_keys([new_path], lambda p: NEW_AUD_PW)
    rows = update_index(env.layout.root, env.keys.root, only_new, tmp_path / "idx2.json").rows
    assert sum(1 for r in rows if "error" in r) == 2
    with pytest.raises(AdminError):
        rotate_auditor_key(env.layout, SERVER_PW, NEW_AUD_PW + "x", env.layout.root / "inside.json", FAST_PBKDF2)


# --- Arşiv / saklama ---


def test_archive_and_verify(env, tmp_path):
    ledger = Ledger(env.layout.root, env.keys)
    build_chain(ledger, sizes=(2, 3, 1, 2), pending=1)
    keys = load_auditor_keys([env.auditor_key], lambda p: AUDITOR_PW)
    update_index(env.layout.root, env.keys.root, keys, tmp_path / "idx.json")  # arşivden önce indeksle
    arch = tmp_path / "archive1"
    dry = archive_blocks(env.layout, SERVER_PW, arch, through_index=2, dry_run=True)
    assert dry["archived"] == 3 and not arch.exists()
    archive_blocks(env.layout, SERVER_PW, arch, through_index=2)
    assert not env.layout.block_path(0).exists() and env.layout.block_path(3).exists()
    rep = verify_store(env.layout.root, env.keys.root).report
    assert rep.valid and rep.archived_through == 2
    assert verify_archive(arch, env.keys.root).report.valid
    assert "wrapped_signing_key" not in (arch / "keyring.json").read_text(encoding="utf-8")
    # Defter arşiv sonrası çalışmaya devam eder
    l2 = Ledger(env.layout.root, env.keys)
    l2.ingest(log(50))
    l2.seal()
    assert l2.verify().valid
    # İkinci arşiv önceki çapaya zincirlenir
    arch2 = tmp_path / "archive2"
    archive_blocks(env.layout, SERVER_PW, arch2, through_index=4)
    assert verify_store(env.layout.root, env.keys.root).report.valid
    assert verify_archive(arch2, env.keys.root).report.valid
    # Arama arşivlenmiş kayıtları hâlâ bulur
    res = update_index(env.layout.root, env.keys.root, keys, tmp_path / "idx.json")
    assert [r["seq"] for r in res.rows][:3] == [0, 1, 2]
    # Saldırılar
    blk = next((arch / "blocks").iterdir())
    data = json.loads(blk.read_text(encoding="utf-8"))
    data["header"]["timestamp"] = "2000-01-01T00:00:00+00:00"
    blk.write_text(json.dumps(data), encoding="utf-8")
    assert not verify_archive(arch, env.keys.root).report.valid
    env.layout.archive_anchor.unlink()  # çapayı silmek -> genesis yok, zincir başı kopuk
    assert not verify_store(env.layout.root, env.keys.root).report.valid


def test_archive_refuses_tampered_ledger_and_keeps_head(env, tmp_path):
    ledger = Ledger(env.layout.root, env.keys)
    build_chain(ledger, sizes=(1,))
    with pytest.raises(AdminError):
        archive_blocks(env.layout, SERVER_PW, tmp_path / "a", through_index=1)  # son blok arşivlenemez
    res = archive_blocks(env.layout, SERVER_PW, tmp_path / "a", older_than_days=30)
    assert res["archived"] == 0
    p = env.layout.block_path(1)
    p.write_text(p.read_text(encoding="utf-8").replace('"record_count": 1', '"record_count": 2'), encoding="utf-8")
    with pytest.raises(AdminError):
        archive_blocks(env.layout, SERVER_PW, tmp_path / "b", through_index=0)


# --- Artımlı doğrulama ---


def test_incremental_verification_cache(env):
    ledger = Ledger(env.layout.root, env.keys)
    build_chain(ledger, sizes=(3, 3, 3))
    cache = VerifyCache()
    verify_store(env.layout.root, env.keys.root, cache=cache, load_blocks=False)
    assert cache.misses == 4 and cache.hits == 0
    verify_store(env.layout.root, env.keys.root, cache=cache, load_blocks=False)
    assert cache.hits == 4
    # İçerik değişirse (mtime korunsa bile) önbellek kullanılmaz ve kurcalama yakalanır
    p = env.layout.block_path(2)
    st = os.stat(p)
    data = json.loads(p.read_text(encoding="utf-8"))
    data["records"][0]["ct_b64"] = data["records"][0]["ct_b64"][::-1]
    p.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
    rep = verify_store(env.layout.root, env.keys.root, cache=cache, load_blocks=False).report
    assert not rep.valid and "block:record_hashes" in _checks(rep)


def test_chain_pagination(env):
    ledger = Ledger(env.layout.root, env.keys)
    build_chain(ledger, sizes=(1,) * 6)
    page = ledger.chain_page(limit=3)
    assert [b["header"]["index"] for b in page["blocks"]] == [4, 5, 6]
    page2 = ledger.chain_page(limit=3, before=4)
    assert [b["header"]["index"] for b in page2["blocks"]] == [1, 2, 3]


# --- Saat güvenliği ---


class _Clock:
    def __init__(self, t):
        self.t = t

    def now(self, tz=None):
        return self.t


def test_monotonic_clock(env, monkeypatch):
    import chainlog.ledger as L

    ledger = Ledger(env.layout.root, env.keys)
    base = datetime.now(timezone.utc)
    clock = _Clock(base)

    class FakeDT(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock.t

    monkeypatch.setattr(L, "datetime", FakeDT)
    a = ledger.ingest(log(1))
    clock.t = base - timedelta(seconds=1)  # küçük NTP düzeltmesi: yutulur
    b = ledger.ingest(log(2))
    assert b.ingested_at > a.ingested_at
    clock.t = base - timedelta(minutes=10)  # büyük geri sıçrama: reddedilir
    with pytest.raises(ClockError):
        ledger.ingest(log(3))
    assert ledger.clock_status == "regression"
    clock.t = base + timedelta(seconds=5)
    ledger.ingest(log(4))
    monkeypatch.undo()
    assert ledger.verify().valid


def test_future_timestamps_detected(env):
    ledger = Ledger(env.layout.root, env.keys)
    build_chain(ledger, sizes=(2,))
    # Doğrulayıcının saati, defterin yazıldığı andan 1 saat geride: kayıtlar "gelecekte" görünür
    rep = verify_store(env.layout.root, env.keys.root, now=datetime.now(timezone.utc) - timedelta(hours=1)).report
    assert "block:timestamps" in _checks(rep)


# --- Kaynak ayrıştırıcıları ve maskeleme ---


def test_redaction():
    r = Redactor()
    out = r.text("login password=Sup3r! user=ali Authorization: Bearer abcdefghijkl1234 card 4111-1111-1111-1111 id 1234567890123")
    assert "Sup3r" not in out and "abcdefghijkl1234" not in out and "4111" not in out
    assert "1234567890123" in out  # Luhn geçmeyen sayı maskelenmez
    assert "clk_adm_" not in r.text("token clk_adm_" + "A" * 43)
    off = Redactor(enabled=False)
    assert off.text("password=x") == "password=x"


def test_file_source_rotation(tmp_path):
    f = tmp_path / "a.log"
    f.write_text("eski\n", encoding="utf-8")
    src = FileSource("s", [str(tmp_path / "*.log")], "app")
    src.initialize(backfill=False)
    assert src.poll(10) == []
    with open(f, "a", encoding="utf-8") as fh:
        fh.write("yeni 1\n")
    assert [e["message"] for e, _ in src.poll(10)] == ["yeni 1"]
    f.write_text("döndürüldü\n", encoding="utf-8")  # rotation: dosya küçüldü/değişti
    assert [e["message"] for e, _ in src.poll(10)] == ["döndürüldü"]
    (tmp_path / "b.log").write_text("ikinci dosya\n", encoding="utf-8")  # sonradan gelen dosya baştan
    assert [e["message"] for e, _ in src.poll(10)] == ["ikinci dosya"]


def test_parsers():
    ev = parse_line('{"level":"error","message":"x","timestamp":"2026-01-01T00:00:00Z","k":1}', "app")
    assert ev["level"] == "ERROR" and ev["occurred_at"].startswith("2026") and ev["metadata"] == {"k": 1}
    assert parse_line("2026-12-15 10:00:00 WARN disk", "app")["level"] == "WARNING"
    xml = ("<Events><Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
           "<Provider Name='Microsoft-Windows-Eventlog'/><EventID>1102</EventID><Level>4</Level>"
           "<Keywords>0x4020000000000000</Keywords><TimeCreated SystemTime='2026-12-15T08:00:00Z'/>"
           "<EventRecordID>77</EventRecordID><Computer>pc</Computer></System>"
           "<RenderingInfo Culture='tr-TR'><Message>Denetim günlüğü temizlendi.</Message></RenderingInfo></Event></Events>")
    [(rid, e)] = parse_windows_events(xml, "Security")
    assert rid == 77 and e["event_type"] == "LOG_CLEARED" and e["level"] == "CRITICAL"
    j = parse_journal_entry({"MESSAGE": [104, 105], "PRIORITY": "3", "SYSLOG_IDENTIFIER": "sshd",
                             "__REALTIME_TIMESTAMP": "1797321654006000", "_PID": "1"})
    assert j["message"] == "hi" and j["level"] == "ERROR" and j["source"] == "sshd"


def test_normalize_event_truncates_instead_of_dropping():
    li = normalize_event({"message": "x" * 9000, "metadata": {"big": "y" * 10000, "n": 1}}, Redactor())
    assert len(li.message) <= 8000 and len(crypto.canonical_json(li.metadata)) <= 4096


def test_app_mode_requires_app_sources(env, tmp_path):
    from chainlog.agent.sources import SourceError, build_sources

    cfg, *_ = _agent_setup(env, tmp_path)
    cfg.app.files = []
    with pytest.raises(SourceError):
        build_sources(cfg)


def test_plain_http_to_remote_refused(tmp_path):
    from chainlog.agent.config import ConfigError, validate_server_url

    validate_server_url("http://127.0.0.1:8000")
    validate_server_url("https://logs.example.com")
    with pytest.raises(ConfigError):
        validate_server_url("http://logs.example.com")


# --- Arama ---


def test_search_index_encrypted_and_filters(env, tmp_path):
    ledger = Ledger(env.layout.root, env.keys)
    ledger.ingest(LogInput(source="auth", level="WARNING", event_type="LOGIN_FAIL", message="ali için hatalı parola"))
    ledger.ingest(LogInput(source="db", level="ERROR", event_type="QUERY", message="zaman aşımı"))
    ledger.ingest(LogInput(source="auth", level="INFO", event_type="LOGIN", message="ayşe giriş yaptı"))
    ledger.seal()
    ledger.ingest(LogInput(source="auth", level="CRITICAL", event_type="LOCKOUT", message="ali kilitlendi"))
    keys = load_auditor_keys([env.auditor_key], lambda p: AUDITOR_PW)
    idx_path = tmp_path / "idx.json"
    res = update_index(env.layout.root, env.keys.root, keys, idx_path)
    assert res.added == 3 and len(res.pending_rows) == 1
    assert "ali" not in idx_path.read_text(encoding="utf-8")  # indeks dosyası şifreli
    rows = res.rows + res.pending_rows
    assert [h["seq"] for h in search(rows, Query(text="ALI".lower()))] == [0, 3]
    assert [h["seq"] for h in search(rows, Query(level="ERROR"))] == [1, 3]
    assert [h["seq"] for h in search(rows, Query(source="auth", level="WARNING"))] == [0, 3]
    assert search(rows, Query(regex=r"ay[şs]e"))[0]["seq"] == 2
    # Artımlı: ikinci çalıştırmada yeni kayıt yoksa hiçbir şey çözülmez
    assert update_index(env.layout.root, env.keys.root, keys, idx_path).added == 0
    # İndeks veri klasörüne yazılamaz
    from chainlog.search import SearchError

    with pytest.raises(SearchError):
        update_index(env.layout.root, env.keys.root, keys, env.layout.root / "idx.json")


def test_cli_agents_token_and_search(env, tmp_path, monkeypatch, capsys):
    from chainlog.cli import main as cli_main

    monkeypatch.setenv("CHAINLOG_PASSPHRASE", SERVER_PW)
    monkeypatch.setenv("CHAINLOG_AUDITOR_PASSPHRASE", AUDITOR_PW)
    d = str(env.layout.root)
    pub = crypto.b64e(crypto.ed25519_public_raw(crypto.generate_signing_key()))
    assert cli_main(["agents", "--data-dir", d, "add", "--id", "ag_cli", "--pubkey", pub, "--label", "x"]) == 0
    out = capsys.readouterr().out
    assert "clk_age_" in out
    assert cli_main(["token", "--data-dir", d, "issue", "--role", "auditor", "--ttl-days", "7"]) == 0
    capsys.readouterr()
    cli_main(["token", "--data-dir", d, "list"])
    listing = capsys.readouterr().out
    tid = next(line.split()[0] for line in listing.splitlines() if "auditor" in line and "süreli" in line)
    assert cli_main(["token", "--data-dir", d, "revoke", tid]) == 0
    cli_main(["agents", "--data-dir", d, "revoke", "--id", "ag_cli"])
    assert "iptal edildi" in capsys.readouterr().out
    ledger = Ledger(env.layout.root, _reload(env))
    build_chain(ledger, sizes=(2,))
    root = crypto.b64e(env.keys.root)
    assert cli_main(["search", "--data-dir", d, "--pubkey", root, "--auditor-key", str(env.auditor_key),
                     "--index", str(tmp_path / "i.json"), "--text", "giriş #1"]) == 0
    assert "eşleşen: 1" in capsys.readouterr().out
    assert cli_main(["verify", "--data-dir", d, "--pubkey", root]) == 0


def test_group_commit_batch(env, tmp_path):
    cfg, client, app, logf, _ = _agent_setup(env, tmp_path)
    ledger: Ledger = app.state.ledger
    from chainlog.agent.core import load_identity

    key = load_identity(cfg.state_dir)
    aud = env.keys.auditor_public_raw
    envs = [make_envelope(key, "ag_test01", i, aud, LogInput(source="s", event_type="e", message=f"m{i}")) for i in range(5)]
    envs.append(make_envelope(key, "ag_test01", 9, aud, LogInput(source="s", event_type="e", message="boşluk")))
    before = env.layout.pending.read_text(encoding="utf-8").count("\n")
    receipts, err = ledger.ingest_envelopes(envs, "ag_test01")
    assert [r["agent_seq"] for r in receipts] == [0, 1, 2, 3, 4]
    assert isinstance(err, AgentRejected) and err.code == "gap"
    assert env.layout.pending.read_text(encoding="utf-8").count("\n") == before + 5  # tek yazmada 5 kayıt
    state = ledger.load()
    assert state.report.valid and state.checkpoint.next_seq == 5 and state.report.agents == {"ag_test01": 5}


def test_demo_restore_with_agent_records(env, tmp_path):
    """Regresyon: demo yedeği agents.json'u içermediği için agent kayıtlı defterde geri yükleme reddediliyordu."""
    from chainlog.demo import DemoLab

    cfg, client, app, logf, _ = _agent_setup(env, tmp_path)
    ledger: Ledger = app.state.ledger
    lab = DemoLab(ledger)
    from chainlog.agent.core import load_identity

    key = load_identity(cfg.state_dir)
    envs = [make_envelope(key, "ag_test01", i, env.keys.auditor_public_raw, LogInput(source="s", event_type="e", message=f"m{i}")) for i in range(3)]
    ledger.ingest_envelopes(envs, "ag_test01")
    ledger.seal()
    from chainlog.models import TamperRequest

    lab.tamper(TamperRequest(action="forge_rehash", block_index=1, record_pos=1))
    assert not ledger.verify().valid
    assert lab.restore().valid
    assert not (env.layout.root / "demo_snapshot" / "agents.json").samefile(env.layout.agents)
