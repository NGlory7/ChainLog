"""Defter güvenliği ve v1 denetimindeki her bulgu için regresyon testleri."""

from __future__ import annotations

import json
import shutil

import pytest

from chainlog import crypto
from chainlog.cli import main as cli_main
from chainlog.demo import DemoLab
from chainlog.keyring import KeyringError, create_keyring, load_auditor_private, load_server_keys
from chainlog.ledger import ChainTampered, Ledger, LedgerError, PendingFull
from chainlog.models import Checkpoint, LogInput, TamperRequest
from chainlog.records import record_aad
from chainlog.storage import read_json, read_pending_lines
from chainlog.verifier import verify_store

from .conftest import AUDITOR_PW, FAST_PBKDF2, FAST_SCRYPT, SERVER_PW, build_chain, log


def checks(report, idx):
    return next(s for s in report.block_statuses if s.block_index == idx).checks


# --- Gizlilik ---


def test_nothing_on_disk_reveals_plaintext_or_decryption_key(env):
    ledger = Ledger(env.layout.root, env.keys)
    secret = "GIZLI-PAROLA-SIZINTISI-1234"
    ledger.ingest(log(message=secret, source="hassas-servis", metadata={"ip": "10.9.8.7"}))
    ledger.seal()
    ledger.ingest(log(message=secret))
    blob = b"".join(p.read_bytes() for p in env.layout.root.rglob("*") if p.is_file())
    for needle in (secret, "hassas-servis", "10.9.8.7", AUDITOR_PW, SERVER_PW):
        assert needle.encode() not in blob
    # Denetçi özel anahtarı veri klasörünün içinde değil
    assert not any(p.name == env.auditor_key.name for p in env.layout.root.rglob("*"))


def test_server_cannot_decrypt_only_auditor_can(env):
    ledger = Ledger(env.layout.root, env.keys)
    rec = ledger.ingest(log(message="yalnızca denetçi okur"))
    aad = record_aad(rec.seq, rec.ingested_at, rec.kid)
    auditor = load_auditor_private(env.auditor_key, AUDITOR_PW)
    pt = json.loads(crypto.ecies_decrypt(auditor, rec.epk_b64, rec.nonce_b64, rec.ct_b64, aad))
    assert pt["message"] == "yalnızca denetçi okur"
    assert not hasattr(env.keys, "auditor_private")
    with pytest.raises(KeyringError):
        load_auditor_private(env.auditor_key, "yanlis-parola-xx")


def test_auditor_key_cannot_live_in_data_dir(tmp_path):
    from chainlog.storage import Layout
    layout = Layout(tmp_path / "d")
    layout.root.mkdir()
    with pytest.raises(KeyringError):
        create_keyring(layout, SERVER_PW, AUDITOR_PW, layout.root / "a.json", FAST_SCRYPT, FAST_PBKDF2)


def test_swapped_auditor_public_key_is_rejected(env):
    """Saldırgan keyring'deki denetçi anahtarını kendi anahtarıyla değiştirirse sunucu açılmaz."""
    kr = read_json(env.layout.keyring)
    other_layout_root = env.root / "other"
    from chainlog.storage import Layout
    ol = Layout(other_layout_root)
    ol.root.mkdir()
    other = create_keyring(ol, SERVER_PW, AUDITOR_PW, env.root / "evil.json", FAST_SCRYPT, FAST_PBKDF2)
    kr["auditor_public_b64"] = crypto.b64e(other.auditor_public_raw)
    env.layout.keyring.write_text(json.dumps(kr))
    with pytest.raises(KeyringError, match="bağı"):
        load_server_keys(env.layout, SERVER_PW)


def test_wrong_server_passphrase_and_missing_keyring(env):
    with pytest.raises(KeyringError):
        load_server_keys(env.layout, "yanlis-parola-uzun")
    env.layout.keyring.unlink()  # v1 bulgu #7: sessizce yeni anahtar üretilmemeli
    with pytest.raises(KeyringError, match="sessizce"):
        load_server_keys(env.layout, SERVER_PW)


# --- Bütünlük: v1 bulguları ---


def _lab(env, **kw):
    ledger = Ledger(env.layout.root, env.keys, **kw)
    return ledger, DemoLab(ledger)


@pytest.mark.parametrize(
    "action,block,expect",
    [
        ("modify_ciphertext", 1, {"record_hashes", "merkle_root", "record_signatures"}),
        ("delete_record", 1, {"sequence", "merkle_root"}),
        ("duplicate_record", 1, {"sequence", "merkle_root"}),  # bulgu #1
        ("modify_timestamp", 1, {"block_hash", "block_signature"}),
        ("forge_rehash", 1, {"record_signatures", "block_signature"}),
    ],
)
def test_tamper_detected(env, action, block, expect):
    ledger, lab = _lab(env)
    build_chain(ledger, sizes=(3, 2))
    res = lab.tamper(TamperRequest(action=action, block_index=block, record_pos=0))
    rep = ledger.verify()
    assert res["verification"]["valid"] is False and not rep.valid
    failed = {k for k, v in checks(rep, block).items() if not v}
    assert expect <= failed, failed
    if action == "forge_rehash":
        assert checks(rep, block)["merkle_root"] and checks(rep, block)["block_hash"]
        assert not checks(rep, block + 1)["previous_hash_link"]
    assert lab.restore().valid


def test_delete_middle_block_detected(env):
    ledger, lab = _lab(env)
    build_chain(ledger, sizes=(2, 2, 2))
    lab.tamper(TamperRequest(action="delete_block", block_index=1))
    rep = ledger.verify()
    assert not rep.valid
    assert not checks(rep, 2)["sequence"] and not checks(rep, 2)["previous_hash_link"]


def test_truncate_tail_detected_by_checkpoint(env):
    """Bulgu #2: son blok silinince v1 'geçerli' diyordu."""
    ledger, lab = _lab(env)
    build_chain(ledger, sizes=(2, 2))
    lab.tamper(TamperRequest(action="truncate_tail"))
    rep = ledger.verify()
    assert not rep.valid and not rep.checkpoint_ok
    assert all(s.valid for s in rep.block_statuses)  # kalan bloklar kendi içinde tutarlı
    # Sonraki ingest checkpoint'teki kanıtı silmemeli
    ledger.ingest(log(99))
    assert not ledger.verify().checkpoint_ok


def test_external_checkpoint_catches_rollback_of_local_checkpoint(env):
    ledger = Ledger(env.layout.root, env.keys)
    build_chain(ledger, sizes=(2,))
    old_cp = env.layout.checkpoint.read_bytes()
    old_blocks = env.root / "old_blocks"
    shutil.copytree(env.layout.blocks, old_blocks)
    build_chain(ledger, sizes=(2,))
    trusted = Checkpoint.model_validate(read_json(env.layout.checkpoint))  # harici tanığa gönderildi
    # Saldırgan: son bloğu sil + eski (geçerli imzalı) checkpoint'i geri koy
    env.layout.block_path(2).unlink()
    env.layout.checkpoint.write_bytes(old_cp)
    assert verify_store(env.layout.root, env.keys.signing_public_raw).report.valid  # yerelde görünmez (sınırlama)
    rep = verify_store(env.layout.root, env.keys.signing_public_raw, trusted).report
    assert not rep.valid and not rep.checkpoint_ok


def test_pending_deletion_detected(env):
    """Bulgu #5: bekleyen kayıt silinip sonra imzalanabiliyordu."""
    ledger, lab = _lab(env)
    build_chain(ledger, sizes=(2,), pending=3)
    lab.tamper(TamperRequest(action="delete_pending", record_pos=1))
    rep = ledger.verify()
    assert not rep.valid and not rep.pending_ok
    with pytest.raises(ChainTampered):  # bulgu #8: bozuk defter mühürlenmez
        ledger.seal()
    # Son bekleyen kayıt silinirse (sıra boşluğu yok) checkpoint yakalar
    assert lab.restore().valid
    lab.tamper(TamperRequest(action="delete_pending", record_pos=99))
    rep = ledger.verify()
    assert not rep.valid and not rep.checkpoint_ok


def test_disk_tamper_seen_by_running_instance_and_not_erased(env):
    """Bulgu #4: doğrulama diski okumalı; sonraki yazma kanıtı silmemeli."""
    ledger = Ledger(env.layout.root, env.keys)
    build_chain(ledger, sizes=(2,))
    path = env.layout.block_path(1)
    data = read_json(path)
    data["header"]["timestamp"] = "2020-01-01T00:00:00.000000+00:00"
    path.write_text(json.dumps(data))
    assert not ledger.verify().valid
    ledger.ingest(log(5))
    assert read_json(path)["header"]["timestamp"].startswith("2020")
    assert not ledger.verify().valid


def test_forged_unsigned_pending_record_detected(env):
    ledger = Ledger(env.layout.root, env.keys)
    rec = ledger.ingest(log(0))
    fake = rec.model_copy(update={"seq": 1})
    from chainlog.records import compute_record_hash
    fake = fake.model_copy(update={"record_hash": compute_record_hash(fake)})
    with open(env.layout.pending, "a") as fh:
        fh.write(fake.model_dump_json() + "\n")
    rep = ledger.verify()
    assert not rep.valid and not rep.pending_ok


def test_restore_drops_no_pending_and_refuses_bad_snapshot(env):
    """Bulgu #9 ve #10."""
    ledger, lab = _lab(env)
    build_chain(ledger, sizes=(2,), pending=3)
    lab.tamper(TamperRequest(action="modify_timestamp", block_index=1))
    rep = lab.restore()
    assert rep.valid and rep.pending_records == 3
    # Yedek de bozulursa geri yükleme reddedilir
    snap_block = lab.snapshot_root / "blocks" / "00000001.json"
    d = read_json(snap_block)
    d["header"]["timestamp"] = "2020-01-01T00:00:00+00:00"
    snap_block.write_text(json.dumps(d))
    lab.tamper(TamperRequest(action="modify_ciphertext", block_index=1))
    from chainlog.demo import DemoError
    with pytest.raises(DemoError):
        lab.restore()


def test_crash_between_block_write_and_pending_clear_recovers(env):
    ledger = Ledger(env.layout.root, env.keys)
    build_chain(ledger, sizes=(), pending=3)
    before = env.layout.pending.read_bytes()
    ledger.seal()
    env.layout.pending.write_bytes(before)  # çökme simülasyonu: pending temizlenmemiş
    ledger2 = Ledger(env.layout.root, env.keys)
    assert ledger2.verify().valid
    assert read_pending_lines(env.layout) == []
    assert ledger2.ingest(log(9)).seq == 3


def test_blocks_are_never_overwritten(env):
    from chainlog.storage import write_new_json
    with pytest.raises(FileExistsError):
        write_new_json(env.layout.block_path(0), {})


def test_limits_and_autoseal(env):
    ledger = Ledger(env.layout.root, env.keys, max_pending=2, block_max_records=2)
    ledger.ingest(log(0))
    ledger.ingest(log(1))
    assert ledger.should_autoseal()
    with pytest.raises(PendingFull):
        ledger.ingest(log(2))
    ledger.seal()
    with pytest.raises(LedgerError):
        ledger.seal()
    with pytest.raises(ValueError):
        LogInput(source="s", event_type="e", message="m", metadata={"x": "a" * 5000})


def test_cli_verify_and_decrypt(env, capsys, monkeypatch):
    ledger = Ledger(env.layout.root, env.keys)
    build_chain(ledger, sizes=(2,), pending=1)
    pub = crypto.b64e(env.keys.signing_public_raw)
    assert cli_main(["verify", "--data-dir", str(env.layout.root), "--pubkey", pub]) == 0
    monkeypatch.setenv("CHAINLOG_AUDITOR_PASSPHRASE", AUDITOR_PW)
    out = env.root / "plain.jsonl"
    cli_main(["decrypt", "--data-dir", str(env.layout.root), "--pubkey", pub,
              "--auditor-key", str(env.auditor_key), "--include-pending", "--out", str(out)])
    rows = [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines()]
    assert [r["seq"] for r in rows] == [0, 1, 2] and rows[0]["log"]["message"].startswith("giriş")
    # Yanlış (saldırgan) genel anahtarla doğrulama başarısız
    evil = crypto.b64e(crypto.ed25519_public_raw(crypto.generate_signing_key()))
    assert cli_main(["verify", "--data-dir", str(env.layout.root), "--pubkey", evil]) == 1
