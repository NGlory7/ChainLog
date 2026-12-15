"""Çevrimdışı yönetim işlemleri: anahtar rotasyonu ve saklama süresine göre arşivleme.

Hepsi sunucu KAPALIYKEN çalışır (veri klasöründeki .server.lock kontrol edilir) ve işlem
sonunda defteri kök genel anahtarla yeniden doğrular; doğrulama geçmezse işlem geri alınır
veya hata verir.

- İmza anahtarı rotasyonu: eski anahtar yeni anahtarı imzalar (zincir). Doğrulayıcı yalnızca
  kök anahtarı sabitler. Eski anahtar dosyadan silinir: ele geçirilse bile rotasyondan SONRAKİ
  bloklar için kullanılamaz (verifier blok/seq aralığına göre anahtar seçer).
- Denetçi anahtarı rotasyonu: yeni loglar yeni anahtara şifrelenir; eski loglar eski anahtar
  dosyasıyla çözülmeye devam eder. Eski anahtar dosyası yok edilirse o dönemin logları kalıcı
  olarak okunamaz hale gelir (kripto-imha / crypto-shredding).
- Arşivleme: eski bloklar ayrı bir klasöre (ör. çevrimdışı disk) taşınır; veri klasöründe
  imzalı bir arşiv çapası kalır, doğrulama oradan devam eder. Arşiv klasörü kendi başına
  `verify-archive` ile doğrulanabilir.
"""

from __future__ import annotations

import shutil
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from . import crypto
from .keyring import (
    AgentRegistry,
    AuthStore,
    KeyringError,
    ServerKeys,
    binding_message,
    check_passphrase,
    derive_auth_mac_key,
    load_server_keys,
)
from .ledger import Ledger, LedgerError, _write_checkpoint
from .models import ArchiveAnchor, KeyTransition
from .records import anchor_message, transition_message, utc_now_iso
from .storage import Layout, atomic_write_json, ensure_server_stopped, read_json
from .verifier import LoadedState, verify_store


class AdminError(Exception):
    pass


def _require_valid(layout: Layout, keys: ServerKeys) -> LoadedState:
    state = verify_store(layout.root, keys.root, load_blocks=False)
    assert state.report is not None
    if not state.report.valid:
        raise AdminError(
            f"Defter doğrulaması başarısız ({len(state.report.issues)} ihlal). Bozuk defter üzerinde yönetim işlemi yapılmaz."
        )
    return state


def _outside(path: Path, layout: Layout, what: str) -> None:
    try:
        Path(path).resolve().relative_to(layout.root.resolve())
    except ValueError:
        return
    raise AdminError(f"{what} sunucunun veri klasörünün içinde olamaz.")


def _last_record_hash(state: LoadedState) -> str | None:
    if state.pending:
        return state.pending[-1].record_hash
    for s in reversed(state.summaries):
        if s.last_record_hash is not None:
            return s.last_record_hash
    return state.anchor.last_record_hash if state.anchor else None


# --- İmza anahtarı rotasyonu ---


def rotate_signing_key(
    layout: Layout, old_passphrase: str, new_passphrase: str, scrypt_params: dict[str, int] | None = None
) -> dict[str, Any]:
    ensure_server_stopped(layout)
    check_passphrase(new_passphrase, "Yeni sunucu parolası")
    if new_passphrase == old_passphrase:
        raise AdminError("Yeni parola eskisinden farklı olmalı.")
    keys = load_server_keys(layout, old_passphrase)
    _require_valid(layout, keys)

    ledger = Ledger(layout.root, keys)
    sealed = None
    if ledger.pending_count:
        sealed = ledger.seal().header.index  # Bekleyenler eski anahtarla mühürlenir: sınır net olsun
    state = _require_valid(layout, keys)
    height = state.summaries[-1].index + 1
    next_seq = state.next_seq

    new_key = crypto.generate_signing_key()
    new_pub = crypto.ed25519_public_raw(new_key)
    t = KeyTransition(
        prev_kid=keys.signing_kid,
        new_public_b64=crypto.b64e(new_pub),
        new_kid=crypto.key_id(new_pub),
        from_height=height,
        from_seq=next_seq,
        timestamp=utc_now_iso(),
    )
    msg = transition_message(t)
    t.sig_old_b64 = crypto.sign(keys.signing_key, crypto.KEY_ROTATION_SIG_DOMAIN, msg)
    t.sig_new_b64 = crypto.sign(new_key, crypto.KEY_ROTATION_SIG_DOMAIN, msg)

    kr = read_json(layout.keyring)
    kr.setdefault("root_signing_public_b64", kr["signing_public_b64"])
    kr.setdefault("signing_history", []).append(t.model_dump())
    kr["signing_kid"] = t.new_kid
    kr["signing_public_b64"] = t.new_public_b64
    raw_private = new_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    kr["wrapped_signing_key"] = crypto.wrap_with_scrypt(raw_private, new_passphrase, crypto.SIGNING_KEY_AAD, scrypt_params)
    kr["binding_sig_b64"] = crypto.sign(
        new_key, crypto.KEYBINDING_SIG_DOMAIN, binding_message(t.new_public_b64, kr["auditor_public_b64"])
    )

    new_keys = replace(
        keys,
        signing_key=new_key,
        signing_public_raw=new_pub,
        signing_kid=t.new_kid,
        auth_mac_key=derive_auth_mac_key(new_key),
    )
    # HMAC'li dosyalar yeni anahtarla yeniden mühürlenir (eski anahtarla okunur, yenisiyle yazılır)
    auth = AuthStore(layout, keys)
    agents = AgentRegistry(layout, keys)
    atomic_write_json(layout.keyring, kr)
    auth.remac(new_keys)
    agents.remac(new_keys)
    _write_checkpoint(
        layout, new_keys, height=height, head_hash=state.summaries[-1].block_hash,
        next_seq=next_seq, last_record_hash=_last_record_hash(state),
    )
    reloaded = load_server_keys(layout, new_passphrase)
    final = verify_store(layout.root, reloaded.root, load_blocks=False)
    assert final.report is not None
    if not final.report.valid:
        raise AdminError("Rotasyon sonrası doğrulama başarısız: " + "; ".join(i.detail for i in final.report.issues[:3]))
    return {
        "old_kid": keys.signing_kid,
        "new_kid": t.new_kid,
        "from_height": height,
        "from_seq": next_seq,
        "sealed_block": sealed,
        "root_kid": crypto.key_id(keys.root),
    }


# --- Denetçi anahtarı rotasyonu ---


def rotate_auditor_key(
    layout: Layout,
    server_passphrase: str,
    new_auditor_passphrase: str,
    new_key_path: Path,
    pbkdf2_iterations: int = crypto.PBKDF2_DEFAULT_ITERATIONS,
) -> dict[str, Any]:
    ensure_server_stopped(layout)
    check_passphrase(new_auditor_passphrase, "Yeni denetçi parolası")
    if new_auditor_passphrase == server_passphrase:
        raise AdminError("Denetçi ve sunucu parolaları farklı olmalı.")
    new_key_path = Path(new_key_path)
    if new_key_path.exists():
        raise AdminError(f"{new_key_path} zaten var.")
    _outside(new_key_path, layout, "Denetçi anahtar dosyası")
    keys = load_server_keys(layout, server_passphrase)
    _require_valid(layout, keys)

    priv = X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pkcs8 = priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    kid = crypto.key_id(pub)
    auditor_file = {
        "v": 2,
        "type": "chainlog-auditor-key",
        "kty": "X25519",
        "kid": kid,
        "public_b64": crypto.b64e(pub),
        "wrapped_private": crypto.wrap_with_pbkdf2(pkcs8, new_auditor_passphrase, crypto.AUDITOR_KEY_AAD, pbkdf2_iterations),
    }
    new_key_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(new_key_path, auditor_file)

    kr = read_json(layout.keyring)
    kr.setdefault("auditor_history", []).append(
        {"kid": kr["auditor_kid"], "public_b64": kr["auditor_public_b64"], "retired_at": utc_now_iso()}
    )
    kr["auditor_kid"] = kid
    kr["auditor_public_b64"] = crypto.b64e(pub)
    kr["binding_sig_b64"] = crypto.sign(
        keys.signing_key, crypto.KEYBINDING_SIG_DOMAIN, binding_message(kr["signing_public_b64"], kr["auditor_public_b64"])
    )
    atomic_write_json(layout.keyring, kr)
    load_server_keys(layout, server_passphrase)  # bağ imzası ve dosya tutarlılığı kontrolü
    return {"old_kid": keys.auditor_kid, "new_kid": kid, "new_key_path": str(new_key_path.resolve()),
            "new_public_b64": crypto.b64e(pub)}


# --- Arşivleme (saklama süresi) ---


def archive_blocks(
    layout: Layout,
    server_passphrase: str,
    archive_dir: Path,
    through_index: int | None = None,
    older_than_days: int | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    ensure_server_stopped(layout)
    if (through_index is None) == (older_than_days is None):
        raise AdminError("--through-block veya --older-than-days seçeneklerinden tam olarak biri verilmeli.")
    keys = load_server_keys(layout, server_passphrase)
    state = _require_valid(layout, keys)
    summaries = state.summaries
    if len(summaries) < 2:
        raise AdminError("Arşivlenecek blok yok (en az bir blok veri klasöründe kalmalı).")
    last_allowed = summaries[-2].index  # Zincir başı her zaman diskte kalır
    if older_than_days is not None:
        cutoff = datetime.now(timezone.utc) - timedelta(days=older_than_days)
        eligible = [s.index for s in summaries if s.index <= last_allowed and s.ts is not None and s.ts < cutoff]
        if not eligible:
            return {"archived": 0, "message": f"{older_than_days} günden eski arşivlenebilir blok yok."}
        through_index = max(eligible)
    assert through_index is not None
    first_index = summaries[0].index
    if not first_index <= through_index <= last_allowed:
        raise AdminError(f"through_index {first_index}..{last_allowed} aralığında olmalı.")

    chosen = [s for s in summaries if s.index <= through_index]
    plan = {
        "archived": len(chosen),
        "from_index": first_index,
        "through_index": through_index,
        "records": sum(s.record_count for s in chosen),
        "archive_dir": str(Path(archive_dir).resolve()),
    }
    if dry_run:
        return {**plan, "dry_run": True}

    archive_dir = Path(archive_dir)
    _outside(archive_dir, layout, "Arşiv klasörü")
    if archive_dir.exists() and any(archive_dir.iterdir()):
        raise AdminError(f"{archive_dir} boş değil; her arşiv kendi klasörüne yazılır.")
    (archive_dir / "blocks").mkdir(parents=True, exist_ok=True)

    manifest: dict[str, str] = {}
    for s in chosen:
        src = layout.block_path(s.index)
        dst = archive_dir / "blocks" / src.name
        shutil.copy2(src, dst)
        manifest[src.name] = crypto.sha256_hex(dst.read_bytes())
        if manifest[src.name] != crypto.sha256_hex(src.read_bytes()):
            raise AdminError(f"{src.name} kopyalama doğrulaması başarısız.")

    kr = read_json(layout.keyring)
    public_keyring = {
        "v": 2,
        "root_signing_public_b64": kr.get("root_signing_public_b64", kr["signing_public_b64"]),
        "signing_public_b64": kr["signing_public_b64"],
        "signing_history": kr.get("signing_history", []),
    }
    atomic_write_json(archive_dir / "keyring.json", public_keyring)  # Yalnızca GENEL anahtarlar
    if layout.agents.exists():
        shutil.copy2(layout.agents, archive_dir / "agents.json")
    prev_anchor_sha = None
    if layout.archive_anchor.exists():
        shutil.copy2(layout.archive_anchor, archive_dir / "opening_anchor.json")
        prev_anchor_sha = crypto.sha256_hex(layout.archive_anchor.read_bytes())
    manifest_bytes = crypto.canonical_json({"blocks": manifest})
    (archive_dir / "manifest.json").write_bytes(manifest_bytes)

    # Çapa: arşivlenen son bloktan sonraki durum
    agent_next = dict(state.anchor.agent_next_seq) if state.anchor else {}
    last_hash = state.anchor.last_record_hash if state.anchor else None
    last_rec_ts = state.anchor.last_record_ts if state.anchor else None
    for s in chosen:
        for aid, (_, last) in s.agent_spans.items():
            agent_next[aid] = last + 1
        if s.last_record_hash is not None:
            last_hash = s.last_record_hash
            last_rec_ts = s.last_rec_ts.isoformat(timespec="microseconds") if s.last_rec_ts else last_rec_ts
    tail = chosen[-1]
    anchor = ArchiveAnchor(
        through_index=through_index,
        head_hash=tail.block_hash,
        next_seq=tail.first_seq + tail.record_count,
        last_record_hash=last_hash,
        last_record_ts=last_rec_ts,
        last_block_ts=tail.ts.isoformat(timespec="microseconds") if tail.ts else utc_now_iso(),
        agent_next_seq=agent_next,
        archived_blocks=len(chosen),
        manifest_sha256=crypto.sha256_hex(manifest_bytes),
        prev_anchor_sha256=prev_anchor_sha,
        created_at=utc_now_iso(),
        signer_kid=keys.signing_kid,
    )
    anchor.sig_b64 = crypto.sign(keys.signing_key, crypto.ARCHIVE_ANCHOR_SIG_DOMAIN, anchor_message(anchor))
    atomic_write_json(archive_dir / "closing_anchor.json", anchor.model_dump())

    arch = verify_store(archive_dir, keys.root, load_blocks=False, archive_mode=True)
    assert arch.report is not None
    if not arch.report.valid:
        raise AdminError("Arşiv klasörü doğrulanamadı; veri klasörüne dokunulmadı: "
                         + "; ".join(i.detail for i in arch.report.issues[:3]))

    # Veri klasörünü güncelle: önce çapa, sonra blok dosyalarını sil; başarısızlıkta geri al
    old_anchor = layout.archive_anchor.read_bytes() if layout.archive_anchor.exists() else None
    atomic_write_json(layout.archive_anchor, anchor.model_dump())
    removed: list[Path] = []
    try:
        for s in chosen:
            p = layout.block_path(s.index)
            p.unlink()
            removed.append(p)
        final = verify_store(layout.root, keys.root, load_blocks=False)
        assert final.report is not None
        if not final.report.valid:
            raise AdminError("Arşiv sonrası doğrulama başarısız: " + "; ".join(i.detail for i in final.report.issues[:3]))
    except BaseException:
        for p in removed:
            shutil.copy2(archive_dir / "blocks" / p.name, p)
        if old_anchor is None:
            layout.archive_anchor.unlink(missing_ok=True)
        else:
            layout.archive_anchor.write_bytes(old_anchor)
        raise
    return {**plan, "anchor_signer_kid": keys.signing_kid}


def verify_archive(archive_dir: Path, root_public_raw: bytes) -> LoadedState:
    return verify_store(Path(archive_dir), root_public_raw, load_blocks=False, archive_mode=True)


__all__ = [
    "AdminError",
    "KeyringError",
    "LedgerError",
    "archive_blocks",
    "rotate_auditor_key",
    "rotate_signing_key",
    "verify_archive",
]
