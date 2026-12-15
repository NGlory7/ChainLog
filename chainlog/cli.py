"""Komut satırı: python -m chainlog <komut>

Sunucu tarafı
  init            Anahtarları, genesis bloğunu ve API token'larını oluşturur (bir kez).
  serve           API + web panelini başlatır.
  pubinfo         Sabitlenmesi gereken GENEL anahtarları yazdırır (parola gerekmez).
  token           API token'ı üret / listele / iptal et.
  agents          Agent kaydet / listele / iptal et.
  rotate-signing  İmza anahtarını döndür (sunucu kapalıyken).
  rotate-auditor  Denetçi (şifre çözme) anahtarını döndür (sunucu kapalıyken).
  archive         Eski blokları arşiv klasörüne taşı (saklama süresi; sunucu kapalıyken).

Denetçi tarafı (sunucu gerekmez)
  verify          Defteri doğrula (yalnızca kök imza genel anahtarı gerekir).
  verify-archive  Arşiv klasörünü bağımsız doğrula.
  decrypt         Logları denetçi anahtar(lar)ıyla çöz.
  search          Şifreli yerel indeks üzerinden ara.

Agent tarafı
  agent init | set-token | run | once | status
"""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import crypto
from .keyring import (
    AgentRegistry,
    AuthStore,
    KeyringError,
    create_keyring,
    load_server_keys,
    read_public_info,
)
from .ledger import Ledger
from .models import Checkpoint
from .records import parse_ts
from .storage import Layout, ServerRunning, acquire_server_lock, read_json, release_server_lock
from .verifier import verify_store

ENV_SERVER_PW = "CHAINLOG_PASSPHRASE"
ENV_AUDITOR_PW = "CHAINLOG_AUDITOR_PASSPHRASE"
ENV_NEW_PW = "CHAINLOG_NEW_PASSPHRASE"


def _ask(env: str, prompt: str, confirm: bool = False) -> str:
    value = os.environ.get(env)
    if value:
        return value
    if not sys.stdin.isatty():
        raise SystemExit(f"Parola gerekli: {env} ortam değişkenini ayarlayın veya etkileşimli çalıştırın.")
    pw = getpass.getpass(prompt)
    if confirm and getpass.getpass("Tekrar: ") != pw:
        raise SystemExit("Parolalar eşleşmiyor.")
    return pw


def _print(msg: str = "") -> None:
    print(msg, flush=True)


def _server_keys(layout: Layout):
    return load_server_keys(layout, _ask(ENV_SERVER_PW, "Sunucu parolası: "))


# --- init / serve / pubinfo ---


def cmd_init(a: argparse.Namespace) -> int:
    layout = Layout(Path(a.data_dir))
    layout.root.mkdir(parents=True, exist_ok=True)
    server_pw = _ask(ENV_SERVER_PW, "Sunucu imza anahtarı parolası (en az 12 karakter): ", confirm=True)
    auditor_pw = _ask(ENV_AUDITOR_PW, "Denetçi (şifre çözme) anahtarı parolası (en az 12 karakter): ", confirm=True)
    keys = create_keyring(layout, server_pw, auditor_pw, Path(a.auditor_key))
    Ledger.initialize(layout.root, keys)
    store = AuthStore(layout, keys)
    tokens = {role: store.issue(role, label="init") for role in ("ingestor", "auditor", "admin")}

    _print("\nChainLog başlatıldı.\n")
    _print(f"  Veri klasörü          : {layout.root.resolve()}")
    _print(f"  Denetçi anahtar dosyası: {Path(a.auditor_key).resolve()}")
    _print("    -> Bu dosyayı sunucudan KALDIRIN ve çevrimdışı/güvenli bir yerde saklayın.")
    _print("       Logları yalnızca bu dosya + denetçi parolası çözebilir; kaybolursa loglar okunamaz.\n")
    _print(f"  Kök imza genel anahtarı (bant dışı sabitleyin): {crypto.b64e(keys.signing_public_raw)}")
    _print(f"  Denetçi genel anahtarı (agent'lar buna şifreler): {crypto.b64e(keys.auditor_public_raw)}\n")
    _print("  API token'ları (YALNIZCA BİR KEZ gösterilir, diskte sadece özetleri tutulur):")
    for role, tok in tokens.items():
        _print(f"    {role:9s}: {tok}")
    _print()
    return 0


def _host_is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def cmd_serve(a: argparse.Namespace) -> int:
    import uvicorn

    from .api import Settings, create_app

    if not _host_is_loopback(a.host) and not (a.ssl_certfile and a.ssl_keyfile):
        raise SystemExit("Loopback dışı adreste TLS olmadan çalıştırma reddedildi (--ssl-certfile/--ssl-keyfile).")
    layout = Layout(Path(a.data_dir))
    keys = _server_keys(layout)
    try:
        acquire_server_lock(layout)
    except ServerRunning as err:
        raise SystemExit(f"HATA: {err}") from err
    try:
        hosts = ("127.0.0.1", "localhost", a.host)
        app = create_app(
            Settings(
                data_dir=layout.root, keys=keys, demo=a.demo, auto_seal_seconds=a.auto_seal,
                block_max_records=a.block_size, allowed_hosts=hosts, max_clock_skew_seconds=a.max_skew,
            )
        )
        report = app.state.ledger.verify()
        _print(f"Defter doğrulaması: {'SAĞLAM' if report.valid else f'BOZUK ({len(report.issues)} ihlal)'}")
        if a.demo:
            _print("UYARI: Demo modu açık (kurcalama laboratuvarı ve sıfırlama etkin). Üretimde kullanmayın.")
        uvicorn.run(app, host=a.host, port=a.port, ssl_certfile=a.ssl_certfile, ssl_keyfile=a.ssl_keyfile,
                    server_header=False, log_level="info")
    finally:
        release_server_lock(layout)
    return 0


def cmd_pubinfo(a: argparse.Namespace) -> int:
    info = read_public_info(Layout(Path(a.data_dir)))
    if a.json:
        _print(json.dumps(info, indent=2))
        return 0
    _print(f"Kök imza genel anahtarı   : {info['root_signing_public_b64']}   (verify --pubkey, agent server_root_public_b64)")
    _print(f"Güncel imza genel anahtarı: {info['signing_public_b64']}  (kid {info['signing_kid']})")
    _print(f"Denetçi genel anahtarı    : {info['auditor_public_b64']}  (kid {info['auditor_kid']}; agent auditor_public_b64)")
    _print("Uyarı: Bu değerleri sunucunun diskinden değil, init çıktısından/güvenli kanaldan sabitleyin.")
    return 0


# --- verify / decrypt / search ---


def _pubkey(a: argparse.Namespace, layout: Layout) -> bytes:
    if a.pubkey:
        return crypto.b64d(a.pubkey)
    _print("UYARI: --pubkey verilmedi; kök genel anahtar keyring.json'dan okunuyor. Diske yazabilen bir "
           "saldırgan bunu da değiştirebilir — güvenilir doğrulama için init çıktısındaki anahtarı verin.")
    return crypto.b64d(read_public_info(layout)["root_signing_public_b64"])


def _print_report(r, as_json: bool) -> None:
    if as_json:
        _print(r.model_dump_json(indent=2))
        return
    arch = f" | Arşivlenen: #0..#{r.archived_through}" if r.archived_through is not None else ""
    _print(f"Bloklar: {r.total_blocks} | Mühürlü kayıt: {r.sealed_records} | Bekleyen: {r.pending_records}{arch}")
    if r.current_signing_kid != r.root_signing_kid:
        _print(f"İmza anahtarı rotasyonu: kök {r.root_signing_kid} -> güncel {r.current_signing_kid}")
    if r.agents:
        _print("Agent'lar (sonraki beklenen sıra): " + ", ".join(f"{k}={v}" for k, v in sorted(r.agents.items())))
    for iss in r.issues:
        where = f"blok #{iss.block_index}" if iss.block_index is not None else iss.scope
        _print(f"  [{where} · {iss.check}] {iss.detail}")
    _print("SONUÇ: " + ("SAĞLAM" if r.valid else "BOZUK / KURCALANMIŞ"))


def cmd_verify(a: argparse.Namespace) -> int:
    layout = Layout(Path(a.data_dir))
    trusted = Checkpoint.model_validate(read_json(Path(a.checkpoint))) if a.checkpoint else None
    state = verify_store(layout.root, _pubkey(a, layout), trusted, load_blocks=False)
    assert state.report is not None
    _print_report(state.report, a.json)
    return 0 if state.report.valid else 1


def cmd_verify_archive(a: argparse.Namespace) -> int:
    from .admin import verify_archive

    root = Path(a.archive_dir)
    pub = crypto.b64d(a.pubkey) if a.pubkey else crypto.b64d(read_json(root / "keyring.json")["root_signing_public_b64"])
    if not a.pubkey:
        _print("UYARI: --pubkey verilmedi; kök anahtar arşivdeki keyring.json'dan okunuyor.")
    state = verify_archive(root, pub)
    assert state.report is not None
    _print_report(state.report, a.json)
    return 0 if state.report.valid else 1


def _auditor_keys(paths: list[str]):
    from .search import load_auditor_keys

    shared = os.environ.get(ENV_AUDITOR_PW)

    def pw(p: Path) -> str:
        return shared or _ask("__none__", f"Denetçi parolası ({p.name}): ")

    try:
        return load_auditor_keys([Path(p) for p in paths], pw)
    except KeyringError as err:
        raise SystemExit(f"HATA: {err}") from err


def cmd_decrypt(a: argparse.Namespace) -> int:
    from .search import _row

    layout = Layout(Path(a.data_dir))
    state = verify_store(layout.root, _pubkey(a, layout))
    assert state.report is not None
    if not state.report.valid:
        _print(f"UYARI: Defter doğrulaması başarısız ({len(state.report.issues)} ihlal). Çözülen içerik güvenilir olmayabilir.")
    keys = _auditor_keys(a.auditor_key)
    records = []
    for b in state.blocks:
        if a.block is None or b.header.index == a.block:
            records += [(b.header.index, r) for r in b.records]
    if a.include_pending and a.block is None:
        records += [(None, r) for r in state.pending]

    out = open(a.out, "w", encoding="utf-8") if a.out else sys.stdout
    try:
        for block_index, r in records:
            row = _row(r, block_index, keys)
            row.pop("record_hash", None)
            if row.get("agent_id") is None:
                row.pop("agent_id", None)
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
    finally:
        if a.out:
            out.close()
    return 0


def _dt(s: str | None) -> datetime | None:
    if not s:
        return None
    t = parse_ts(s) or parse_ts(s + "T00:00:00+00:00")
    if t is None:
        try:
            t = datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
        except ValueError as exc:
            raise SystemExit(f"Geçersiz tarih: {s} (ör. 2026-12-15 veya 2026-12-15T10:00:00+03:00)") from exc
    return t


def cmd_search(a: argparse.Namespace) -> int:
    from .search import Query, SearchError, search, update_index

    layout = Layout(Path(a.data_dir))
    keys = _auditor_keys(a.auditor_key)
    index = Path(a.index) if a.index else Path(a.auditor_key[0]).with_name("search_index.enc.json")
    try:
        res = update_index(layout.root, _pubkey(a, layout), keys, index, force=a.force)
    except SearchError as err:
        raise SystemExit(f"HATA: {err}") from err
    q = Query(text=a.text, regex=a.regex, level=a.level, source=a.source, event_type=a.event_type, actor=a.actor,
              agent=a.agent, since=_dt(a.since), until=_dt(a.until), limit=a.limit)
    rows = res.rows + (res.pending_rows if not a.sealed_only else [])
    hits = search(rows, q)
    if a.json:
        for h in hits:
            _print(json.dumps(h, ensure_ascii=False))
    else:
        _print(f"İndeks: {len(res.rows)} kayıt ({res.added} yeni{', yeniden kuruldu' if res.rebuilt else ''}) | "
               f"bekleyen: {len(res.pending_rows)} | defter: {'SAĞLAM' if res.ledger_valid else 'BOZUK (--force)'} | "
               f"eşleşen: {len(hits)}")
        for h in hits:
            lg = h["log"]
            where = f"#{h['block']}" if h["block"] is not None else "bekl."
            when = (lg.get("occurred_at") or h["ingested_at"])[:19]
            _print(f"  seq={h['seq']:<6} {where:<6} {when}  {lg['level']:<8} {lg['source'][:28]:<28} {lg['message'][:90]}")
    return 0


# --- token / agents ---


def cmd_token(a: argparse.Namespace) -> int:
    layout = Layout(Path(a.data_dir))
    keys = _server_keys(layout)
    store = AuthStore(layout, keys)
    if a.token_cmd == "issue":
        if a.role == "agent":
            raise SystemExit("Agent token'ı `agents add` ile, agent kaydıyla birlikte üretilir.")
        _print(store.issue(a.role, a.label, ttl_days=a.ttl_days))
    elif a.token_cmd == "list":
        for t in store.list():
            state = "İPTAL" if t.get("revoked_at") else ("süreli" if t.get("expires_at") else "aktif")
            _print(f"  {t['id']}  {t['role']:<8} {state:<6} {t.get('label', ''):<24} oluşturma={t.get('created_at', '-')[:19]} "
                   f"bitiş={(t.get('expires_at') or '-')[:19]}")
    elif a.token_cmd == "revoke":
        if not store.revoke(a.token_id):
            raise SystemExit("Token bulunamadı veya zaten iptal edilmiş.")
        _print(f"Token {a.token_id} iptal edildi (çalışan sunucu değişikliği otomatik algılar).")
    return 0


def cmd_agents(a: argparse.Namespace) -> int:
    layout = Layout(Path(a.data_dir))
    keys = _server_keys(layout)
    reg = AgentRegistry(layout, keys)
    if a.agents_cmd == "add":
        reg.register(a.id, a.pubkey, a.label)
        token = AuthStore(layout, keys).issue("agent", label=f"agent:{a.id}", ttl_days=a.ttl_days, agent_id=a.id)
        _print(f"Agent '{a.id}' kaydedildi.")
        _print(f"Agent token'ı (YALNIZCA BİR KEZ gösterilir): {token}")
        _print("Agent makinesinde:  python -m chainlog agent set-token --config <agent.toml>")
    elif a.agents_cmd == "list":
        for r in reg.list():
            _print(f"  {r['agent_id']:<18} {r['label']:<20} kayıt={r['registered_at'][:19]} "
                   f"{'İPTAL ' + r['revoked_at'][:19] if r.get('revoked_at') else 'aktif'}")
    elif a.agents_cmd == "revoke":
        r = reg.revoke(a.id)
        n = AuthStore(layout, keys).revoke_agent(a.id)
        _print(f"Agent '{a.id}' iptal edildi ({r.revoked_at}); {n} token iptal edildi. Geçmiş kayıtları doğrulanabilir kalır.")
    return 0


# --- rotasyon / arşiv ---


def cmd_rotate_signing(a: argparse.Namespace) -> int:
    from .admin import AdminError, rotate_signing_key

    layout = Layout(Path(a.data_dir))
    old = _ask(ENV_SERVER_PW, "Mevcut sunucu parolası: ")
    new = _ask(ENV_NEW_PW, "Yeni sunucu parolası (en az 12 karakter): ", confirm=True)
    try:
        res = rotate_signing_key(layout, old, new)
    except (AdminError, ServerRunning) as err:
        raise SystemExit(f"HATA: {err}") from err
    _print(f"İmza anahtarı döndürüldü: {res['old_kid']} -> {res['new_kid']} "
           f"(blok #{res['from_height']} ve seq {res['from_seq']} itibarıyla).")
    _print(f"Doğrulayıcılar KÖK anahtarı kullanmaya devam eder (kid {res['root_kid']}); değişiklik gerekmez.")
    _print("Eski anahtar artık diskte yok. Token'lar ve agent kayıtları yeni anahtarla yeniden mühürlendi.")
    return 0


def cmd_rotate_auditor(a: argparse.Namespace) -> int:
    from .admin import AdminError, rotate_auditor_key

    layout = Layout(Path(a.data_dir))
    server_pw = _ask(ENV_SERVER_PW, "Sunucu parolası: ")
    new_pw = _ask(ENV_NEW_PW, "Yeni denetçi parolası (en az 12 karakter): ", confirm=True)
    try:
        res = rotate_auditor_key(layout, server_pw, new_pw, Path(a.new_auditor_key))
    except (AdminError, ServerRunning, KeyringError) as err:
        raise SystemExit(f"HATA: {err}") from err
    _print(f"Denetçi anahtarı döndürüldü: {res['old_kid']} -> {res['new_kid']}")
    _print(f"Yeni anahtar dosyası: {res['new_key_path']} (veri klasörü dışında, çevrimdışı saklayın)")
    _print(f"Agent yapılandırmalarındaki auditor_public_b64 değerini güncelleyin: {res['new_public_b64']}")
    _print("Eski loglar ESKİ anahtar dosyasıyla çözülmeye devam eder. Eski dosyayı yok etmek o dönemin")
    _print("loglarını kalıcı olarak okunamaz yapar (kripto-imha).")
    return 0


def cmd_archive(a: argparse.Namespace) -> int:
    from .admin import AdminError, archive_blocks

    layout = Layout(Path(a.data_dir))
    try:
        res = archive_blocks(layout, _ask(ENV_SERVER_PW, "Sunucu parolası: "), Path(a.archive_dir),
                             through_index=a.through_block, older_than_days=a.older_than_days, dry_run=a.dry_run)
    except (AdminError, ServerRunning, KeyringError) as err:
        raise SystemExit(f"HATA: {err}") from err
    if res.get("archived", 0) == 0:
        _print(res.get("message", "Arşivlenecek blok yok."))
    elif res.get("dry_run"):
        _print(f"[deneme] #{res['from_index']}..#{res['through_index']} ({res['archived']} blok, {res['records']} kayıt) "
               f"-> {res['archive_dir']}")
    else:
        _print(f"#{res['from_index']}..#{res['through_index']} ({res['archived']} blok, {res['records']} kayıt) arşive taşındı: "
               f"{res['archive_dir']}")
        _print("Veri klasöründe imzalı arşiv çapası bırakıldı; doğrulama oradan devam eder.")
        _print(f"Arşivi doğrulamak için: python -m chainlog verify-archive --archive-dir \"{res['archive_dir']}\" --pubkey <kök>")
    return 0


# --- agent ---


def cmd_agent(a: argparse.Namespace) -> int:
    from .agent.config import ConfigError, load_config, render_config, validate_server_url
    from .agent.core import Agent, AgentError, FatalAgentError, create_identity, new_agent_id, store_token

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if a.agent_cmd == "init":
        cfg_path = Path(a.config)
        if cfg_path.exists():
            raise SystemExit(f"{cfg_path} zaten var.")
        try:
            validate_server_url(a.server)
        except ConfigError as err:
            raise SystemExit(f"HATA: {err}") from err
        if a.mode == "app" and not (a.file or a.windows_provider or a.journald_unit):
            raise SystemExit("Uygulama modu için en az bir --file, --windows-provider veya --journald-unit verin.")
        agent_id = new_agent_id()
        state_dir = (cfg_path.parent / a.state_dir).resolve()
        try:
            pub = create_identity(state_dir, a.machine_scope)
        except AgentError as err:
            raise SystemExit(f"HATA: {err}") from err
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(render_config(
            agent_id, a.label, a.mode, a.server, a.server_pubkey, a.auditor_pubkey, a.state_dir,
            a.app_name, a.file or [], a.windows_provider or [], a.journald_unit or [],
            a.system_channel or ["System", "Application"], a.min_level,
        ), encoding="utf-8")
        load_config(cfg_path)  # doğrula
        _print(f"Agent oluşturuldu: {agent_id} ({a.mode} modu)")
        _print(f"Yapılandırma: {cfg_path.resolve()}  |  Sırlar: {state_dir}")
        _print("\nSUNUCU tarafında bu agent'ı kaydedin:")
        _print(f"  python -m chainlog agents add --id {agent_id} --pubkey {pub} --label \"{a.label}\"")
        _print("Sonra dönen token'ı bu makinede kaydedin:")
        _print(f"  python -m chainlog agent set-token --config \"{cfg_path}\"")
        return 0

    try:
        cfg = load_config(Path(a.config))
    except (ConfigError, OSError) as err:
        raise SystemExit(f"HATA: {err}") from err
    if a.agent_cmd == "set-token":
        token = os.environ.get("CHAINLOG_AGENT_TOKEN") or getpass.getpass("Agent token'ı: ")
        try:
            store_token(cfg.state_dir, token.strip(), cfg.machine_scope)
        except AgentError as err:
            raise SystemExit(f"HATA: {err}") from err
        _print("Token işletim sistemi korumasıyla kaydedildi.")
        return 0
    try:
        agent = Agent(cfg)
        if a.agent_cmd == "status":
            _print(json.dumps(agent.status(), indent=2, ensure_ascii=False))
        elif a.agent_cmd == "once":
            _print(json.dumps(agent.once(), ensure_ascii=False))
        elif a.agent_cmd == "run":
            _print(f"Agent {cfg.id} çalışıyor ({cfg.mode}): " + "; ".join(s.describe() for s in agent.sources))
            agent.run()
    except FatalAgentError as err:
        raise SystemExit(f"HATA: {err}") from err
    return 0


# --- ayrıştırıcı ---


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="chainlog", description="ChainLog — şifreli, kurcalamaya dayanıklı log defteri")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="Anahtarları ve defteri oluştur")
    s.add_argument("--data-dir", default="data")
    s.add_argument("--auditor-key", default="auditor_key.json", help="Denetçi anahtarının yazılacağı yol (veri klasörü dışında)")
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("serve", help="API ve paneli başlat")
    s.add_argument("--data-dir", default="data")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.add_argument("--demo", action="store_true", help="Kurcalama laboratuvarını etkinleştir")
    s.add_argument("--auto-seal", type=int, default=60, help="Saniye; 0 = kapalı")
    s.add_argument("--block-size", type=int, default=500)
    s.add_argument("--max-skew", type=int, default=300, help="Agent-sunucu saat farkı üst sınırı (sn)")
    s.add_argument("--ssl-certfile")
    s.add_argument("--ssl-keyfile")
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("pubinfo", help="Genel anahtarları yazdır")
    s.add_argument("--data-dir", default="data")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_pubinfo)

    s = sub.add_parser("verify", help="Defteri çevrimdışı doğrula")
    s.add_argument("--data-dir", default="data")
    s.add_argument("--pubkey", help="Sabitlenmiş KÖK Ed25519 genel anahtarı (base64)")
    s.add_argument("--checkpoint", help="Harici olarak saklanan güvenilir checkpoint dosyası")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("verify-archive", help="Arşiv klasörünü doğrula")
    s.add_argument("--archive-dir", required=True)
    s.add_argument("--pubkey")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_verify_archive)

    s = sub.add_parser("decrypt", help="Logları denetçi anahtarıyla çevrimdışı çöz")
    s.add_argument("--data-dir", default="data")
    s.add_argument("--auditor-key", required=True, action="append", help="Birden çok kez verilebilir (rotasyon)")
    s.add_argument("--pubkey")
    s.add_argument("--block", type=int)
    s.add_argument("--include-pending", action="store_true")
    s.add_argument("--out")
    s.set_defaults(fn=cmd_decrypt)

    s = sub.add_parser("search", help="Şifreli yerel indekste ara")
    s.add_argument("--data-dir", default="data")
    s.add_argument("--auditor-key", required=True, action="append")
    s.add_argument("--pubkey")
    s.add_argument("--index", help="Şifreli indeks dosyası (varsayılan: anahtar dosyasının yanında)")
    s.add_argument("--text", help="Mesaj/metadata içinde geçen metin (büyük/küçük harf duyarsız)")
    s.add_argument("--regex")
    s.add_argument("--level", help="Bu seviye ve üstü (ör. WARNING)")
    s.add_argument("--source")
    s.add_argument("--event-type")
    s.add_argument("--actor")
    s.add_argument("--agent")
    s.add_argument("--since")
    s.add_argument("--until")
    s.add_argument("--limit", type=int, default=100)
    s.add_argument("--sealed-only", action="store_true")
    s.add_argument("--force", action="store_true", help="Defter bozuk olsa da ara")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_search)

    s = sub.add_parser("token", help="API token yönetimi")
    s.add_argument("--data-dir", default="data")
    tsub = s.add_subparsers(dest="token_cmd", required=True)
    t = tsub.add_parser("issue")
    t.add_argument("--role", choices=("ingestor", "auditor", "admin"), required=True)
    t.add_argument("--label", default="")
    t.add_argument("--ttl-days", type=int)
    tsub.add_parser("list")
    t = tsub.add_parser("revoke")
    t.add_argument("token_id")
    s.set_defaults(fn=cmd_token)

    s = sub.add_parser("agents", help="Agent kayıt yönetimi (sunucu tarafı)")
    s.add_argument("--data-dir", default="data")
    asub = s.add_subparsers(dest="agents_cmd", required=True)
    t = asub.add_parser("add")
    t.add_argument("--id", required=True)
    t.add_argument("--pubkey", required=True)
    t.add_argument("--label", default="")
    t.add_argument("--ttl-days", type=int)
    asub.add_parser("list")
    t = asub.add_parser("revoke")
    t.add_argument("--id", required=True)
    s.set_defaults(fn=cmd_agents)

    s = sub.add_parser("rotate-signing", help="İmza anahtarını döndür (sunucu kapalı)")
    s.add_argument("--data-dir", default="data")
    s.set_defaults(fn=cmd_rotate_signing)

    s = sub.add_parser("rotate-auditor", help="Denetçi anahtarını döndür (sunucu kapalı)")
    s.add_argument("--data-dir", default="data")
    s.add_argument("--new-auditor-key", required=True)
    s.set_defaults(fn=cmd_rotate_auditor)

    s = sub.add_parser("archive", help="Eski blokları arşive taşı (sunucu kapalı)")
    s.add_argument("--data-dir", default="data")
    s.add_argument("--archive-dir", required=True)
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--through-block", type=int)
    g.add_argument("--older-than-days", type=int)
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(fn=cmd_archive)

    s = sub.add_parser("agent", help="Log toplayıcı agent")
    gsub = s.add_subparsers(dest="agent_cmd", required=True)
    t = gsub.add_parser("init")
    t.add_argument("--config", default="agent.toml")
    t.add_argument("--state-dir", default="agent_state")
    t.add_argument("--server", required=True)
    t.add_argument("--server-pubkey", required=True, help="Sunucu KÖK imza genel anahtarı")
    t.add_argument("--auditor-pubkey", required=True, help="Denetçi genel anahtarı")
    t.add_argument("--mode", choices=("app", "system"), required=True)
    t.add_argument("--label", default="")
    t.add_argument("--app-name", default="app")
    t.add_argument("--file", action="append", help="Uygulama log dosyası/glob (app modu)")
    t.add_argument("--windows-provider", action="append", help="Windows olay sağlayıcısı (app modu)")
    t.add_argument("--journald-unit", action="append", help="systemd unit (app modu)")
    t.add_argument("--system-channel", action="append", help="Windows kanalı (system modu)")
    t.add_argument("--min-level", default="INFO")
    t.add_argument("--machine-scope", action="store_true", help="DPAPI makine kapsamı (servis hesabı)")
    for name in ("set-token", "run", "once", "status"):
        t = gsub.add_parser(name)
        t.add_argument("--config", default="agent.toml")
    s.set_defaults(fn=cmd_agent)

    a = p.parse_args(argv)
    try:
        return a.fn(a)
    except KeyringError as err:
        raise SystemExit(f"HATA: {err}") from err
