"""Tek komutla demo: python scripts/quickstart.py

Ne yapar:
  1. demo_workspace/ altında yeni bir defter kurar (rastgele parolalar, gerçek anahtarlar).
  2. Bir uygulama-modu agent kaydeder; örnek uygulama loglarını KAYNAKTA şifreleyip gönderir
     (biri parola, biri kart numarası içerir: maskelendiğini panelde görürsünüz).
  3. Sunucuyu --demo (kurcalama laboratuvarı) ile http://127.0.0.1:8000 adresinde açar.

Giriş bilgileri demo_workspace/DEMO_CREDENTIALS.txt dosyasına yazılır. Bu dosya YALNIZCA DEMO
içindir: gerçek kurulumda denetçi anahtarı ve parolası asla sunucuyla aynı yerde durmaz.
Temizlemek için demo_workspace/ klasörünü silin.
"""

from __future__ import annotations

import argparse
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from chainlog.agent.core import create_identity, load_identity, make_envelope, normalize_event  # noqa: E402
from chainlog.agent.redact import Redactor  # noqa: E402
from chainlog.demo import DemoLab  # noqa: E402
from chainlog.keyring import AgentRegistry, AuthStore, create_keyring  # noqa: E402
from chainlog.ledger import Ledger  # noqa: E402
from chainlog.storage import Layout  # noqa: E402

APP_LOGS = [
    {"level": "INFO", "event_type": "ORDER_CREATED", "message": "Sipariş #1042 oluşturuldu (3 ürün, 1.249,90 TL)"},
    {"level": "ERROR", "event_type": "PAYMENT_FAILED",
     "message": "Ödeme reddedildi: kart 4111 1111 1111 1111, istek gövdesi password=Gizli123! içeriyordu"},
    {"level": "WARNING", "event_type": "SLOW_QUERY", "message": "Yavaş sorgu 2,3 sn: /api/orders?status=pending",
     "metadata": {"headers": "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.demo.imza"}},
    {"level": "AUDIT", "event_type": "ROLE_GRANTED", "actor": "admin", "message": "ayse kullanıcısına 4 saatlik 'db-reader' rolü verildi"},
]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--reset", action="store_true", help="Var olan demo_workspace/ klasörünü silip baştan kur")
    ap.add_argument("--no-serve", action="store_true", help="Yalnızca kur, sunucuyu başlatma")
    a = ap.parse_args()

    ws = ROOT / "demo_workspace"
    if ws.exists():
        if not a.reset:
            print(f"{ws} zaten var. Baştan kurmak için --reset ekleyin.")
            return 1
        shutil.rmtree(ws)
    layout = Layout(ws / "data")
    layout.root.mkdir(parents=True)
    server_pw, auditor_pw = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
    auditor_key = ws / "offline" / "auditor_key.json"

    print("Anahtarlar üretiliyor (scrypt/PBKDF2 birkaç saniye sürebilir)…")
    keys = create_keyring(layout, server_pw, auditor_pw, auditor_key)
    ledger = Ledger.initialize(layout.root, keys)
    admin = AuthStore(layout, keys).issue("admin", label="demo")

    # Örnek sistem olayları (sunucu tarafı şifreleme) + iki blok
    lab = DemoLab(ledger)
    lab.seed(4)
    ledger.seal()

    # Uygulama-modu agent: kaynakta şifreleme + imza + maskeleme
    pub = create_identity(ws / "agent_state")
    AgentRegistry(layout, keys).register("ag_demo_shop", pub, "shop-api (demo)")
    akey = load_identity(ws / "agent_state")
    red = Redactor()
    envs = [
        make_envelope(akey, "ag_demo_shop", i, keys.auditor_public_raw, normalize_event({"source": "shop-api", **ev}, red))
        for i, ev in enumerate(APP_LOGS)
    ]
    _, err = ledger.ingest_envelopes(envs, "ag_demo_shop")
    assert err is None
    ledger.seal()
    lab.seed(2)  # birkaç bekleyen kayıt

    creds = ws / "DEMO_CREDENTIALS.txt"
    creds.write_text(
        "YALNIZCA DEMO — gerçek kurulumda bu bilgiler asla bir arada ve sunucuda tutulmaz.\n\n"
        f"Panel           : http://127.0.0.1:{a.port}\n"
        f"Admin token     : {admin}\n"
        f"Denetçi anahtarı: {auditor_key}\n"
        f"Denetçi parolası: {auditor_pw}\n",
        encoding="utf-8",
    )
    print(f"\nDemo hazır: {ledger.verify().sealed_records} mühürlü kayıt, {len(APP_LOGS)} tanesi agent tarafından kaynakta şifrelendi.")
    print(f"Giriş bilgileri: {creds}")
    print("Panelde: token ile giriş → 'Denetçi anahtarı' kartından anahtar dosyasını ve parolayı verin →")
    print("'Tarayıcıda Çöz' (anahtar sunucuya gitmez) → 'Kurcalama Laboratuvarı' ile saldırıları deneyin.\n")
    if a.no_serve:
        return 0
    env = dict(os.environ, CHAINLOG_PASSPHRASE=server_pw)
    cmd = [sys.executable, "-m", "chainlog", "serve", "--data-dir", str(layout.root), "--demo", "--port", str(a.port)]
    try:
        return subprocess.call(cmd, cwd=ROOT, env=env)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
