"""ChainLog ölçüm betiği: iddia yerine ölçüm.

Çalıştırma:  python bench/benchmark.py [--records 20000] [--json sonuc.json]

Ölçülenler (geçici bir klasörde, gerçek anahtarlarla):
  1. Sunucu tarafı şifreleme ile log alımı (v2, POST /api/logs yolu)
  2. Agent zarfı üretimi (kaynakta şifreleme + imza) ve sunucunun kabulü (v3)
  3. Mühürleme süresi
  4. Soğuk (tam) doğrulama ve önbellekli (artımlı) doğrulama
  5. Depolama ek yükü (düz metin log -> şifreli kayıt)
  6. Saldırı tespit matrisi: demo laboratuvarındaki 8 kurcalama, doğrulayıcı tarafından yakalanıyor mu?

Not: Her kayıt fsync ile diske yazılır (dayanıklılık); sonuçlar diskin hızına bağlıdır.
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from chainlog import __version__, crypto  # noqa: E402
from chainlog.agent.core import create_identity, load_identity, make_envelope  # noqa: E402
from chainlog.demo import DemoLab  # noqa: E402
from chainlog.keyring import AgentRegistry, create_keyring  # noqa: E402
from chainlog.ledger import Ledger  # noqa: E402
from chainlog.models import LogInput, TamperRequest  # noqa: E402
from chainlog.storage import Layout  # noqa: E402
from chainlog.verifier import VerifyCache, verify_store  # noqa: E402

FAST_KDF = {"n": 2**14, "r": 8, "p": 1}  # Anahtar sarma hızı ölçümü etkilemesin diye (kurulumda kullanılır)

SAMPLE = LogInput(
    source="auth-service", level="WARNING", event_type="LOGIN_FAILED", actor="user-4821",
    message="Başarısız giriş denemesi: 3 kez hatalı parola, kaynak IP 10.0.4.17, hesap geçici olarak kilitlendi.",
    metadata={"ip": "10.0.4.17", "attempts": 3, "lockout_minutes": 15},
)


def setup(root: Path, block_size: int):
    layout = Layout(root / "data")
    layout.root.mkdir(parents=True)
    keys = create_keyring(layout, "bench-server-pass", "bench-auditor-pass", root / "aud.json", FAST_KDF, 1000)
    Ledger.initialize(layout.root, keys)
    return layout, keys, Ledger(layout.root, keys, block_max_records=block_size, max_pending=10**9)


def rate(n: int, seconds: float) -> float:
    return n / seconds if seconds else float("inf")


def bench(records: int, block_size: int) -> dict:
    out: dict = {
        "version": __version__, "records": records, "block_size": block_size,
        "python": platform.python_version(), "platform": platform.platform(terse=True),
        "cpu": platform.processor() or platform.machine(),
    }
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # 1) v2: sunucu tarafı şifreleme
        layout, keys, ledger = setup(root / "v2", block_size)
        t = time.perf_counter()
        for i in range(records):
            ledger.ingest(SAMPLE)
            if ledger.should_autoseal():
                ledger.seal()
        dt = time.perf_counter() - t
        out["ingest_v2_per_sec"] = round(rate(records, dt))

        # 2) v3: agent zarfı (agent tarafı ve sunucu tarafı ayrı ölçülür)
        layout3, keys3, ledger3 = setup(root / "v3", block_size)
        pub = create_identity(root / "agent")
        AgentRegistry(layout3, keys3).register("ag_bench", pub)
        akey = load_identity(root / "agent")
        t = time.perf_counter()
        envs = [make_envelope(akey, "ag_bench", i, keys3.auditor_public_raw, SAMPLE) for i in range(records)]
        out["agent_encrypt_sign_per_sec"] = round(rate(records, time.perf_counter() - t))
        t = time.perf_counter()
        for i in range(0, len(envs), 100):  # agent varsayılan parti boyutu
            _, err = ledger3.ingest_envelopes(envs[i : i + 100], "ag_bench")
            assert err is None
            if ledger3.should_autoseal():
                ledger3.seal()
        out["ingest_v3_server_per_sec"] = round(rate(records, time.perf_counter() - t))

        # 3) Mühürleme (tam blok)
        for _ in range(block_size):
            ledger.ingest(SAMPLE)
        t = time.perf_counter()
        ledger.seal()
        out["seal_ms_full_block"] = round((time.perf_counter() - t) * 1000, 1)

        # 4) Doğrulama
        total = records + block_size
        cold = []
        for _ in range(3):
            t = time.perf_counter()
            rep = verify_store(layout.root, keys.root, load_blocks=False).report
            cold.append(time.perf_counter() - t)
        assert rep is not None and rep.valid
        cache = VerifyCache()
        verify_store(layout.root, keys.root, cache=cache, load_blocks=False)
        warm = []
        for _ in range(3):
            t = time.perf_counter()
            verify_store(layout.root, keys.root, cache=cache, load_blocks=False)
            warm.append(time.perf_counter() - t)
        out["verify_records"] = total
        out["verify_cold_s"] = round(statistics.median(cold), 3)
        out["verify_cold_records_per_sec"] = round(rate(total, statistics.median(cold)))
        out["verify_cached_s"] = round(statistics.median(warm), 3)
        out["verify_speedup"] = round(statistics.median(cold) / statistics.median(warm), 1)

        # 5) Depolama
        plain = len(crypto.canonical_json(SAMPLE.model_dump()))
        disk = sum(p.stat().st_size for p in (layout.root / "blocks").iterdir())
        out["plaintext_bytes_per_log"] = plain
        out["ciphertext_bytes_per_log"] = len(crypto.b64d(rep and ledger.read_block(1).records[0].ct_b64))  # type: ignore[union-attr]
        out["disk_bytes_per_log"] = round(disk / total)

        # 6) Saldırı tespit matrisi
        layout_d, keys_d, led_d = setup(root / "demo", block_size)
        lab = DemoLab(led_d)
        for size in (6, 6, 6):
            lab.seed(size)
            led_d.seal()
        lab.seed(3)
        attacks = {}
        for action, bi, pos in [
            ("modify_ciphertext", 1, 2), ("delete_record", 1, 3), ("duplicate_record", 1, 0),
            ("modify_timestamp", 2, 0), ("delete_block", 1, 0), ("truncate_tail", 1, 0),
            ("delete_pending", 1, 0), ("forge_rehash", 1, 1),
        ]:
            lab.tamper(TamperRequest(action=action, block_index=bi, record_pos=pos))
            r = verify_store(layout_d.root, keys_d.root).report
            assert r is not None
            attacks[action] = sorted({f"{i.scope}:{i.check}" for i in r.issues}) if not r.valid else []
            assert lab.restore().valid
        out["attacks_detected"] = sum(1 for v in attacks.values() if v)
        out["attacks_total"] = len(attacks)
        out["attacks"] = attacks
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", type=int, default=20_000)
    ap.add_argument("--block-size", type=int, default=500)
    ap.add_argument("--json")
    a = ap.parse_args()
    res = bench(a.records, a.block_size)
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    w = 48
    print(f"ChainLog {res['version']} | Python {res['python']} | {res['platform']}")
    print(f"{'Kayıt sayısı':<{w}}{res['records']:,}  (blok boyutu {res['block_size']})")
    print(f"{'Log alımı, sunucu şifreler (v2)':<{w}}{res['ingest_v2_per_sec']:,} log/sn")
    print(f"{'Agent: şifrele + imzala':<{w}}{res['agent_encrypt_sign_per_sec']:,} log/sn")
    print(f"{'Log alımı, agent zarfı (v3, 100 zarflık parti)':<{w}}{res['ingest_v3_server_per_sec']:,} log/sn")
    print(f"{'Mühürleme (tam blok)':<{w}}{res['seal_ms_full_block']} ms")
    print(f"{'Tam doğrulama':<{w}}{res['verify_cold_s']} sn ({res['verify_cold_records_per_sec']:,} kayıt/sn)")
    print(f"{'Önbellekli doğrulama':<{w}}{res['verify_cached_s']} sn ({res['verify_speedup']}x hızlı)")
    print(f"{'Boyut: düz metin -> şifreli -> diskte':<{w}}{res['plaintext_bytes_per_log']} B -> {res['ciphertext_bytes_per_log']} B -> {res['disk_bytes_per_log']} B")
    print(f"{'Saldırı tespiti':<{w}}{res['attacks_detected']}/{res['attacks_total']}")
    for k, v in res["attacks"].items():
        print(f"    {k:<20} {', '.join(v) if v else 'YAKALANMADI'}")


if __name__ == "__main__":
    main()
