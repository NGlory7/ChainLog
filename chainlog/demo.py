"""Kurcalama (tamper) laboratuvarı — YALNIZCA demo modunda (`--demo`) etkindir.

Saldırılar gerçek bir saldırganın yapacağı gibi doğrudan DİSKTEKİ dosyalara uygulanır;
ardından doğrulayıcının (diskten okuyarak) bunları yakaladığı gösterilir.
Üretim modunda bu modül API'ye bağlanmaz: denetim logu silmenin/sıfırlamanın API yolu olmaz.
"""

from __future__ import annotations

import base64
import json
import shutil
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .ledger import Ledger, create_genesis
from .merkle import merkle_root
from .models import BlockHeader, EncryptedRecord, LogInput, TamperRequest, VerificationReport
from .records import compute_block_hash, compute_record_hash
from .storage import Layout, atomic_write_bytes, atomic_write_json, list_block_files, read_json, read_pending_lines
from .verifier import verify_store

SNAPSHOT_FILES = ("checkpoint.json", "pending.jsonl")
# Yedeği doğrulayabilmek için gereken bağlam (agent kayıtları, anahtar rotasyonları, arşiv çapası).
# Bunlar yalnızca doğrulama için kopyalanır; geri yüklemede veri klasörüne GERİ YAZILMAZ
# (ör. sonradan yapılan bir agent iptali yedeğe dönülerek geri alınamaz).
CONTEXT_FILES = ("agents.json", "keyring.json", "archive_anchor.json")

SAMPLE_EVENTS: list[dict[str, Any]] = [
    {"source": "auth-gateway", "level": "AUDIT", "event_type": "ADMIN_LOGIN", "actor": "sec-ops@corp.local",
     "message": "MFA doğrulaması ile yönetici paneline oturum açıldı.",
     "metadata": {"ip": "10.20.4.15", "mfa": "webauthn"}},
    {"source": "firewall-edge", "level": "WARNING", "event_type": "PORT_SCAN_BLOCKED", "actor": "fw-sensor-01",
     "message": "Dış kaynaktan gelen ardışık bağlantı denemeleri engellendi.",
     "metadata": {"src_ip": "198.51.100.42", "ports_probed": 18}},
    {"source": "iam-service", "level": "AUDIT", "event_type": "ROLE_GRANTED", "actor": "iam-admin",
     "message": "Kullanıcıya geçici 'db-reader' rolü 4 saatliğine verildi.",
     "metadata": {"target_user": "analyst-07", "ttl_hours": 4}},
    {"source": "db-proxy", "level": "ERROR", "event_type": "QUERY_DENIED", "actor": "svc-reporting",
     "message": "PII tablosuna yetkisiz SELECT sorgusu reddedildi.",
     "metadata": {"table": "customers_pii", "policy": "deny-pii-default"}},
    {"source": "edr-agent", "level": "CRITICAL", "event_type": "SUSPICIOUS_PROCESS", "actor": "host-ws-114",
     "message": "Şüpheli PowerShell kodlanmış komut çalıştırma girişimi durduruldu.",
     "metadata": {"pid": 4412, "action": "QUARANTINE"}},
    {"source": "backup-job", "level": "INFO", "event_type": "BACKUP_COMPLETED", "actor": "scheduler",
     "message": "Gece yedeği tamamlandı ve WORM depolamaya kopyalandı.",
     "metadata": {"size_gb": 182, "duration_min": 41}},
    {"source": "vpn-gw", "level": "WARNING", "event_type": "GEO_ANOMALY", "actor": "user-ayse",
     "message": "Kısa sürede iki farklı ülkeden VPN oturumu açıldı.",
     "metadata": {"countries": ["TR", "NL"], "minutes_between": 12}},
    {"source": "kms", "level": "AUDIT", "event_type": "KEY_ROTATION_CHECK", "actor": "kms-scheduler",
     "message": "HSM anahtar rotasyon durumu doğrulandı.",
     "metadata": {"active_keys": 12, "next_rotation_days": 27}},
]


class DemoError(Exception):
    pass


class DemoLab:
    def __init__(self, ledger: Ledger) -> None:
        self.ledger = ledger
        self.layout = ledger.layout
        self.snapshot_root = self.layout.root / "demo_snapshot"
        ledger.on_change = self._after_change
        if not self.snapshot_root.exists():
            self._after_change(ledger)

    # --- Snapshot (her geçerli değişiklikten sonra; pending dahil) ---

    def _after_change(self, ledger: Ledger) -> None:
        if not ledger.verify().valid:
            return
        tmp = self.layout.root / "demo_snapshot.tmp"
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.copytree(self.layout.blocks, tmp / "blocks")
        for name in SNAPSHOT_FILES + CONTEXT_FILES:
            src = self.layout.root / name
            if src.exists():
                shutil.copy2(src, tmp / name)
        shutil.rmtree(self.snapshot_root, ignore_errors=True)
        tmp.rename(self.snapshot_root)

    def restore(self) -> VerificationReport:
        with self.ledger._lock:
            if not self.snapshot_root.exists():
                raise DemoError("Geri yüklenecek temiz yedek yok.")
            # Önce yedeği doğrula, SONRA yerine koy (v1'de tersiydi).
            snap = verify_store(self.snapshot_root, self.ledger.keys.root)
            if not snap.report or not snap.report.valid:
                raise DemoError("Yedek de bozuk; geri yükleme yapılmadı.")
            # Yedekten SONRA gelen, imzası geçerli ve sırası kesintisiz bekleyen kayıtları koru
            # (zincir bozukken alınan gerçek loglar geri yüklemede kaybolmamalı).
            current = verify_store(self.layout.root, self.ledger.keys.root)
            next_seq = snap.report.sealed_records + snap.report.pending_records
            carry = []
            for rec in sorted(current.pending, key=lambda r: r.seq):
                if rec.seq < next_seq:
                    continue
                if rec.seq != next_seq or not self._signed_ok(rec):
                    break
                carry.append(rec)
                next_seq += 1

            shutil.rmtree(self.layout.blocks)
            shutil.copytree(self.snapshot_root / "blocks", self.layout.blocks)
            for name in SNAPSHOT_FILES:
                src = self.snapshot_root / name
                if src.exists():
                    shutil.copy2(src, self.layout.root / name)
            self.ledger._reload_counters()
            if carry:
                with open(self.layout.pending, "a", encoding="utf-8", newline="\n") as fh:
                    fh.writelines(r.model_dump_json() + "\n" for r in carry)
                self.ledger._reload_counters()
                self.ledger._update_checkpoint_after_ingest(carry[-1])
            report = self.ledger.verify()
            if report.valid:
                self._after_change(self.ledger)
            return report

    def _signed_ok(self, rec: EncryptedRecord) -> bool:
        from . import crypto
        from .records import record_sig_message

        h = compute_record_hash(rec)
        return h == rec.record_hash and crypto.verify(
            self.ledger.keys.root, crypto.RECORD_SIG_DOMAIN, record_sig_message(h), rec.sig_b64
        )

    def reset(self) -> VerificationReport:
        with self.ledger._lock:
            shutil.rmtree(self.layout.blocks, ignore_errors=True)
            for name in SNAPSHOT_FILES:
                (self.layout.root / name).unlink(missing_ok=True)
            create_genesis(self.layout, self.ledger.keys)
            self.ledger._reload_counters()
            self._after_change(self.ledger)
            return self.ledger.verify()

    def seed(self, count: int) -> list[EncryptedRecord]:
        import random

        chosen = random.sample(SAMPLE_EVENTS, k=min(count, len(SAMPLE_EVENTS)))
        return [self.ledger.ingest(LogInput(**e)) for e in chosen]

    # --- Saldırılar (doğrudan dosyalar üzerinde) ---

    def tamper(self, req: TamperRequest) -> dict[str, Any]:
        with self.ledger._lock:
            summary = getattr(self, f"_t_{req.action}")(req)
            return {"summary": summary, "verification": self.ledger.verify().model_dump()}

    def _block_file(self, index: int) -> Path:
        path = self.layout.block_path(index)
        if not path.exists():
            raise DemoError(f"Blok #{index} dosyası yok.")
        return path

    def _record(self, data: dict, pos: int) -> dict:
        if not 0 <= pos < len(data["records"]):
            raise DemoError("Hedef blokta bu konumda kayıt yok.")
        return data["records"][pos]

    @staticmethod
    def _flip(ct_b64: str, mask: int) -> str:
        raw = bytearray(base64.b64decode(ct_b64))
        raw[0] ^= mask
        return base64.b64encode(bytes(raw)).decode("ascii")

    def _t_modify_ciphertext(self, req: TamperRequest) -> str:
        path = self._block_file(req.block_index)
        data = read_json(path)
        rec = self._record(data, req.record_pos)
        rec["ct_b64"] = self._flip(rec["ct_b64"], 0xFF)
        atomic_write_json(path, data)
        return f"Blok #{req.block_index}, seq {rec['seq']}: şifreli metinde 1 bayt değiştirildi."

    def _t_delete_record(self, req: TamperRequest) -> str:
        path = self._block_file(req.block_index)
        data = read_json(path)
        rec = self._record(data, req.record_pos)
        data["records"].remove(rec)
        atomic_write_json(path, data)
        return f"Blok #{req.block_index} içinden seq {rec['seq']} silindi."

    def _t_duplicate_record(self, req: TamperRequest) -> str:
        path = self._block_file(req.block_index)
        data = read_json(path)
        if not data["records"]:
            raise DemoError("Blokta kopyalanacak kayıt yok.")
        data["records"].append(dict(data["records"][-1]))
        atomic_write_json(path, data)
        return (f"Blok #{req.block_index} sonuna son kaydın kopyası eklendi "
                "(v1'deki Merkle CVE-2012-2459 saldırısı).")

    def _t_modify_timestamp(self, req: TamperRequest) -> str:
        path = self._block_file(req.block_index)
        data = read_json(path)
        old = data["header"]["timestamp"]
        data["header"]["timestamp"] = (datetime.fromisoformat(old) - timedelta(hours=2)).isoformat(timespec="microseconds")
        atomic_write_json(path, data)
        return f"Blok #{req.block_index} zaman damgası 2 saat geri alındı (timestomping)."

    def _t_delete_block(self, req: TamperRequest) -> str:
        files = list_block_files(self.layout)
        if req.block_index >= len(files) - 1:
            raise DemoError("Aradan silme için son bloktan önceki bir blok seçin (son blok için 'Kuyruk Kes').")
        self._block_file(req.block_index).unlink()
        # Saldırgan boşluk kalmasın diye sonraki dosyaları yeniden numaralandırır.
        for no, p in list_block_files(self.layout):
            if no > req.block_index:
                p.rename(self.layout.block_path(no - 1))
        return f"Blok #{req.block_index} silindi ve sonraki dosyalar yeniden numaralandırıldı."

    def _t_truncate_tail(self, req: TamperRequest) -> str:
        files = list_block_files(self.layout)
        if len(files) < 2:
            raise DemoError("Genesis dışında blok yok.")
        no, path = files[-1]
        path.unlink()
        return f"Son blok (#{no}) silindi (kuyruk kesme; v1 bunu yakalayamıyordu)."

    def _t_delete_pending(self, req: TamperRequest) -> str:
        lines = read_pending_lines(self.layout)
        if not lines:
            raise DemoError("Bekleyen kayıt yok; önce log ekleyin.")
        pos = min(req.record_pos, len(lines) - 1)
        removed = json.loads(lines.pop(pos))
        atomic_write_bytes(self.layout.pending, "".join(ln + "\n" for ln in lines).encode("utf-8"))
        return f"Mühürlenmemiş kayıt seq {removed['seq']} pending.jsonl dosyasından silindi."

    def _t_forge_rehash(self, req: TamperRequest) -> str:
        path = self._block_file(req.block_index)
        data = read_json(path)
        rec = self._record(data, req.record_pos)
        rec["ct_b64"] = self._flip(rec["ct_b64"], 0xAA)
        # Saldırgan imza anahtarı olmadan yapabileceği her şeyi yeniden hesaplar:
        rec["record_hash"] = compute_record_hash(EncryptedRecord.model_validate(rec))
        hdr = data["header"]
        hdr["merkle_root"] = merkle_root([bytes.fromhex(r["record_hash"]) for r in data["records"]])
        data["block_hash"] = compute_block_hash(BlockHeader.model_validate(hdr))
        atomic_write_json(path, data)
        return (f"Blok #{req.block_index}, seq {rec['seq']} değiştirildi; record_hash, Merkle kökü ve "
                "blok özeti yeniden hesaplandı. Ed25519 imzaları ve sonraki bloğun bağı yine yakalar.")
