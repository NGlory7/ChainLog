"""Append-only dosya düzeni ve atomik yazma.

data/
├── keyring.json      # Parola ile sarılmış imza anahtarı + denetçi genel anahtarı (imzalı bağ)
├── auth.json         # API token özetleri (HMAC korumalı)
├── checkpoint.json   # İmzalı son durum
├── pending.jsonl     # Mühürlenmemiş, imzalı şifreli kayıtlar (yalnızca sona eklenir)
├── agents.json       # Kayıtlı agent'lar (sunucu imzalı kayıtlar + HMAC)
├── archive_anchor.json # Arşive taşınan blokların imzalı özeti (varsa)
└── blocks/
    ├── 00000000.json # Genesis
    └── 00000001.json # Her blok bir kez yazılır, asla üzerine yazılmaz
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

BLOCK_FILE_RE = re.compile(r"^(\d{8})\.json$")


@dataclass(frozen=True)
class Layout:
    root: Path

    @property
    def keyring(self) -> Path:
        return self.root / "keyring.json"

    @property
    def auth(self) -> Path:
        return self.root / "auth.json"

    @property
    def checkpoint(self) -> Path:
        return self.root / "checkpoint.json"

    @property
    def pending(self) -> Path:
        return self.root / "pending.jsonl"

    @property
    def blocks(self) -> Path:
        return self.root / "blocks"

    @property
    def agents(self) -> Path:
        return self.root / "agents.json"

    @property
    def archive_anchor(self) -> Path:
        return self.root / "archive_anchor.json"

    @property
    def server_lock(self) -> Path:
        return self.root / ".server.lock"

    def block_path(self, index: int) -> Path:
        return self.blocks / f"{index:08d}.json"


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Geçici dosyaya yaz + fsync + os.replace: yarım yazılmış dosya oluşmaz."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def atomic_write_json(path: Path, obj: Any) -> None:
    atomic_write_bytes(path, (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))


def write_new_json(path: Path, obj: Any) -> None:
    """Var olan dosyanın üzerine asla yazmaz (bloklar değiştirilemez)."""
    if path.exists():
        raise FileExistsError(f"{path.name} zaten var; bloklar üzerine yazılamaz.")
    atomic_write_json(path, obj)


def append_line(path: Path, line: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(line + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def append_lines(path: Path, lines: list[str]) -> None:
    """Birden çok satırı tek yazma + tek fsync ile ekler (grup commit)."""
    if not lines:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write("".join(line + "\n" for line in lines))
        fh.flush()
        os.fsync(fh.fileno())


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def list_block_files(layout: Layout) -> list[tuple[int, Path]]:
    """Blok dosyalarını numaraya göre sıralı döndürür (dosya adındaki numara)."""
    if not layout.blocks.exists():
        return []
    out: list[tuple[int, Path]] = []
    for p in layout.blocks.iterdir():
        m = BLOCK_FILE_RE.match(p.name)
        if m:
            out.append((int(m.group(1)), p))
    return sorted(out)


def read_pending_lines(layout: Layout) -> list[str]:
    if not layout.pending.exists():
        return []
    return [ln for ln in layout.pending.read_text(encoding="utf-8").splitlines() if ln.strip()]


def pid_alive(pid: int) -> bool:
    """Süreç yaşıyor mu? (Windows'ta os.kill(pid, 0) süreci SONLANDIRIR; kullanılmaz.)"""
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class ServerRunning(Exception):
    pass


def _lock_pid(path: Path) -> int:
    try:
        return int(path.read_text(encoding="ascii").strip() or "0")
    except (OSError, ValueError):
        return 0


def acquire_server_lock(layout: Layout) -> None:
    """Sunucu açıkken çevrimdışı yönetim komutları (rotasyon, arşiv) çalışmasın diye kilit."""
    path = layout.server_lock
    if path.exists():
        pid = _lock_pid(path)
        if pid_alive(pid):
            raise ServerRunning(f"Bu veri klasörü için sunucu zaten çalışıyor (pid {pid}).")
        path.unlink(missing_ok=True)  # Çökmüş sunucudan kalan bayat kilit
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(str(os.getpid()))


def release_server_lock(layout: Layout) -> None:
    if _lock_pid(layout.server_lock) == os.getpid():
        layout.server_lock.unlink(missing_ok=True)


def ensure_server_stopped(layout: Layout) -> None:
    path = layout.server_lock
    if path.exists() and pid_alive(_lock_pid(path)):
        raise ServerRunning(
            f"Bu işlem için sunucunun kapalı olması gerekir (çalışan pid {_lock_pid(path)}). Önce sunucuyu durdurun."
        )
