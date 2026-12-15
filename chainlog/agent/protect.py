"""Agent sırlarının (imza anahtarı, API token) diskte korunması.

Windows: DPAPI (CryptProtectData). Veri, işletim sistemi kullanıcı hesabına (veya
`machine_scope=True` ile makineye) bağlı bir anahtarla şifrelenir; dosya başka bir
makineye/kullanıcıya kopyalansa çözülemez. Parola gerekmez, bu yüzden servis olarak
çalışan bir agent için uygundur.

Diğer sistemler: dosya 0600 izinle yazılır (yalnızca sahibi okuyabilir) ve uyarı verilir.
Daha güçlü koruma için TPM/anahtar halkası (keyring) entegrasyonu ileride eklenebilir.
"""

from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path

from ..storage import atomic_write_bytes

ENTROPY = b"chainlog/agent/v1"
_DPAPI = b"DPAPI1"
_PLAIN = b"PLAIN1"


class ProtectError(Exception):
    pass


if sys.platform == "win32":
    from ctypes import wintypes

    class _Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def _blob(data: bytes) -> tuple[_Blob, ctypes.Array]:
        buf = ctypes.create_string_buffer(data, len(data))
        return _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    def _dpapi(data: bytes, protect: bool, machine_scope: bool) -> bytes:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        inp, _b1 = _blob(data)
        ent, _b2 = _blob(ENTROPY)
        out = _Blob()
        flags = 0x1 | (0x4 if machine_scope else 0)  # UI_FORBIDDEN | LOCAL_MACHINE
        fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
        if protect:
            ok = fn(ctypes.byref(inp), "chainlog-agent", ctypes.byref(ent), None, None, flags, ctypes.byref(out))
        else:
            ok = fn(ctypes.byref(inp), None, ctypes.byref(ent), None, None, flags, ctypes.byref(out))
        if not ok:
            raise ProtectError(f"DPAPI işlemi başarısız (hata {ctypes.GetLastError()}).")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            kernel32.LocalFree(out.pbData)


def protection_method() -> str:
    return "dpapi" if sys.platform == "win32" else "file-permissions"


def write_secret(path: Path, data: bytes, machine_scope: bool = False) -> None:
    path = Path(path)
    if sys.platform == "win32":
        payload = _DPAPI + (b"M" if machine_scope else b"U") + _dpapi(data, True, machine_scope)
    else:
        payload = _PLAIN + data
    atomic_write_bytes(path, payload)
    if sys.platform != "win32":
        os.chmod(path, 0o600)


def read_secret(path: Path) -> bytes:
    raw = Path(path).read_bytes()
    if raw.startswith(_DPAPI):
        if sys.platform != "win32":
            raise ProtectError("Bu sır Windows DPAPI ile korunuyor; yalnızca aynı Windows hesabında çözülebilir.")
        return _dpapi(raw[len(_DPAPI) + 1 :], False, raw[len(_DPAPI) : len(_DPAPI) + 1] == b"M")
    if raw.startswith(_PLAIN):
        return raw[len(_PLAIN) :]
    raise ProtectError(f"{path} tanınmayan biçimde.")
