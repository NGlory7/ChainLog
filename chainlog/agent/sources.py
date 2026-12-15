"""Log kaynakları. Her kaynak bir imleç (cursor) tutar; imleç yalnızca olay şifrelenip agent
kuyruğuna (spool) yazıldıktan SONRA ilerler, bu yüzden çökme log kaybettirmez.

- FileSource            : uygulama log dosyaları (glob, döndürme/rotation algılama, JSON satırları)
- WindowsEventSource    : Windows olay günlüğü (wevtutil; ek bağımlılık yok). Uygulama modunda
                          sağlayıcı (Provider) filtresi zorunludur.
- JournaldSource        : Linux systemd journal (journalctl -o json). Uygulama modunda unit filtresi.

Güvenlik notu: kaynaktan okunan veri DIŞ veridir; XML/JSON ayrıştırması sınırlıdır ve hiçbir
alan komut satırına kaçışsız eklenmez (sağlayıcı/unit adları beyaz listeyle doğrulanır).
"""

from __future__ import annotations

import ctypes
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL", "AUDIT")
LEVEL_RANK = {"DEBUG": 0, "INFO": 1, "AUDIT": 1, "WARNING": 2, "ERROR": 3, "CRITICAL": 4}
SAFE_NAME = re.compile(r"^[A-Za-z0-9 _.\-/@]{1,128}$")
MAX_LINE = 32_768

Event = dict[str, Any]


class SourceError(Exception):
    pass


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _norm_level(v: Any) -> str:
    s = str(v or "").upper()
    if s in ("WARN",):
        return "WARNING"
    if s in ("FATAL", "CRIT", "EMERG", "ALERT"):
        return "CRITICAL"
    if s in ("ERR",):
        return "ERROR"
    if s in ("TRACE", "VERBOSE"):
        return "DEBUG"
    if s in ("NOTICE",):
        return "INFO"
    return s if s in LEVELS else "INFO"


class Source:
    kind = "base"

    def __init__(self, source_id: str) -> None:
        self.id = source_id
        self.cursor: dict[str, Any] = {}

    def initialize(self, backfill: bool) -> None:
        """İlk çalıştırma: varsayılan olarak geçmiş loglar alınmaz (yalnızca bundan sonrası)."""

    def poll(self, limit: int) -> list[tuple[Event, dict[str, Any]]]:
        raise NotImplementedError

    def describe(self) -> str:
        return self.id


# --- Dosya ---

_LEVEL_RX = re.compile(r"\b(CRITICAL|FATAL|ERROR|ERR|WARNING|WARN|INFO|NOTICE|DEBUG|TRACE)\b", re.IGNORECASE)
_TS_RX = re.compile(r"^\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")


def parse_line(line: str, default_source: str) -> Event:
    line = line.rstrip("\r\n")
    ev: Event = {"source": default_source, "level": "INFO", "event_type": "LOG_LINE", "message": line or "(boş satır)"}
    stripped = line.lstrip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            msg = obj.pop("message", None) or obj.pop("msg", None) or obj.pop("event", None)
            ev["message"] = str(msg) if msg else line
            ev["level"] = _norm_level(obj.pop("level", None) or obj.pop("lvl", None) or obj.pop("severity", None))
            ts = obj.pop("timestamp", None) or obj.pop("time", None) or obj.pop("ts", None) or obj.pop("@timestamp", None)
            if ts:
                ev["occurred_at"] = str(ts)[:64]
            src = obj.pop("logger", None) or obj.pop("source", None)
            if src:
                ev["metadata_logger"] = str(src)[:128]
            ev["event_type"] = str(obj.pop("event_type", None) or "JSON_LINE")[:128]
            ev["metadata"] = obj
            return ev
    m = _LEVEL_RX.search(line[:200])
    if m:
        ev["level"] = _norm_level(m.group(1))
    t = _TS_RX.match(stripped)
    if t:
        ev["occurred_at"] = t.group(1)[:64]
        # "2026-.. ERROR mesaj" -> mesaj (zaman ve seviye zaten ayrı alanlarda)
        rest = stripped[t.end():].lstrip("] \t")
        lv = _LEVEL_RX.match(rest)
        if lv:
            rest = rest[lv.end():].lstrip(" :-\t]")
        ev["message"] = rest or line
    return ev


class FileSource(Source):
    """Bir veya daha çok glob desenini izler. Her dosya için (ilk 64 baytın parmak izi, ofset)
    tutulur: dosya küçülür veya parmak izi değişirse (rotation) baştan okunur."""

    kind = "file"

    def __init__(self, source_id: str, patterns: list[str], source_name: str) -> None:
        super().__init__(source_id)
        self.patterns = patterns
        self.source_name = source_name
        self.cursor = {"files": {}, "initialized": False}

    def _paths(self) -> list[str]:
        out: set[str] = set()
        for pat in self.patterns:
            out.update(p for p in glob.glob(os.path.expanduser(pat)) if os.path.isfile(p))
        return sorted(out)

    FP_BYTES = 64

    @staticmethod
    def _fp(path: str, length: int) -> str:
        """Dosyanın ilk `length` baytının parmak izi. Uzunluk kayıt anında sabitlenir: dosyaya
        ekleme yapılması parmak izini değiştirmez, dosyanın değiştirilmesi/döndürülmesi değiştirir."""
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read(length)).hexdigest()[:16]

    def _ident(self, path: str, size: int) -> dict[str, Any]:
        fpl = min(self.FP_BYTES, size)
        return {"fp": self._fp(path, fpl), "fpl": fpl}

    def initialize(self, backfill: bool) -> None:
        if self.cursor.get("initialized"):
            return
        files = {}
        for p in self._paths():
            try:
                size = os.path.getsize(p)
                files[p] = {**self._ident(p, size), "off": 0 if backfill else size}
            except OSError:
                continue
        self.cursor = {"files": files, "initialized": True}

    def poll(self, limit: int) -> list[tuple[Event, dict[str, Any]]]:
        out: list[tuple[Event, dict[str, Any]]] = []
        files = dict(self.cursor.get("files", {}))
        for path in self._paths():
            if len(out) >= limit:
                break
            try:
                size = os.path.getsize(path)
                st = files.get(path)
                if st is None:  # Sonradan oluşan dosya: baştan okunur
                    st = {**self._ident(path, size), "off": 0}
                rotated = size < st["off"] or size < st.get("fpl", 0) or self._fp(path, st.get("fpl", 0)) != st["fp"]
            except OSError:
                continue
            if rotated:  # döndürülmüş / kesilmiş / değiştirilmiş dosya: baştan
                st = {**self._ident(path, size), "off": 0}
            if st["fpl"] < self.FP_BYTES and size > st["fpl"] and st["off"] == 0:
                st = {**self._ident(path, size), "off": 0}
            off = st["off"]
            ident = {"fp": st["fp"], "fpl": st["fpl"]}
            if size == off:
                files[path] = {**ident, "off": off}
                continue
            with open(path, "rb") as fh:
                fh.seek(off)
                while len(out) < limit:
                    raw = fh.readline(MAX_LINE)
                    if not raw:
                        break
                    if not raw.endswith(b"\n") and len(raw) < MAX_LINE:
                        break  # yarım satır: yazılması bitince okunur
                    off += len(raw)
                    files[path] = {**ident, "off": off}
                    if not raw.strip():
                        continue
                    ev = parse_line(raw.decode("utf-8", errors="replace"), self.source_name)
                    meta = ev.setdefault("metadata", {})
                    meta["file"] = os.path.basename(path)
                    if "metadata_logger" in ev:
                        meta["logger"] = ev.pop("metadata_logger")
                    out.append((ev, {"files": dict(files), "initialized": True}))
            files.setdefault(path, {**ident, "off": off})
        self.cursor = {"files": files, "initialized": True}
        return out

    def describe(self) -> str:
        return f"dosya: {', '.join(self.patterns)}"


# --- Windows olay günlüğü ---

_EVT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_WIN_LEVEL = {1: "CRITICAL", 2: "ERROR", 3: "WARNING", 4: "INFO", 0: "INFO", 5: "DEBUG"}
# Kayıt silme olayları: saldırganların iz silme girişimini görünür kılar
_CLEAR_EVENTS = {("Security", 1102), ("System", 104)}


def _ansi() -> str:
    if sys.platform == "win32":
        return f"cp{ctypes.windll.kernel32.GetACP()}"
    return "utf-8"


def _wevtutil(args: list[str]) -> str:
    try:
        r = subprocess.run(["wevtutil", *args], capture_output=True, timeout=60)
    except FileNotFoundError as exc:
        raise SourceError("wevtutil bulunamadı (yalnızca Windows).") from exc
    if r.returncode != 0:
        msg = r.stderr.decode(_ansi(), errors="replace").strip().splitlines()
        raise SourceError(f"wevtutil hata {r.returncode}: {msg[0] if msg else ''}")
    return r.stdout.decode(_ansi(), errors="replace")


def parse_windows_events(xml_text: str, channel: str) -> list[tuple[int, Event]]:
    if not xml_text.strip():
        return []
    root = ET.fromstring(xml_text)
    out = []
    for e in root.iter(f"{_EVT_NS}Event"):
        sysn = e.find(f"{_EVT_NS}System")
        if sysn is None:
            continue
        rid = int(sysn.findtext(f"{_EVT_NS}EventRecordID") or 0)
        prov = sysn.find(f"{_EVT_NS}Provider")
        provider = prov.get("Name", "?") if prov is not None else "?"
        eid = int((sysn.findtext(f"{_EVT_NS}EventID") or "0").strip() or 0)
        lvl = int(sysn.findtext(f"{_EVT_NS}Level") or 4)
        tc = sysn.find(f"{_EVT_NS}TimeCreated")
        keywords = sysn.findtext(f"{_EVT_NS}Keywords") or ""
        level = _WIN_LEVEL.get(lvl, "INFO")
        if channel == "Security":
            level = "AUDIT"
            if keywords.lower().startswith("0x801"):  # Audit Failure
                level = "WARNING"
        msg = None
        ri = e.find(f"{_EVT_NS}RenderingInfo")
        if ri is not None:
            msg = ri.findtext(f"{_EVT_NS}Message")
        data = {}
        ed = e.find(f"{_EVT_NS}EventData")
        if ed is not None:
            for i, d in enumerate(ed.findall(f"{_EVT_NS}Data")):
                data[d.get("Name") or f"data{i}"] = (d.text or "")[:512]
        sec = sysn.find(f"{_EVT_NS}Security")
        ev: Event = {
            "source": provider[:128],
            "level": level,
            "event_type": f"{channel}/{eid}",
            "actor": (sec.get("UserID") if sec is not None and sec.get("UserID") else "system")[:128],
            "message": (msg or f"{provider} olay {eid}").strip() or f"{provider} olay {eid}",
            "metadata": {"channel": channel, "event_id": eid, "record_id": rid,
                         "computer": sysn.findtext(f"{_EVT_NS}Computer") or "", "data": data},
        }
        if tc is not None and tc.get("SystemTime"):
            ev["occurred_at"] = tc.get("SystemTime")
        if (channel, eid) in _CLEAR_EVENTS:
            ev["level"] = "CRITICAL"
            ev["event_type"] = "LOG_CLEARED"
        out.append((rid, ev))
    return out


class WindowsEventSource(Source):
    kind = "windows"

    def __init__(self, source_id: str, channel: str, providers: list[str] | None, min_level: str = "DEBUG") -> None:
        super().__init__(source_id)
        if not SAFE_NAME.match(channel):
            raise SourceError(f"Geçersiz kanal adı: {channel!r}")
        for p in providers or []:
            if not SAFE_NAME.match(p) or "'" in p:
                raise SourceError(f"Geçersiz sağlayıcı adı: {p!r}")
        self.channel = channel
        self.providers = providers or []
        self.min_rank = LEVEL_RANK.get(min_level, 0)
        self.cursor = {"rid": None}

    def _latest_rid(self) -> int:
        out = parse_windows_events(_wevtutil(["qe", self.channel, "/c:1", "/rd:true", "/f:xml", "/e:Events"]), self.channel)
        return out[0][0] if out else 0

    def initialize(self, backfill: bool) -> None:
        if self.cursor.get("rid") is None:
            self.cursor = {"rid": 0 if backfill else self._latest_rid()}

    def _query(self, after: int) -> str:
        cond = f"(EventRecordID>{after})"
        if self.providers:
            names = " or ".join(f"@Name='{p}'" for p in self.providers)
            cond = f"Provider[{names}] and {cond}"
        return f"*[System[{cond}]]"

    def poll(self, limit: int) -> list[tuple[Event, dict[str, Any]]]:
        after = int(self.cursor.get("rid") or 0)
        latest = self._latest_rid()
        out: list[tuple[Event, dict[str, Any]]] = []
        if latest < after:
            # Kayıt numarası geriye gitti: günlük temizlenmiş/sıfırlanmış. Bu bir saldırı göstergesidir.
            out.append(({
                "source": "chainlog-agent", "level": "CRITICAL", "event_type": "LOG_RESET_DETECTED",
                "message": f"Windows '{self.channel}' günlüğünün kayıt numarası {after} -> {latest} geriye gitti "
                           "(günlük temizlenmiş veya sıfırlanmış olabilir).",
                "metadata": {"channel": self.channel, "previous_record_id": after, "latest_record_id": latest},
            }, {"rid": 0}))
            after = 0
        text = _wevtutil(["qe", self.channel, f"/q:{self._query(after)}", "/f:RenderedXml", f"/c:{limit}", "/e:Events"])
        for rid, ev in parse_windows_events(text, self.channel):
            after = max(after, rid)
            if LEVEL_RANK.get(ev["level"], 1) < self.min_rank and ev["event_type"] != "LOG_CLEARED":
                out.append((None, {"rid": after}))  # type: ignore[arg-type]  # filtrelendi; imleç yine ilerler
                continue
            out.append((ev, {"rid": after}))
        self.cursor = {"rid": after}
        return out

    def describe(self) -> str:
        return f"windows:{self.channel}" + (f" (sağlayıcı: {', '.join(self.providers)})" if self.providers else "")


# --- Linux journald ---

_PRIO = {0: "CRITICAL", 1: "CRITICAL", 2: "CRITICAL", 3: "ERROR", 4: "WARNING", 5: "INFO", 6: "INFO", 7: "DEBUG"}


def parse_journal_entry(obj: dict[str, Any]) -> Event:
    msg = obj.get("MESSAGE", "")
    if isinstance(msg, list):  # ikili mesajlar bayt listesi olarak gelir
        msg = bytes(x for x in msg if isinstance(x, int) and 0 <= x < 256).decode("utf-8", errors="replace")
    try:
        prio = int(obj.get("PRIORITY", 6))
    except (TypeError, ValueError):
        prio = 6
    ev: Event = {
        "source": str(obj.get("SYSLOG_IDENTIFIER") or obj.get("_SYSTEMD_UNIT") or obj.get("_COMM") or "journald")[:128],
        "level": _PRIO.get(prio, "INFO"),
        "event_type": f"journal/{obj.get('_SYSTEMD_UNIT', 'unknown')}"[:128],
        "actor": str(obj.get("_UID", "system"))[:128],
        "message": str(msg or "(boş)")[:8000],
        "metadata": {k.lstrip("_").lower(): str(obj[k])[:256] for k in ("_HOSTNAME", "_PID", "_COMM", "_SYSTEMD_UNIT") if k in obj},
    }
    ts = obj.get("__REALTIME_TIMESTAMP")
    if ts:
        try:
            ev["occurred_at"] = _iso(datetime.fromtimestamp(int(ts) / 1_000_000, timezone.utc))
        except (TypeError, ValueError, OverflowError):
            pass
    return ev


class JournaldSource(Source):
    kind = "journald"

    def __init__(self, source_id: str, units: list[str] | None, min_level: str = "DEBUG") -> None:
        super().__init__(source_id)
        for u in units or []:
            if not SAFE_NAME.match(u):
                raise SourceError(f"Geçersiz unit adı: {u!r}")
        self.units = units or []
        self.min_rank = LEVEL_RANK.get(min_level, 0)
        self.cursor = {"cursor": None}

    def _cmd(self) -> list[str]:
        cmd = ["journalctl", "-o", "json", "--no-pager"]
        for u in self.units:
            cmd += ["-u", u]
        return cmd

    def initialize(self, backfill: bool) -> None:
        if self.cursor.get("cursor") is not None:
            return
        if backfill:
            self.cursor = {"cursor": ""}
            return
        try:
            r = subprocess.run([*self._cmd(), "-n", "1"], capture_output=True, timeout=30)
        except FileNotFoundError as exc:
            raise SourceError("journalctl bulunamadı (yalnızca systemd kullanan Linux).") from exc
        lines = [ln for ln in r.stdout.decode("utf-8", errors="replace").splitlines() if ln.strip()]
        self.cursor = {"cursor": json.loads(lines[-1]).get("__CURSOR", "") if lines else ""}

    def poll(self, limit: int) -> list[tuple[Event, dict[str, Any]]]:
        cmd = self._cmd()
        cur = self.cursor.get("cursor") or ""
        if cur:
            cmd.append(f"--after-cursor={cur}")
        out: list[tuple[Event, dict[str, Any]]] = []
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except FileNotFoundError as exc:
            raise SourceError("journalctl bulunamadı.") from exc
        try:
            assert proc.stdout is not None
            for raw in proc.stdout:
                if len(out) >= limit:
                    break
                try:
                    obj = json.loads(raw)
                except ValueError:
                    continue
                cur = obj.get("__CURSOR", cur)
                ev = parse_journal_entry(obj)
                if LEVEL_RANK.get(ev["level"], 1) < self.min_rank:
                    out.append((None, {"cursor": cur}))  # type: ignore[arg-type]
                    continue
                out.append((ev, {"cursor": cur}))
        finally:
            proc.kill()
            proc.wait()
        self.cursor = {"cursor": cur}
        return out

    def describe(self) -> str:
        return "journald" + (f" (unit: {', '.join(self.units)})" if self.units else "")


def build_sources(cfg: "Any") -> list[Source]:
    """Moda göre kaynakları kurar. Uygulama modunda yalnızca uygulamaya bağlı kaynaklara izin verilir."""
    srcs: list[Source] = []
    if cfg.mode == "app":
        app = cfg.app
        if app.files:
            srcs.append(FileSource("app-files", app.files, app.name))
        if app.windows_providers:
            if sys.platform != "win32":
                raise SourceError("windows_providers yalnızca Windows'ta kullanılabilir.")
            srcs.append(WindowsEventSource("app-win", app.windows_channel, app.windows_providers))
        if app.journald_units:
            srcs.append(JournaldSource("app-journal", app.journald_units))
        if not srcs:
            raise SourceError("Uygulama modunda en az bir kaynak gerekli: files, windows_providers veya journald_units.")
    else:
        sysc = cfg.system
        if sys.platform == "win32":
            for ch in sysc.windows_channels:
                srcs.append(WindowsEventSource(f"win-{ch.lower().replace('/', '-')}", ch, None, sysc.min_level))
        elif sysc.journald:
            srcs.append(JournaldSource("journal", None, sysc.min_level))
        if sysc.files:
            srcs.append(FileSource("system-files", sysc.files, "system"))
        if not srcs:
            raise SourceError("Sistem modunda hiç kaynak yok.")
    return srcs
