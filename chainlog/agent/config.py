"""Agent yapılandırması (TOML).

İki mod:
- mode = "app"    : YALNIZCA belirtilen uygulamanın logları (dosyalar, Windows sağlayıcısı,
                    systemd unit). Geniş sistem kanalları bu modda reddedilir: en az veri ilkesi.
- mode = "system" : Genel sistem logları (Windows System/Application/Security kanalları veya journald).

Güvenlik ayarları (sabitlemeler) burada tutulur; token ve agent özel anahtarı ise state_dir
içinde işletim sistemi korumasıyla (DPAPI) saklanır, yapılandırma dosyasında YOKTUR.
"""

from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .. import crypto
from .sources import LEVELS


class ConfigError(Exception):
    pass


@dataclass
class AppConfig:
    name: str = "app"
    files: list[str] = field(default_factory=list)
    windows_providers: list[str] = field(default_factory=list)
    windows_channel: str = "Application"
    journald_units: list[str] = field(default_factory=list)


@dataclass
class SystemConfig:
    windows_channels: list[str] = field(default_factory=lambda: ["System", "Application"])
    journald: bool = True
    files: list[str] = field(default_factory=list)
    min_level: str = "INFO"


@dataclass
class AgentConfig:
    path: Path
    id: str
    label: str
    mode: str
    server: str
    server_root_public_b64: str
    auditor_public_b64: str
    state_dir: Path
    ca_file: str = ""
    poll_seconds: float = 5.0
    batch_size: int = 100
    heartbeat_seconds: int = 300
    spool_max_mb: int = 100
    backfill: bool = False
    machine_scope: bool = False
    redact_enabled: bool = True
    redact_patterns: list[str] = field(default_factory=list)
    app: AppConfig = field(default_factory=AppConfig)
    system: SystemConfig = field(default_factory=SystemConfig)

    @property
    def auditor_public_raw(self) -> bytes:
        return crypto.b64d(self.auditor_public_b64)

    @property
    def auditor_kid(self) -> str:
        return crypto.key_id(self.auditor_public_raw)

    @property
    def server_root_raw(self) -> bytes:
        return crypto.b64d(self.server_root_public_b64)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_server_url(url: str) -> None:
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ConfigError(f"Geçersiz sunucu adresi: {url}")
    if u.scheme == "http" and not _is_loopback(u.hostname):
        raise ConfigError("Ağ üzerinden düz HTTP reddedildi: uzak sunucu için https:// kullanın (token ve meta veri korunmalı).")


def load_config(path: Path) -> AgentConfig:
    path = Path(path)
    with open(path, "rb") as fh:
        raw = tomllib.load(fh)
    a = raw.get("agent", {})
    try:
        cfg = AgentConfig(
            path=path,
            id=a["id"],
            label=a.get("label", ""),
            mode=a.get("mode", "app"),
            server=a["server"],
            server_root_public_b64=a["server_root_public_b64"],
            auditor_public_b64=a["auditor_public_b64"],
            state_dir=(path.parent / a.get("state_dir", "agent_state")).resolve(),
            ca_file=a.get("ca_file", ""),
            poll_seconds=float(a.get("poll_seconds", 5)),
            batch_size=int(a.get("batch_size", 100)),
            heartbeat_seconds=int(a.get("heartbeat_seconds", 300)),
            spool_max_mb=int(a.get("spool_max_mb", 100)),
            backfill=bool(a.get("backfill", False)),
            machine_scope=bool(a.get("machine_scope", False)),
            redact_enabled=bool(raw.get("redact", {}).get("enabled", True)),
            redact_patterns=list(raw.get("redact", {}).get("patterns", [])),
            app=AppConfig(**raw.get("app", {})),
            system=SystemConfig(**raw.get("system", {})),
        )
    except KeyError as exc:
        raise ConfigError(f"Yapılandırmada eksik alan: agent.{exc.args[0]}") from exc
    except TypeError as exc:
        raise ConfigError(f"Yapılandırmada bilinmeyen alan: {exc}") from exc
    if cfg.mode not in ("app", "system"):
        raise ConfigError("agent.mode 'app' veya 'system' olmalı.")
    if cfg.system.min_level not in LEVELS:
        raise ConfigError(f"system.min_level şunlardan biri olmalı: {', '.join(LEVELS)}")
    validate_server_url(cfg.server)
    for name, val in (("server_root_public_b64", cfg.server_root_public_b64), ("auditor_public_b64", cfg.auditor_public_b64)):
        try:
            if len(crypto.b64d(val)) != 32:
                raise ValueError
        except ValueError as exc:
            raise ConfigError(f"agent.{name} 32 baytlık base64 genel anahtar olmalı.") from exc
    if not 1 <= cfg.batch_size <= 200:
        raise ConfigError("agent.batch_size 1..200 olmalı.")
    return cfg


def _toml_list(items: list[str]) -> str:
    return "[" + ", ".join(_toml_str(i) for i in items) + "]"


def _toml_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_config(
    agent_id: str,
    label: str,
    mode: str,
    server: str,
    server_root_public_b64: str,
    auditor_public_b64: str,
    state_dir: str,
    app_name: str,
    files: list[str],
    windows_providers: list[str],
    journald_units: list[str],
    system_channels: list[str],
    min_level: str,
) -> str:
    return f"""# ChainLog agent yapılandırması
# Bu dosyada SIR YOKTUR: token ve agent özel anahtarı {state_dir}/ içinde işletim sistemi
# korumasıyla (Windows: DPAPI) saklanır.

[agent]
id = {_toml_str(agent_id)}
label = {_toml_str(label)}
# "app"    = yalnızca bir uygulamanın logları (aşağıdaki [app] bölümü)
# "system" = genel sistem logları (aşağıdaki [system] bölümü)
mode = {_toml_str(mode)}
server = {_toml_str(server)}          # uzak sunucu için https:// zorunlu
ca_file = ""                             # kendi CA'nızla imzalı TLS sertifikası için
state_dir = {_toml_str(state_dir)}
# Sabitlenmiş GENEL anahtarlar (init çıktısı / `python -m chainlog pubinfo`):
server_root_public_b64 = {_toml_str(server_root_public_b64)}   # makbuz imzalarını doğrular
auditor_public_b64 = {_toml_str(auditor_public_b64)}           # loglar BU anahtara şifrelenir
poll_seconds = 5
batch_size = 100
heartbeat_seconds = 300     # agent'ın durdurulmasını görünür kılar (kalp atışı boşluğu)
spool_max_mb = 100          # sunucuya ulaşılamazken şifreli kuyruk üst sınırı
backfill = false            # true: ilk çalıştırmada geçmiş kayıtları da al
machine_scope = false       # Windows servis hesabı (SYSTEM) için true

[redact]
enabled = true              # parola/token/kart no. şifrelemeden ÖNCE maskelenir
patterns = []               # ek regex desenleri

[app]
name = {_toml_str(app_name)}
files = {_toml_list(files)}
windows_providers = {_toml_list(windows_providers)}   # Application kanalında yalnızca bu kaynaklar
windows_channel = "Application"
journald_units = {_toml_list(journald_units)}

[system]
windows_channels = {_toml_list(system_channels)}   # "Security" yönetici yetkisi ister
journald = true
files = []
min_level = {_toml_str(min_level)}
"""
