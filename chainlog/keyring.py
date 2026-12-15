"""Anahtar yönetimi ve API token deposu.

Anahtar ayrımı:
- Sunucu imza anahtarı (Ed25519): diskte yalnızca scrypt + AES-GCM ile SARILMIŞ halde durur.
  Parola diskte yoktur; sunucu açılırken ortam değişkeninden/istemden alınır.
- Denetçi şifre çözme anahtarı (X25519): sunucunun veri klasörüne HİÇ yazılmaz. Ayrı bir
  dosyaya, denetçinin parolasıyla (PBKDF2, tarayıcıda da çözülebilir) sarılı olarak verilir.
  Sunucuda yalnızca genel anahtarı bulunur ve imza anahtarıyla bağlanır (key-binding):
  saldırgan keyring.json'daki denetçi anahtarını kendi anahtarıyla değiştiremez.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from . import crypto
from .models import AgentRegistration
from .records import parse_ts, registration_message, revocation_message, utc_now_iso
from .schedule import KeySchedule
from .storage import Layout, atomic_write_json, read_json

MIN_PASSPHRASE_LEN = 12
ROLES = ("agent", "ingestor", "auditor", "admin")


class KeyringError(Exception):
    pass


@dataclass(frozen=True)
class ServerKeys:
    signing_key: Ed25519PrivateKey
    signing_public_raw: bytes
    signing_kid: str
    auditor_public_raw: bytes
    auditor_kid: str
    auth_mac_key: bytes
    root_public_raw: bytes = b""
    auditor_kids: frozenset[str] = frozenset()  # Rotasyon sonrası eski denetçi anahtarları dahil

    @property
    def root(self) -> bytes:
        """Doğrulayıcının sabitlemesi gereken KÖK imza genel anahtarı."""
        return self.root_public_raw or self.signing_public_raw

    def accepts_auditor_kid(self, kid: str) -> bool:
        return kid == self.auditor_kid or kid in self.auditor_kids


def check_passphrase(passphrase: str, label: str) -> None:
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        raise KeyringError(f"{label} en az {MIN_PASSPHRASE_LEN} karakter olmalı.")


def _binding_message(signing_public_b64: str, auditor_public_b64: str) -> bytes:
    return crypto.canonical_json(
        {"signing_public_b64": signing_public_b64, "auditor_public_b64": auditor_public_b64}
    )


def binding_message(signing_public_b64: str, auditor_public_b64: str) -> bytes:
    return _binding_message(signing_public_b64, auditor_public_b64)


def _auth_mac_key(signing_key: Ed25519PrivateKey) -> bytes:
    raw = signing_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    return crypto.hkdf_subkey(raw, b"chainlog/v2/auth-mac")


def create_keyring(
    layout: Layout,
    server_passphrase: str,
    auditor_passphrase: str,
    auditor_key_path: Path,
    scrypt_params: dict[str, int] | None = None,
    pbkdf2_iterations: int = crypto.PBKDF2_DEFAULT_ITERATIONS,
) -> ServerKeys:
    check_passphrase(server_passphrase, "Sunucu parolası")
    check_passphrase(auditor_passphrase, "Denetçi parolası")
    if server_passphrase == auditor_passphrase:
        raise KeyringError("Sunucu ve denetçi parolaları farklı olmalı.")
    if layout.keyring.exists():
        raise KeyringError(f"{layout.keyring} zaten var. Mevcut anahtarlar üzerine yazılmaz.")
    auditor_key_path = Path(auditor_key_path)
    if auditor_key_path.exists():
        raise KeyringError(f"{auditor_key_path} zaten var.")
    try:
        auditor_key_path.resolve().relative_to(layout.root.resolve())
        raise KeyringError(
            "Denetçi anahtar dosyası sunucunun veri klasörünün içine yazılamaz."
        )
    except ValueError:
        pass

    signing_key = crypto.generate_signing_key()
    signing_public_raw = crypto.ed25519_public_raw(signing_key)
    signing_private_raw = signing_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )

    auditor_key = X25519PrivateKey.generate()
    auditor_public_raw = auditor_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    auditor_pkcs8 = auditor_key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )

    signing_public_b64 = crypto.b64e(signing_public_raw)
    auditor_public_b64 = crypto.b64e(auditor_public_raw)

    auditor_file = {
        "v": 2,
        "type": "chainlog-auditor-key",
        "kty": "X25519",
        "kid": crypto.key_id(auditor_public_raw),
        "public_b64": auditor_public_b64,
        "wrapped_private": crypto.wrap_with_pbkdf2(
            auditor_pkcs8, auditor_passphrase, crypto.AUDITOR_KEY_AAD, pbkdf2_iterations
        ),
    }
    keyring = {
        "v": 2,
        "root_signing_public_b64": signing_public_b64,
        "signing_history": [],
        "auditor_history": [],
        "signing_kid": crypto.key_id(signing_public_raw),
        "signing_public_b64": signing_public_b64,
        "wrapped_signing_key": crypto.wrap_with_scrypt(
            signing_private_raw, server_passphrase, crypto.SIGNING_KEY_AAD, scrypt_params
        ),
        "auditor_kid": crypto.key_id(auditor_public_raw),
        "auditor_public_b64": auditor_public_b64,
        "binding_sig_b64": crypto.sign(
            signing_key,
            crypto.KEYBINDING_SIG_DOMAIN,
            _binding_message(signing_public_b64, auditor_public_b64),
        ),
    }
    auditor_key_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(auditor_key_path, auditor_file)
    atomic_write_json(layout.keyring, keyring)

    return ServerKeys(
        signing_key=signing_key,
        signing_public_raw=signing_public_raw,
        signing_kid=keyring["signing_kid"],
        auditor_public_raw=auditor_public_raw,
        auditor_kid=keyring["auditor_kid"],
        auth_mac_key=_auth_mac_key(signing_key),
        root_public_raw=signing_public_raw,
    )


def load_server_keys(layout: Layout, passphrase: str) -> ServerKeys:
    if not layout.keyring.exists():
        raise KeyringError(
            f"{layout.keyring} bulunamadı. Önce `python -m chainlog init` çalıştırın. "
            "(Güvenlik gereği anahtarlar sessizce yeniden üretilmez.)"
        )
    kr = read_json(layout.keyring)
    try:
        raw = crypto.unwrap(kr["wrapped_signing_key"], passphrase, crypto.SIGNING_KEY_AAD)
    except crypto.WrongPassphrase as exc:
        raise KeyringError("Sunucu parolası yanlış veya keyring.json kurcalanmış.") from exc
    signing_key = Ed25519PrivateKey.from_private_bytes(raw)
    signing_public_raw = crypto.ed25519_public_raw(signing_key)
    if crypto.b64e(signing_public_raw) != kr["signing_public_b64"]:
        raise KeyringError("keyring.json içindeki imza genel anahtarı özel anahtarla eşleşmiyor.")
    if not crypto.verify(
        signing_public_raw,
        crypto.KEYBINDING_SIG_DOMAIN,
        _binding_message(kr["signing_public_b64"], kr["auditor_public_b64"]),
        kr["binding_sig_b64"],
    ):
        raise KeyringError(
            "Denetçi genel anahtarının imzalı bağı geçersiz! keyring.json kurcalanmış olabilir; "
            "yeni loglar yabancı bir anahtara şifrelenebilirdi. Sunucu başlatılmadı."
        )
    root_raw = crypto.b64d(kr.get("root_signing_public_b64", kr["signing_public_b64"]))
    schedule = KeySchedule.build(root_raw, kr.get("signing_history", []))
    if schedule.errors or schedule.current.public_raw != signing_public_raw:
        raise KeyringError(
            "İmza anahtarı rotasyon zinciri geçersiz veya güncel anahtarla eşleşmiyor: "
            + "; ".join(schedule.errors or ["son rotasyon güncel anahtarı göstermiyor"])
        )
    auditor_public_raw = crypto.b64d(kr["auditor_public_b64"])
    return ServerKeys(
        signing_key=signing_key,
        signing_public_raw=signing_public_raw,
        signing_kid=crypto.key_id(signing_public_raw),
        auditor_public_raw=auditor_public_raw,
        auditor_kid=crypto.key_id(auditor_public_raw),
        auth_mac_key=_auth_mac_key(signing_key),
        root_public_raw=root_raw,
        auditor_kids=frozenset(h["kid"] for h in kr.get("auditor_history", [])),
    )


def derive_auth_mac_key(signing_key: Ed25519PrivateKey) -> bytes:
    return _auth_mac_key(signing_key)


def load_auditor_private(path: Path, passphrase: str) -> X25519PrivateKey:
    data = read_json(Path(path))
    if data.get("type") != "chainlog-auditor-key":
        raise KeyringError("Bu dosya bir ChainLog denetçi anahtarı değil.")
    try:
        pkcs8 = crypto.unwrap(data["wrapped_private"], passphrase, crypto.AUDITOR_KEY_AAD)
    except crypto.WrongPassphrase as exc:
        raise KeyringError("Denetçi parolası yanlış veya anahtar dosyası kurcalanmış.") from exc
    key = serialization.load_der_private_key(pkcs8, password=None)
    if not isinstance(key, X25519PrivateKey):
        raise KeyringError("Beklenmeyen anahtar türü.")
    return key


def read_public_info(layout: Layout) -> dict[str, Any]:
    kr = read_json(layout.keyring)
    return {
        "root_signing_public_b64": kr.get("root_signing_public_b64", kr["signing_public_b64"]),
        "signing_public_b64": kr["signing_public_b64"],
        "signing_kid": kr["signing_kid"],
        "auditor_public_b64": kr["auditor_public_b64"],
        "auditor_kid": kr["auditor_kid"],
    }


# --- API token deposu ---


def _hash_token(token: str) -> str:
    return crypto.sha256_hex(token.encode("utf-8"))


class _MacFile:
    """HMAC korumalı JSON listesi. HMAC anahtarı imza anahtarından türetilir: diske yazabilen
    saldırgan kendine token/agent ekleyemez. Dosya değişirse (ör. CLI ile iptal) sunucu
    yeniden okur; bütünlük bozuksa her şeyi reddeder (fail-closed)."""

    path_attr = ""
    list_key = ""

    def __init__(self, layout: Layout, keys: ServerKeys) -> None:
        self.layout = layout
        self.keys = keys
        self.items: list[dict[str, Any]] = []
        self._mtime: int | None = None
        self.broken = False
        if self.path.exists():
            self._load()

    @property
    def path(self) -> Path:
        return getattr(self.layout, self.path_attr)

    def _mac(self, items: list[dict[str, Any]]) -> str:
        return crypto.hmac_sha256_hex(self.keys.auth_mac_key, crypto.canonical_json(items))

    def _load(self) -> None:
        data = read_json(self.path)
        items = data.get(self.list_key, [])
        if not crypto.constant_time_equal(self._mac(items), data.get("mac", "")):
            raise KeyringError(f"{self.path.name} bütünlük kontrolü başarısız (kurcalanmış). Sunucu başlatılmadı.")
        self.items = items
        self._mtime = self._digest()

    def _digest(self) -> str | None:
        # mtime yerine içerik özeti: Windows'ta zaman damgası çözünürlüğü kaba olabilir ve
        # saldırgan mtime'ı geri alabilir; içerik değişikliği her zaman algılanır.
        try:
            return crypto.sha256_hex(self.path.read_bytes())
        except FileNotFoundError:
            return None

    def refresh(self) -> None:
        mtime = self._digest()
        if mtime is None:
            return
        if mtime != self._mtime:
            try:
                self._load()
                self.broken = False
            except (KeyringError, ValueError, OSError):
                self.items, self.broken = [], True  # fail-closed

    def _save(self) -> None:
        atomic_write_json(self.path, {"v": 2, self.list_key: self.items, "mac": self._mac(self.items)})
        self._mtime = self._digest()

    def remac(self, new_keys: ServerKeys) -> None:
        """İmza anahtarı rotasyonundan sonra HMAC'i yeni anahtarla yenile."""
        self.keys = new_keys
        if self.path.exists():
            self._save()


class AuthStore(_MacFile):
    """Token'lar diskte yalnızca SHA-256 özeti olarak durur; iptal ve süre sonu desteklenir."""

    path_attr = "auth"
    list_key = "tokens"

    @property
    def tokens(self) -> list[dict[str, Any]]:
        return self.items

    def issue(self, role: str, label: str = "", ttl_days: int | None = None, agent_id: str | None = None) -> str:
        if role not in ROLES:
            raise KeyringError(f"Geçersiz rol: {role}")
        if role == "agent" and not agent_id:
            raise KeyringError("agent token'ı bir agent_id'ye bağlı olmalı.")
        self.refresh()
        token = f"clk_{role[:3]}_{secrets.token_urlsafe(32)}"
        entry: dict[str, Any] = {
            "id": secrets.token_hex(4),
            "role": role,
            "label": label,
            "hash": _hash_token(token),
            "created_at": utc_now_iso(),
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=ttl_days)).isoformat() if ttl_days else None,
            "revoked_at": None,
        }
        if agent_id:
            entry["agent_id"] = agent_id
        self.items.append(entry)
        self._save()
        return token

    def authenticate(self, token: str) -> dict[str, Any] | None:
        """Geçerli token girdisini döndürür (rol, id, agent_id); yoksa None."""
        self.refresh()
        if self.broken or not token:
            return None
        h = _hash_token(token)
        found = None
        for t in self.items:  # tüm liste taranır (zamanlama farkı oluşmasın)
            if crypto.constant_time_equal(t["hash"], h):
                found = t
        if found is None or found.get("revoked_at"):
            return None
        exp = parse_ts(found["expires_at"]) if found.get("expires_at") else None
        if exp is not None and exp < datetime.now(timezone.utc):
            return None
        return found

    def list(self) -> list[dict[str, Any]]:
        self.refresh()
        return [{k: v for k, v in t.items() if k != "hash"} for t in self.items]

    def revoke(self, token_id: str) -> bool:
        self.refresh()
        for t in self.items:
            if t["id"] == token_id and not t.get("revoked_at"):
                t["revoked_at"] = utc_now_iso()
                self._save()
                return True
        return False

    def revoke_agent(self, agent_id: str) -> int:
        self.refresh()
        n = 0
        for t in self.items:
            if t.get("agent_id") == agent_id and not t.get("revoked_at"):
                t["revoked_at"] = utc_now_iso()
                n += 1
        if n:
            self._save()
        return n


class AgentRegistry(_MacFile):
    """Kayıtlı agent genel anahtarları. Her kayıt ayrıca sunucu imza anahtarıyla imzalanır;
    böylece bağımsız doğrulayıcı (HMAC anahtarı olmadan) agent imzalarını kontrol edebilir."""

    path_attr = "agents"
    list_key = "agents"

    def get(self, agent_id: str, refresh: bool = True) -> AgentRegistration | None:
        if refresh:
            self.refresh()
        if self.broken:
            return None
        for item in self.items:
            if item["agent_id"] == agent_id:
                return AgentRegistration.model_validate(item)
        return None

    def register(self, agent_id: str, public_b64: str, label: str = "") -> AgentRegistration:
        self.refresh()
        if self.get(agent_id) is not None:
            raise KeyringError(f"Agent '{agent_id}' zaten kayıtlı (yeniden kullanılamaz; yeni kimlik üretin).")
        try:
            raw = crypto.b64d(public_b64)
            if len(raw) != 32:
                raise ValueError
        except ValueError as exc:
            raise KeyringError("Agent genel anahtarı geçersiz (32 baytlık Ed25519, base64).") from exc
        reg = AgentRegistration(
            agent_id=agent_id,
            public_b64=public_b64,
            label=label,
            registered_at=utc_now_iso(),
            signer_kid=self.keys.signing_kid,
            reg_sig_b64="",
        )
        reg.reg_sig_b64 = crypto.sign(self.keys.signing_key, crypto.AGENT_REG_SIG_DOMAIN, registration_message(reg))
        try:
            reg = AgentRegistration.model_validate(reg.model_dump())
        except ValueError as exc:
            raise KeyringError(str(exc)) from exc
        self.items.append(reg.model_dump())
        self._save()
        return reg

    def revoke(self, agent_id: str) -> AgentRegistration:
        self.refresh()
        for i, item in enumerate(self.items):
            if item["agent_id"] == agent_id:
                reg = AgentRegistration.model_validate(item)
                if reg.revoked_at:
                    return reg
                reg.revoked_at = utc_now_iso()
                reg.revoke_signer_kid = self.keys.signing_kid
                reg.revoke_sig_b64 = crypto.sign(
                    self.keys.signing_key, crypto.AGENT_REG_SIG_DOMAIN, revocation_message(reg)
                )
                self.items[i] = reg.model_dump()
                self._save()
                return reg
        raise KeyringError(f"Agent '{agent_id}' bulunamadı.")

    def list(self) -> list[dict[str, Any]]:
        self.refresh()
        return [
            {k: item.get(k) for k in ("agent_id", "label", "public_b64", "registered_at", "revoked_at")}
            for item in self.items
        ]
