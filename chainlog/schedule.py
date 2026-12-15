"""İmza anahtarı takvimi (rotasyon zinciri).

Doğrulayıcı yalnızca KÖK (ilk) imza genel anahtarını bant dışı sabitler. Her rotasyon
kaydı bir önceki anahtarla imzalanır ve yeni anahtarın sahipliğini de kanıtlar; böylece
keyring.json'daki rotasyon listesi güvenilmeyen bir dosyada dursa bile sahte bir anahtar
araya sokulamaz. Liste silinirse doğrulama BAŞARISIZ olur (sessizce geçmez).

Her anahtar bir aralıktan sorumludur:
  - blok indeksi  >= from_height  -> o anahtarla imzalanmış olmalı
  - kayıt seq'i   >= from_seq     -> o anahtarla imzalanmış olmalı
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from . import crypto
from .models import KeyTransition
from .records import transition_message
from .storage import Layout, read_json


@dataclass(frozen=True)
class KeyEpoch:
    kid: str
    public_raw: bytes
    from_height: int
    from_seq: int


@dataclass
class KeySchedule:
    epochs: list[KeyEpoch]
    errors: list[str] = field(default_factory=list)

    @classmethod
    def build(cls, root_public_raw: bytes, transitions: list[Any]) -> "KeySchedule":
        epochs = [KeyEpoch(crypto.key_id(root_public_raw), root_public_raw, 0, 0)]
        errors: list[str] = []
        for i, raw in enumerate(transitions):
            try:
                t = raw if isinstance(raw, KeyTransition) else KeyTransition.model_validate(raw)
                new_raw = crypto.b64d(t.new_public_b64)
            except (ValidationError, ValueError) as exc:
                errors.append(f"Rotasyon #{i + 1} okunamadı: {str(exc)[:120]}")
                break
            cur = epochs[-1]
            msg = transition_message(t)
            if t.prev_kid != cur.kid:
                errors.append(f"Rotasyon #{i + 1} zinciri kopuk (prev_kid {t.prev_kid} != {cur.kid}).")
                break
            if t.new_kid != crypto.key_id(new_raw):
                errors.append(f"Rotasyon #{i + 1}: new_kid genel anahtarla eşleşmiyor.")
                break
            if not crypto.verify(cur.public_raw, crypto.KEY_ROTATION_SIG_DOMAIN, msg, t.sig_old_b64):
                errors.append(f"Rotasyon #{i + 1}: eski anahtarın imzası geçersiz (sahte rotasyon).")
                break
            if not crypto.verify(new_raw, crypto.KEY_ROTATION_SIG_DOMAIN, msg, t.sig_new_b64):
                errors.append(f"Rotasyon #{i + 1}: yeni anahtarın sahiplik imzası geçersiz.")
                break
            if t.from_height < cur.from_height or t.from_seq < cur.from_seq:
                errors.append(f"Rotasyon #{i + 1}: geçerlilik aralığı geriye gidiyor.")
                break
            epochs.append(KeyEpoch(t.new_kid, new_raw, t.from_height, t.from_seq))
        return cls(epochs, errors)

    @property
    def root(self) -> KeyEpoch:
        return self.epochs[0]

    @property
    def current(self) -> KeyEpoch:
        return self.epochs[-1]

    def for_seq(self, seq: int) -> KeyEpoch:
        chosen = self.epochs[0]
        for e in self.epochs:
            if e.from_seq <= seq:
                chosen = e
        return chosen

    def for_block(self, index: int) -> KeyEpoch:
        chosen = self.epochs[0]
        for e in self.epochs:
            if e.from_height <= index:
                chosen = e
        return chosen

    def for_height(self, height: int) -> list[KeyEpoch]:
        """Checkpoint (height = blok sayısı) için kabul edilen anahtarlar. Rotasyon sınırında
        hem eski hem yeni anahtarın imzaladığı checkpoint geçerlidir."""
        out = []
        for i, e in enumerate(self.epochs):
            nxt = self.epochs[i + 1].from_height if i + 1 < len(self.epochs) else None
            if e.from_height <= height and (nxt is None or height <= nxt):
                out.append(e)
        return out

    def by_kid(self, kid: str) -> KeyEpoch | None:
        return next((e for e in self.epochs if e.kid == kid), None)

    def fingerprint(self) -> str:
        return crypto.sha256_hex("|".join(f"{e.kid}:{e.from_height}:{e.from_seq}" for e in self.epochs).encode())


def read_transitions(layout: Layout) -> list[Any]:
    try:
        return list(read_json(layout.keyring).get("signing_history", []))
    except (OSError, ValueError):
        return []


def load_schedule(layout: Layout, root_public_raw: bytes) -> KeySchedule:
    return KeySchedule.build(root_public_raw, read_transitions(layout))


def schedule_from_dir(root: Path, root_public_raw: bytes) -> KeySchedule:
    return load_schedule(Layout(Path(root)), root_public_raw)
