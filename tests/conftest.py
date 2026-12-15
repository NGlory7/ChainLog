from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

from chainlog.keyring import ServerKeys, create_keyring
from chainlog.ledger import Ledger
from chainlog.models import LogInput
from chainlog.storage import Layout

SERVER_PW = "server-passphrase-test"
AUDITOR_PW = "auditor-passphrase-test"
FAST_SCRYPT = {"n": 2**10, "r": 8, "p": 1}
FAST_PBKDF2 = 1000


@dataclass
class Env:
    root: Path
    layout: Layout
    keys: ServerKeys
    auditor_key: Path


@pytest.fixture
def env(tmp_path: Path) -> Env:
    layout = Layout(tmp_path / "data")
    layout.root.mkdir()
    auditor_key = tmp_path / "offline" / "auditor_key.json"
    keys = create_keyring(layout, SERVER_PW, AUDITOR_PW, auditor_key, FAST_SCRYPT, FAST_PBKDF2)
    Ledger.initialize(layout.root, keys)
    return Env(tmp_path, layout, keys, auditor_key)


def log(i: int = 0, **kw) -> LogInput:
    base = {"source": "auth", "level": "AUDIT", "event_type": "LOGIN", "actor": "alice", "message": f"giriş #{i} ğüşıöç"}
    base.update(kw)
    return LogInput(**base)


def build_chain(ledger: Ledger, sizes=(3, 2), pending: int = 0) -> None:
    n = 0
    for s in sizes:
        for _ in range(s):
            ledger.ingest(log(n))
            n += 1
        ledger.seal()
    for _ in range(pending):
        ledger.ingest(log(n))
        n += 1
