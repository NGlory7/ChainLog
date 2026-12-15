from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from chainlog.api import Settings, create_app
from chainlog.keyring import AuthStore, KeyringError
from chainlog.ledger import Ledger

from .conftest import SERVER_PW


@pytest.fixture
def tokens(env):
    store = AuthStore(env.layout, env.keys)
    return {r: store.issue(r) for r in ("ingestor", "auditor", "admin")}


def client(env, demo=False):
    app = create_app(Settings(data_dir=env.layout.root, keys=env.keys, demo=demo, auto_seal_seconds=0))
    return TestClient(app)


def H(tok):
    return {"Authorization": f"Bearer {tok}"}


LOG = {"source": "fw", "level": "AUDIT", "event_type": "RULE", "actor": "net", "message": "kural eklendi"}


def test_auth_and_roles(env, tokens):
    c = client(env)
    assert c.get("/api/health").status_code == 200
    assert c.get("/api/chain").status_code == 401
    assert c.post("/api/logs", json=LOG).status_code == 401
    assert c.get("/api/chain", headers=H("clk_sahte")).status_code == 401
    assert c.post("/api/logs", json=LOG, headers=H(tokens["ingestor"])).status_code == 201
    assert c.get("/api/chain", headers=H(tokens["ingestor"])).status_code == 403
    assert c.post("/api/blocks/seal", headers=H(tokens["auditor"])).status_code == 403
    assert c.post("/api/blocks/seal", headers=H(tokens["admin"])).status_code == 201


def test_no_plaintext_or_secret_in_any_response(env, tokens):
    c = client(env, demo=True)
    secret = "KREDI-KARTI-4111"
    r = c.post("/api/logs", json={**LOG, "message": secret}, headers=H(tokens["ingestor"]))
    assert set(r.json()) == {"seq", "ingested_at", "record_hash"}
    c.post("/api/blocks/seal", headers=H(tokens["admin"]))
    for url in ("/api/info", "/api/chain", "/api/verify", "/api/checkpoint", "/api/blocks/1/proof/0"):
        body = c.get(url, headers=H(tokens["admin"])).text
        assert secret not in body and "fw" not in json.dumps(json.loads(body).get("pending", []))
        assert "private" not in body and "aes_key" not in body


def test_demo_endpoints_absent_in_production(env, tokens):
    c = client(env, demo=False)
    for path in ("/api/demo/tamper", "/api/demo/restore", "/api/demo/reset", "/api/demo/seed"):
        assert c.post(path, json={"action": "truncate_tail"}, headers=H(tokens["admin"])).status_code == 404
    assert c.get("/docs").status_code == 404


def test_seal_refused_when_tampered_and_demo_flow(env, tokens):
    c = client(env, demo=True)
    adm = H(tokens["admin"])
    assert c.post("/api/demo/seed?count=3", headers=adm).status_code == 201
    assert c.post("/api/blocks/seal", headers=adm).status_code == 201
    r = c.post("/api/demo/tamper", json={"action": "duplicate_record", "block_index": 1}, headers=adm)
    assert r.status_code == 200 and r.json()["verification"]["valid"] is False
    c.post("/api/logs", json=LOG, headers=H(tokens["ingestor"]))
    assert c.post("/api/blocks/seal", headers=adm).status_code == 409
    r = c.post("/api/demo/restore", headers=adm)
    assert r.json()["verification"]["valid"] is True
    assert r.json()["verification"]["pending_records"] == 1  # restore pending'i silmedi
    proof = c.get("/api/blocks/1/proof/1", headers=H(tokens["auditor"])).json()
    assert proof["valid"] is True


def test_security_headers_and_csrf_resistance(env, tokens):
    c = client(env)
    r = c.get("/")
    assert "script-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    # Çerez/form tabanlı kimlik yok: başlıksız (CSRF tarzı) POST reddedilir
    assert c.post("/api/blocks/seal").status_code == 401
    assert c.get("/api/health", headers={"host": "evil.example"}).status_code == 400


def test_tampered_auth_file_refuses_start(env, tokens):
    data = json.loads(env.layout.auth.read_text())
    data["tokens"].append({"id": "x", "role": "admin", "label": "evil", "hash": "0" * 64})
    env.layout.auth.write_text(json.dumps(data))
    with pytest.raises(KeyringError):
        AuthStore(env.layout, env.keys)


def test_module_import_has_no_side_effects(tmp_path, monkeypatch):
    """Bulgu #14: import, veri klasörü/anahtar oluşturmamalı."""
    monkeypatch.chdir(tmp_path)
    import importlib
    import chainlog.api
    importlib.reload(chainlog.api)
    assert not any(tmp_path.iterdir())
