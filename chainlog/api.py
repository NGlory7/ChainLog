"""FastAPI REST API ve web paneli (v2).

Güvenlik:
- Her uç nokta (health hariç) `Authorization: Bearer <token>` ister; roller: agent < ingestor < auditor < admin.
  agent token'ı yalnızca kendi agent kimliği adına zarf gönderebilir; başka hiçbir uç noktayı kullanamaz.
- Token'lar iptal edilebilir ve süreli olabilir; CLI ile yapılan değişiklikler sunucu açıkken de etkilidir.
  Özel başlık zorunlu olduğundan tarayıcı CORS preflight yapar → CSRF ile istek atılamaz.
- Sunucu şifre çözme anahtarına sahip değildir; hiçbir uç nokta düz metin log döndürmez.
- Tamper / reset / seed yalnızca demo modunda kayıtlıdır.
- Sıkı CSP ve güvenlik başlıkları; API yanıtları önbelleğe alınmaz.
"""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__, crypto
from .demo import DemoError, DemoLab
from .keyring import AuthStore, KeyringError, ServerKeys, read_public_info
from .ledger import AgentRejected, ChainTampered, ClockError, Ledger, LedgerError, PendingFull
from .models import AGENT_ID_PATTERN, AgentBatch, LogInput, TamperRequest

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

ROLE_RANK = {"agent": -1, "ingestor": 0, "auditor": 1, "admin": 2}

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


@dataclass
class Settings:
    data_dir: Path
    keys: ServerKeys
    demo: bool = False
    auto_seal_seconds: int = 60
    block_max_records: int = 500
    max_pending: int = 10_000
    max_clock_skew_seconds: int = 300
    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "testserver")


def create_app(settings: Settings) -> FastAPI:
    ledger = Ledger(
        settings.data_dir,
        settings.keys,
        max_pending=settings.max_pending,
        block_max_records=settings.block_max_records,
        max_clock_skew=timedelta(seconds=settings.max_clock_skew_seconds),
    )
    auth = AuthStore(ledger.layout, settings.keys)
    registry = ledger.registry
    lab = DemoLab(ledger) if settings.demo else None

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        task = None
        if settings.auto_seal_seconds > 0:
            task = asyncio.create_task(_auto_seal_loop(ledger, settings.auto_seal_seconds))
        yield
        if task:
            task.cancel()

    app = FastAPI(
        title="ChainLog v2 — Gizlilik Öncelikli, Kurcalamaya Dayanıklı Log Defteri",
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs" if settings.demo else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.demo else None,
    )
    app.state.ledger = ledger
    app.state.auth = auth
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts))

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        if not request.url.path.startswith("/docs"):
            response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def _entry(request: Request) -> dict[str, Any]:
        header = request.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        entry = auth.authenticate(token.strip()) if scheme.lower() == "bearer" and token else None
        if entry is None:
            raise HTTPException(401, "Geçerli bir API token gerekli (iptal edilmiş veya süresi dolmuş olabilir).",
                                headers={"WWW-Authenticate": "Bearer"})
        return entry

    def require(min_role: str):
        def dep(request: Request) -> str:
            entry = _entry(request)
            role = entry["role"]
            if ROLE_RANK.get(role, -99) < ROLE_RANK[min_role]:
                raise HTTPException(403, f"Bu işlem için '{min_role}' yetkisi gerekli.")
            return role
        return dep

    def require_agent(request: Request) -> str:
        entry = _entry(request)
        if entry["role"] != "agent" or not entry.get("agent_id"):
            raise HTTPException(403, "Bu uç nokta yalnızca agent token'ı ile kullanılır.")
        return entry["agent_id"]

    def require_demo():
        if lab is None:
            raise HTTPException(404, "Demo modu kapalı.")
        return lab

    # --- Genel ---

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/whoami")
    def whoami(role: str = Depends(require("ingestor"))) -> dict[str, Any]:
        return {"role": role, "demo": settings.demo}

    @app.get("/api/info")
    def info(_: str = Depends(require("auditor"))) -> dict[str, Any]:
        k = settings.keys
        pub = read_public_info(ledger.layout)
        return {
            "version": __version__,
            "demo": settings.demo,
            "root_signing_public_b64": pub["root_signing_public_b64"],
            "signing_public_b64": crypto.b64e(k.signing_public_raw),
            "signing_kid": k.signing_kid,
            "auditor_public_b64": crypto.b64e(k.auditor_public_raw),
            "auditor_kid": k.auditor_kid,
            "algorithms": {
                "confidentiality": "ECIES: X25519 + HKDF-SHA256 + AES-256-GCM (sunucu çözemez)",
                "signature": "Ed25519 (kayıt, blok, checkpoint)",
                "merkle": "RFC 6962 SHA-256",
                "padding": f"{crypto.PAD_BLOCK} bayt sınıfları",
            },
            "block_max_records": settings.block_max_records,
            "auto_seal_seconds": settings.auto_seal_seconds,
            "max_clock_skew_seconds": settings.max_clock_skew_seconds,
            "clock_status": ledger.clock_status,
        }

    # --- Yazma ---

    @app.post("/api/logs", status_code=201)
    def add_log(log_input: LogInput, _: str = Depends(require("ingestor"))) -> dict[str, Any]:
        try:
            rec = ledger.ingest(log_input)
        except (PendingFull, ClockError) as err:
            raise HTTPException(503, str(err)) from err
        if ledger.should_autoseal():
            with contextlib.suppress(LedgerError):
                ledger.seal()
        # Gönderene yalnızca makbuz döner; içerik geri okunamaz.
        return {"seq": rec.seq, "ingested_at": rec.ingested_at, "record_hash": rec.record_hash}

    @app.post("/api/blocks/seal", status_code=201)
    def seal(_: str = Depends(require("admin"))) -> dict[str, Any]:
        try:
            block = ledger.seal()
        except ChainTampered as err:
            raise HTTPException(409, str(err)) from err
        except LedgerError as err:
            raise HTTPException(400, str(err)) from err
        return {"block_index": block.header.index, "block_hash": block.block_hash, "record_count": block.header.record_count}

    # --- Agent (kaynakta şifreleme) ---

    @app.get("/api/agent/config")
    def agent_config(agent_id: str = Depends(require_agent)) -> dict[str, Any]:
        """Agent'ın ihtiyaç duyduğu GENEL bilgiler. Agent denetçi anahtarını kendi yapılandırmasında
        sabitler; buradaki değer yalnızca 'rotasyon oldu mu' uyarısı için kullanılır."""
        kr = read_public_info(ledger.layout)
        from .schedule import read_transitions

        return {
            "agent_id": agent_id,
            "expected_agent_seq": ledger.expected_agent_seq(agent_id),
            "root_signing_public_b64": kr["root_signing_public_b64"],
            "signing_history": read_transitions(ledger.layout),
            "current_auditor_kid": settings.keys.auditor_kid,
            "current_auditor_public_b64": kr["auditor_public_b64"],
            "max_clock_skew_seconds": settings.max_clock_skew_seconds,
        }

    @app.post("/api/agent/ingest")
    def agent_ingest(batch: AgentBatch, agent_id: str = Depends(require_agent)) -> dict[str, Any]:
        accepted: list[dict[str, Any]] = []
        error = None
        for env in batch.envelopes:
            try:
                accepted.append(ledger.ingest_envelope(env, agent_id))
            except AgentRejected as err:
                error = {"code": err.code, "detail": str(err), "agent_seq": env.agent_seq}
                break
            except (PendingFull, ClockError) as err:
                error = {"code": "unavailable", "detail": str(err), "agent_seq": env.agent_seq}
                break
        if ledger.should_autoseal():
            with contextlib.suppress(LedgerError):
                ledger.seal()
        status = 200 if error is None else (503 if error["code"] == "unavailable" else 409)
        body = {"accepted": accepted, "expected_agent_seq": ledger.expected_agent_seq(agent_id), "error": error}
        if status != 200 and not accepted:
            from fastapi.responses import JSONResponse

            return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})
        return body

    # --- Yönetim: token ve agent ---

    @app.get("/api/tokens")
    def list_tokens(_: str = Depends(require("admin"))) -> list[dict[str, Any]]:
        return auth.list()

    @app.delete("/api/tokens/{token_id}")
    def revoke_token(token_id: str, _: str = Depends(require("admin"))) -> dict[str, Any]:
        if not auth.revoke(token_id):
            raise HTTPException(404, "Token bulunamadı veya zaten iptal.")
        return {"revoked": token_id}

    @app.get("/api/agents")
    def list_agents(_: str = Depends(require("admin"))) -> list[dict[str, Any]]:
        out = registry.list()
        for a in out:
            a["expected_agent_seq"] = ledger.expected_agent_seq(a["agent_id"])
        return out

    @app.post("/api/agents", status_code=201)
    def add_agent(
        agent_id: str = Body(..., pattern=AGENT_ID_PATTERN),
        public_b64: str = Body(..., max_length=64),
        label: str = Body("", max_length=128),
        ttl_days: int | None = Body(None, ge=1, le=3650),
        _: str = Depends(require("admin")),
    ) -> dict[str, Any]:
        try:
            reg = registry.register(agent_id, public_b64, label)
        except KeyringError as err:
            raise HTTPException(400, str(err)) from err
        token = auth.issue("agent", label=f"agent:{agent_id}", ttl_days=ttl_days, agent_id=agent_id)
        return {"agent_id": reg.agent_id, "token": token, "note": "Token yalnızca bir kez gösterilir."}

    @app.delete("/api/agents/{agent_id}")
    def revoke_agent(agent_id: str, _: str = Depends(require("admin"))) -> dict[str, Any]:
        try:
            reg = registry.revoke(agent_id)
        except KeyringError as err:
            raise HTTPException(404, str(err)) from err
        return {"agent_id": agent_id, "revoked_at": reg.revoked_at, "tokens_revoked": auth.revoke_agent(agent_id)}

    # --- Denetim (yalnızca şifreli veri) ---

    @app.get("/api/chain")
    def chain(
        limit: int = Query(50, ge=0, le=1000),
        before: int | None = Query(None, ge=0),
        _: str = Depends(require("auditor")),
    ) -> dict[str, Any]:
        return ledger.chain_page(limit=limit, before=before)

    @app.get("/api/verify")
    def verify(_: str = Depends(require("auditor"))) -> dict[str, Any]:
        return ledger.verify().model_dump()

    @app.get("/api/checkpoint")
    def checkpoint(_: str = Depends(require("auditor"))) -> dict[str, Any]:
        cp = ledger.checkpoint()
        if cp is None:
            raise HTTPException(404, "Checkpoint yok.")
        return cp.model_dump()

    @app.get("/api/blocks/{block_index}/proof/{seq}")
    def proof(block_index: int, seq: int, _: str = Depends(require("auditor"))) -> dict[str, Any]:
        try:
            return ledger.proof(block_index, seq)
        except KeyError as err:
            raise HTTPException(404, str(err)) from err

    # --- Demo laboratuvarı ---

    @app.post("/api/demo/seed", status_code=201)
    def demo_seed(count: int = Query(4, ge=1, le=8), _: str = Depends(require("admin")), lab: DemoLab = Depends(require_demo)):
        return {"added": [r.seq for r in lab.seed(count)]}

    @app.post("/api/demo/tamper")
    def demo_tamper(req: TamperRequest, _: str = Depends(require("admin")), lab: DemoLab = Depends(require_demo)):
        try:
            return lab.tamper(req)
        except DemoError as err:
            raise HTTPException(400, str(err)) from err

    @app.post("/api/demo/restore")
    def demo_restore(_: str = Depends(require("admin")), lab: DemoLab = Depends(require_demo)):
        try:
            return {"verification": lab.restore().model_dump()}
        except DemoError as err:
            raise HTTPException(400, str(err)) from err

    @app.post("/api/demo/reset")
    def demo_reset(_: str = Depends(require("admin")), lab: DemoLab = Depends(require_demo)):
        return {"verification": lab.reset().model_dump()}

    # --- Statik panel ---

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(str(STATIC_DIR / "index.html"))

    return app


async def _auto_seal_loop(ledger: Ledger, interval: int) -> None:
    while True:
        await asyncio.sleep(interval)
        if ledger.pending_count:
            with contextlib.suppress(LedgerError):
                await run_in_threadpool(ledger.seal)
