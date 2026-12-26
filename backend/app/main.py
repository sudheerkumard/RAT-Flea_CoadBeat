"""FastAPI application entry point for RAT Flea CoadBeat."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from . import __version__
from .api import routes_actions, routes_auth, routes_governance, routes_intel, routes_inventory, routes_platform
from .config import get_settings
from .database import SessionLocal, engine, init_db

logger = logging.getLogger("coadbeat")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

settings = get_settings()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    if settings.demo_mode:
        from .services.seed import seed_demo

        db = SessionLocal()
        try:
            tenant = seed_demo(db)
            db.commit()
            logger.info("Demo workspace ready: %s (%s)", tenant.name, tenant.slug)
        except Exception:  # pragma: no cover - startup must not hide the cause
            db.rollback()
            logger.exception("Demo seed failed")
            raise
        finally:
            db.close()
    if not settings.demo_mode or settings.bootstrap_admin_email:
        from .services.bootstrap import ensure_bootstrap_admin

        db = SessionLocal()
        try:
            ensure_bootstrap_admin(db, settings)
        except Exception:
            db.rollback()
            logger.exception("Bootstrap administrator failed")
            raise
        finally:
            db.close()
    yield


from collections import defaultdict

_REQUEST_COUNTS: dict[str, int] = defaultdict(int)
_REQUEST_LATENCY: dict[str, float] = defaultdict(float)

app = FastAPI(
    title="RAT Flea CoadBeat API",
    version=__version__,
    description=(
        "Enterprise autonomous security risk validation and remediation platform. "
        "Discover. Reason. Validate. Remediate. Verify."
    ),
    contact={"name": "RAT Flea Cyber", "url": "https://ratfleacyber.com"},
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Idempotency-Key"],
    expose_headers=["Content-Disposition"],
)


@app.middleware("http")
async def metrics_middleware(request: Request, call_next):
    import time

    start = time.monotonic()
    response = await call_next(request)
    elapsed = time.monotonic() - start
    route = request.url.path
    _REQUEST_COUNTS[f"{request.method} {route} {response.status_code}"] += 1
    _REQUEST_LATENCY[f"{request.method} {route}"] += elapsed
    return response


@app.middleware("http")
async def limit_body_size(request: Request, call_next):
    length = request.headers.get("content-length")
    if length:
        try:
            size = int(length)
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header."})
        if size > settings.max_request_bytes:
            return JSONResponse(status_code=413, content={"detail": "Request body is too large."})
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


@app.exception_handler(Exception)
async def unhandled_exception(_request: Request, exc: Exception) -> JSONResponse:  # pragma: no cover - safety net
    logger.exception("Unhandled error: %s", exc)
    return JSONResponse(status_code=500, content={"detail": "An internal error occurred. The error was logged and no data was changed."})


for router in (
    routes_auth.router,
    routes_inventory.router,
    routes_actions.router,
    routes_intel.router,
    routes_governance.router,
    routes_platform.router,
):
    app.include_router(router)


@app.get("/metrics", tags=["system"])
def metrics() -> str:
    from fastapi.responses import PlainTextResponse

    lines = []
    for key, count in sorted(_REQUEST_COUNTS.items()):
        method, path, status = key.rsplit(" ", 2)
        lines.append(f'coadbeat_http_requests_total{{method="{method}",path="{path}",status="{status}"}} {count}')
    for key, value in sorted(_REQUEST_LATENCY.items()):
        method, path = key.split(" ", 1)
        lines.append(f'coadbeat_http_request_duration_seconds_sum{{method="{method}",path="{path}"}} {value:.6f}')
    lines.append(f"coadbeat_info{{version=\"{__version__}\"}} 1")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


@app.get("/health/ready", tags=["system"])
def ready() -> dict:
    db_ok = True
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:
        db_ok = False
    return {"ready": db_ok, "version": __version__}


@app.get("/health", tags=["system"])
def health() -> dict:
    db_ok = True
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:  # pragma: no cover
        db_ok = False
    return {"status": "ok" if db_ok else "degraded", "version": __version__, "database": db_ok}


@app.get("/api/v1/meta", tags=["system"])
def meta() -> dict:
    return {
        "app_name": settings.app_name,
        "product_family": settings.product_family,
        "website": settings.website,
        "tagline": "Discover. Reason. Validate. Remediate. Verify.",
        "version": __version__,
        "environment": settings.environment,
        "demo_mode": settings.demo_mode,
        "modules": [
            "executive", "operations", "assets", "findings", "risk", "graph", "attack-paths", "validation",
            "remediation", "pull-requests", "cloud", "appsec", "supply-chain", "threat-modeling", "ai-security",
            "investigation", "compliance", "exceptions", "policy", "agents", "integrations", "reports", "audit", "admin",
        ],
        "docs": "/api/docs",
    }
