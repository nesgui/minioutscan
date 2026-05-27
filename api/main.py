# minioutscan/api/main.py
"""FastAPI application factory with CORS, security headers, middleware and route registration."""

import logging
import json
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import AsyncGenerator

from fastapi import Depends, FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from sqlalchemy.ext.asyncio import AsyncSession

from sqlalchemy import select

from api.routes import auth, assets, scans, vulnerabilities, pci, reports, dashboard, users
from api.dependencies import engine, get_db
from api.security import limiter
from config import settings as app_settings
from models.base import Base
from models.scan import Scan, ScanType, ScanStatus
from models.vulnerability import Vulnerability, VulnSeverity, VulnStatus
from models.asset import AssetCriticality
from models.user import User, UserRole
from scoring.risk_scorer import compute_final_score

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


def _score_to_severity(score: float | None) -> VulnSeverity:
    if score is None:
        return VulnSeverity.INFO
    if score >= 80:
        return VulnSeverity.CRITICAL
    if score >= 60:
        return VulnSeverity.HIGH
    if score >= 40:
        return VulnSeverity.MEDIUM
    if score >= 20:
        return VulnSeverity.LOW
    return VulnSeverity.INFO


def _severity_from_agent_label(label: str | None) -> VulnSeverity:
    mapping = {
        "CRITICAL": VulnSeverity.CRITICAL,
        "HIGH": VulnSeverity.HIGH,
        "MEDIUM": VulnSeverity.MEDIUM,
        "LOW": VulnSeverity.LOW,
        "INFO": VulnSeverity.INFO,
    }
    return mapping.get((label or "MEDIUM").upper(), VulnSeverity.MEDIUM)


def _numeric_score_from_severity(sev: VulnSeverity) -> float:
    return {
        VulnSeverity.CRITICAL: 88.0,
        VulnSeverity.HIGH: 68.0,
        VulnSeverity.MEDIUM: 45.0,
        VulnSeverity.LOW: 25.0,
        VulnSeverity.INFO: 10.0,
    }[sev]


def _parse_agent_collection_time(payload: dict) -> datetime:
    raw = payload.get("collection_time")
    if isinstance(raw, str) and raw.strip():
        s = raw.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            pass
    return datetime.now(timezone.utc)


async def _seed_default_admin() -> None:
    """Create default admin if no users exist. Password read from ADMIN_PASSWORD env var."""
    from passlib.context import CryptContext
    from sqlalchemy.ext.asyncio import AsyncSession
    from sqlalchemy.exc import IntegrityError

    pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")

    async with AsyncSession(engine) as session:
        result = await session.execute(select(User).limit(1))
        if result.scalars().first() is not None:
            return

        password = app_settings.ADMIN_PASSWORD
        auto_generated = not password
        if auto_generated:
            password = secrets.token_urlsafe(16)

        admin = User(
            email=app_settings.ADMIN_EMAIL,
            hashed_password=pwd.hash(password),
            role=UserRole.ADMIN,
            is_active=True,
        )
        session.add(admin)
        try:
            await session.commit()
            if auto_generated:
                # Stdout uniquement (pas les logs applicatifs) pour visibilité au démarrage.
                print(
                    "\n" + "=" * 60 +
                    "\n  ADMIN PAR DÉFAUT CRÉÉ" +
                    f"\n  Email    : {app_settings.ADMIN_EMAIL}" +
                    f"\n  Password : {password}" +
                    "\n  >>> Définissez ADMIN_PASSWORD dans .env pour contrôler ce mot de passe <<<" +
                    "\n" + "=" * 60 + "\n",
                    flush=True,
                )
            else:
                logger.info("Admin par défaut créé : %s", app_settings.ADMIN_EMAIL)
        except IntegrityError:
            await session.rollback()
            logger.info("Admin par défaut déjà existant, skip.")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all, checkfirst=True)
    logger.info("Tables DB vérifiées/créées")
    await _seed_default_admin()
    yield
    await engine.dispose()


def create_app() -> FastAPI:
    app = FastAPI(
        title="MiniOutscan",
        description="Vulnerability management platform inspired by Outpost24 Outscan",
        version="1.0.0",
        lifespan=lifespan,
    )

    # ── Slowapi (rate limiting) ───────────────────────────────────────────────
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    # ── CORS ─────────────────────────────────────────────────────────────────
    app.add_middleware(
        CORSMiddleware,
        allow_origins=app_settings.allowed_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ── Security headers ──────────────────────────────────────────────────────
    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if app_settings.COOKIE_SECURE:
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none';"
        )
        return response

    # ── Global exception handler ──────────────────────────────────────────────
    @app.exception_handler(Exception)
    async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception(
            "Exception non gérée [%s %s]: %s",
            request.method,
            request.url.path,
            exc,
        )
        detail = (
            str(exc)
            if app_settings.MINIOUTSCAN_DEBUG_500_DETAIL
            else "Erreur interne du serveur."
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": detail},
        )

    # ── Routes ────────────────────────────────────────────────────────────────
    app.include_router(auth.router)
    app.include_router(users.router)
    app.include_router(assets.router)
    app.include_router(scans.router)
    app.include_router(vulnerabilities.router)
    app.include_router(pci.router)
    app.include_router(reports.router)
    app.include_router(dashboard.router)

    # Agent report endpoint
    @app.post("/agent/report", tags=["agent"])
    async def agent_report(
        payload: dict,
        request: Request,
        db: AsyncSession = Depends(get_db),
    ) -> dict:
        """Receive endpoint agent scan report."""
        from config import settings
        auth_header = request.headers.get("X-Agent-Secret", "")
        if auth_header != settings.AGENT_SECRET:
            return JSONResponse(status_code=401, content={"detail": "Unauthorized"})

        ts = _parse_agent_collection_time(payload)
        tgt_lines = [f"agent:{payload.get('hostname', 'unknown')}"]
        for ip in payload.get("ip_addresses") or []:
            if isinstance(ip, str) and ip.strip():
                tgt_lines.append(ip.strip())
        scan = Scan(
            name=f"Agent report from {payload.get('hostname', 'unknown')}",
            scan_type=ScanType.AGENT,
            status=ScanStatus.COMPLETED,
            targets=json.dumps(tgt_lines),
            raw_result=json.dumps(payload),
            started_at=ts,
            finished_at=ts,
            progress=100.0,
        )
        db.add(scan)
        await db.commit()
        await db.refresh(scan)

        for finding in payload.get("vulnerabilities", []):
            cvss = finding.get("cvss_score")
            epss = finding.get("epss_score")
            score = compute_final_score(cvss, epss, AssetCriticality.MEDIUM)
            vuln = Vulnerability(
                scan_id=scan.id,
                cve_id=finding.get("cve_id"),
                title=finding.get("title", "Unknown"),
                description=finding.get("description"),
                cvss_score=cvss,
                epss_score=epss,
                final_score=score,
                severity=_score_to_severity(score),
                target_host=payload.get("hostname"),
                source="agent",
            )
            db.add(vuln)

        for cf in payload.get("compliance_findings") or []:
            label = cf.get("severity", "MEDIUM")
            sev = _severity_from_agent_label(label)
            nscore = _numeric_score_from_severity(sev)
            vuln = Vulnerability(
                scan_id=scan.id,
                title=(cf.get("title") or "Point de contrôle conformité")[:500],
                description=cf.get("description"),
                solution=cf.get("solution"),
                cvss_score=None,
                epss_score=None,
                final_score=nscore,
                severity=sev,
                status=VulnStatus.OPEN,
                target_host=payload.get("hostname"),
                source="agent_compliance",
                details=json.dumps({"category": cf.get("category")}, ensure_ascii=False),
            )
            db.add(vuln)
        await db.commit()

        logger.info(
            "Rapport agent reçu pour host %s, scan_id=%d",
            payload.get("hostname"), scan.id,
        )
        return {"scan_id": scan.id, "status": "accepted"}

    @app.get("/health", tags=["health"])
    async def health_check() -> dict:
        return {"status": "ok"}

    return app


app = create_app()
