# minioutscan/api/routes/auth.py
"""Authentication routes: login, refresh, logout, /me."""

import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import OAuth2PasswordRequestForm
from jose import jwt
from passlib.context import CryptContext
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.dependencies import get_db, get_current_user
from api.security import (
    consume_refresh_jti,
    is_locked_out,
    limiter,
    record_failed_login,
    reset_login_attempts,
    store_refresh_jti,
)
from config import settings
from models.user import User, UserRole

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/auth", tags=["auth"])
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

_REFRESH_TTL = settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400


# ── Schemas ───────────────────────────────────────────────────────────────────
class UserMeResponse(BaseModel):
    id: int
    email: str
    full_name: Optional[str] = None
    role: UserRole
    is_active: bool

    model_config = {"from_attributes": True}


class LoginResponse(BaseModel):
    user: UserMeResponse


class RefreshRequest(BaseModel):
    # Corps optionnel : le refresh token est lu depuis le cookie httpOnly.
    # Ce champ est conservé pour la rétrocompatibilité des clients non-navigateur.
    refresh_token: Optional[str] = None


# ── Helpers ───────────────────────────────────────────────────────────────────
def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def hash_password(plain: str) -> str:
    return pwd_context.hash(plain)


def _validate_password_strength(password: str) -> None:
    """Raises ValueError if the password doesn't meet complexity requirements."""
    if len(password) < 8:
        raise ValueError("Le mot de passe doit contenir au moins 8 caractères.")
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password)
    if not (has_upper and has_lower and has_digit and has_special):
        raise ValueError(
            "Le mot de passe doit contenir au moins une majuscule, une minuscule, "
            "un chiffre et un caractère spécial."
        )


def _create_token(data: dict[str, Any], expires_delta: timedelta) -> str:
    to_encode = data.copy()
    to_encode["exp"] = datetime.now(timezone.utc) + expires_delta
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_access_token(user_id: int) -> str:
    return _create_token(
        {"sub": str(user_id), "type": "access"},
        timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
    )


def create_refresh_token(user_id: int) -> tuple[str, str]:
    """Returns (token, jti). The jti must be stored in Redis."""
    jti = secrets.token_hex(16)
    token = _create_token(
        {"sub": str(user_id), "type": "refresh", "jti": jti},
        timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    )
    return token, jti


def _set_auth_cookies(response: Response, access_token: str, refresh_token: str) -> None:
    """Write both tokens as httpOnly cookies."""
    response.set_cookie(
        key="access_token",
        value=access_token,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        max_age=_REFRESH_TTL,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )


def _clear_auth_cookies(response: Response) -> None:
    for key in ("access_token", "refresh_token"):
        response.set_cookie(
            key=key,
            value="",
            max_age=0,
            expires=0,
            httponly=True,
            secure=settings.COOKIE_SECURE,
            samesite=settings.COOKIE_SAMESITE,
            path="/",
        )


# ── Routes ────────────────────────────────────────────────────────────────────
@router.post("/login", response_model=LoginResponse)
@limiter.limit("10/minute")
async def login(
    request: Request,
    response: Response,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: AsyncSession = Depends(get_db),
) -> LoginResponse:
    """Authenticate user, set httpOnly cookies, return user profile."""
    email = form_data.username.lower().strip()

    if await is_locked_out(email):
        logger.warning("Tentative de connexion sur compte verrouillé : %s", email)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Compte temporairement verrouillé après trop de tentatives. "
                   f"Réessayez dans {settings.LOCKOUT_MINUTES} minutes.",
        )

    result = await db.execute(select(User).where(User.email == email))
    user = result.scalar_one_or_none()

    if not user or not verify_password(form_data.password, user.hashed_password):
        count = await record_failed_login(email)
        remaining = max(0, settings.MAX_LOGIN_ATTEMPTS - count)
        logger.warning(
            "Échec de connexion pour '%s' — tentative %d/%d",
            email, count, settings.MAX_LOGIN_ATTEMPTS,
        )
        detail = "Email ou mot de passe incorrect."
        if remaining > 0:
            detail += f" Il vous reste {remaining} tentative(s) avant verrouillage."
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)

    if not user.is_active:
        logger.warning("Connexion refusée — compte désactivé : %s", email)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Compte utilisateur désactivé."
        )

    await reset_login_attempts(email)

    access_token = create_access_token(user.id)
    refresh_token, jti = create_refresh_token(user.id)
    await store_refresh_jti(jti, user.id, _REFRESH_TTL)

    _set_auth_cookies(response, access_token, refresh_token)
    logger.info("Connexion réussie : %s", email)

    return LoginResponse(
        user=UserMeResponse(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=user.role,
            is_active=user.is_active,
        )
    )


@router.get("/me", response_model=UserMeResponse)
async def read_me(current_user: User = Depends(get_current_user)) -> UserMeResponse:
    """Return the authenticated user's profile (JWT cookie required)."""
    return UserMeResponse(
        id=current_user.id,
        email=current_user.email,
        full_name=current_user.full_name,
        role=current_user.role,
        is_active=current_user.is_active,
    )


@router.post("/refresh")
async def refresh_token(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Rotate refresh token: consume old JTI, issue new cookies."""
    # Prefer cookie; fall back to JSON body for API clients.
    raw_token = request.cookies.get("refresh_token")
    if not raw_token:
        try:
            body = await request.json()
            raw_token = body.get("refresh_token")
        except Exception:
            pass

    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token manquant."
        )

    try:
        payload = jwt.decode(raw_token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        if payload.get("type") != "refresh":
            raise ValueError("Not a refresh token")
        jti: str = payload.get("jti", "")
        user_id = int(payload["sub"])
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token invalide."
        )

    stored_user_id = await consume_refresh_jti(jti)
    if stored_user_id is None or stored_user_id != user_id:
        logger.warning("Refresh token JTI introuvable ou révoqué pour user_id=%d", user_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token révoqué ou expiré.",
        )

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Utilisateur introuvable."
        )

    new_access = create_access_token(user.id)
    new_refresh, new_jti = create_refresh_token(user.id)
    await store_refresh_jti(new_jti, user.id, _REFRESH_TTL)

    _set_auth_cookies(response, new_access, new_refresh)
    return {"status": "ok"}


@router.post("/logout")
async def logout(request: Request, response: Response) -> dict:
    """Revoke the refresh token JTI and clear auth cookies."""
    raw_token = request.cookies.get("refresh_token")
    if raw_token:
        try:
            payload = jwt.decode(raw_token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
            jti = payload.get("jti", "")
            if jti:
                await consume_refresh_jti(jti)
        except Exception:
            pass

    _clear_auth_cookies(response)
    return {"status": "logged_out"}
