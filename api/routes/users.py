# minioutscan/api/routes/users.py
"""User management routes — admin only."""

import logging
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from passlib.context import CryptContext
import re as _re
from pydantic import BaseModel, field_validator

_EMAIL_RE = _re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.dependencies import get_db, require_admin
from models.user import User, UserRole

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/users", tags=["users"])
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


# ── Schemas ────────────────────────────────────────────────────────────────────
class UserResponse(BaseModel):
    id: int
    email: str
    full_name: Optional[str] = None
    role: UserRole
    is_active: bool
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class CreateUserRequest(BaseModel):
    email: str
    full_name: Optional[str] = None
    password: str
    role: UserRole = UserRole.READONLY

    @field_validator("email")
    @classmethod
    def email_valid(cls, v: str) -> str:
        if not _EMAIL_RE.match(v.strip()):
            raise ValueError("Adresse email invalide.")
        return v.strip().lower()

    @field_validator("password")
    @classmethod
    def password_min_length(cls, v: str) -> str:
        if len(v) < 8:
            raise ValueError("Le mot de passe doit contenir au moins 8 caractères.")
        return v


class UpdateUserRequest(BaseModel):
    full_name: Optional[str] = None
    email: Optional[str] = None
    role: Optional[UserRole] = None
    password: Optional[str] = None

    @field_validator("email")
    @classmethod
    def email_valid(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and not _EMAIL_RE.match(v.strip()):
            raise ValueError("Adresse email invalide.")
        return v.strip().lower() if v else v

    @field_validator("password")
    @classmethod
    def password_min_length(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and len(v) < 8:
            raise ValueError("Le mot de passe doit contenir au moins 8 caractères.")
        return v


# ── Endpoints ──────────────────────────────────────────────────────────────────
@router.get("", response_model=List[UserResponse])
async def list_users(
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    """Lister tous les utilisateurs (admin uniquement)."""
    result = await db.execute(select(User).order_by(User.id))
    return result.scalars().all()


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def create_user(
    body: CreateUserRequest,
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    """Créer un nouvel utilisateur (admin uniquement)."""
    existing = await db.execute(select(User).where(User.email == body.email))
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"L'adresse email {body.email!r} est déjà utilisée.",
        )
    user = User(
        email=body.email,
        full_name=body.full_name,
        hashed_password=pwd_context.hash(body.password),
        role=body.role,
        is_active=True,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    logger.info("Utilisateur créé : id=%d email=%s rôle=%s", user.id, user.email, user.role)
    return user


@router.put("/{user_id}", response_model=UserResponse)
async def update_user(
    user_id: int,
    body: UpdateUserRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    """Modifier un utilisateur (nom, email, rôle, mot de passe)."""
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur introuvable.")

    if body.email and body.email != user.email:
        dup = await db.execute(select(User).where(User.email == body.email))
        if dup.scalar_one_or_none():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"L'adresse email {body.email!r} est déjà utilisée.",
            )
        user.email = body.email

    if body.full_name is not None:
        user.full_name = body.full_name
    if body.role is not None:
        # Protéger : un admin ne peut pas se rétrograder lui-même
        if user.id == admin.id and body.role != UserRole.ADMIN:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Vous ne pouvez pas modifier votre propre rôle.",
            )
        user.role = body.role
    if body.password:
        user.hashed_password = pwd_context.hash(body.password)

    await db.commit()
    await db.refresh(user)
    logger.info("Utilisateur modifié : id=%d", user_id)
    return user


@router.patch("/{user_id}/toggle", response_model=UserResponse)
async def toggle_user(
    user_id: int,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    """Bloquer ou débloquer un utilisateur."""
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur introuvable.")
    if user.id == admin.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Vous ne pouvez pas bloquer votre propre compte.",
        )
    user.is_active = not user.is_active
    await db.commit()
    await db.refresh(user)
    action = "débloqué" if user.is_active else "bloqué"
    logger.info("Utilisateur %s : id=%d", action, user_id)
    return user
