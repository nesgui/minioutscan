# minioutscan/models/user.py
"""User model with role-based access."""

from enum import Enum as PyEnum
from sqlalchemy import String, Enum
from sqlalchemy.orm import Mapped, mapped_column
from models.base import Base, TimestampMixin


class UserRole(str, PyEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    READONLY = "readonly"


class User(Base, TimestampMixin):
    """Application user with hashed password and role."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str] = mapped_column(String(255), nullable=True)
    role: Mapped[UserRole] = mapped_column(
        Enum(UserRole), default=UserRole.READONLY, nullable=False
    )
    is_active: Mapped[bool] = mapped_column(default=True, nullable=False)
