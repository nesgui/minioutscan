# minioutscan/models/asset.py
"""Asset and AssetGroup models."""

from enum import Enum as PyEnum
from typing import List, Optional
from sqlalchemy import String, Enum, Text, Table, Column, ForeignKey, Integer
from sqlalchemy.orm import Mapped, mapped_column, relationship
from models.base import Base, TimestampMixin


class AssetCriticality(str, PyEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


# Association table: AssetGroup <-> Asset
asset_group_members = Table(
    "asset_group_members",
    Base.metadata,
    Column("group_id", Integer, ForeignKey("asset_groups.id"), primary_key=True),
    Column("asset_id", Integer, ForeignKey("assets.id"), primary_key=True),
)

# Association table: Scan <-> Asset
scan_assets = Table(
    "scan_assets",
    Base.metadata,
    Column("scan_id", Integer, ForeignKey("scans.id"), primary_key=True),
    Column("asset_id", Integer, ForeignKey("assets.id"), primary_key=True),
)


class Asset(Base, TimestampMixin):
    """Represents a network asset (IP, hostname, domain)."""

    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True, index=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    criticality: Mapped[AssetCriticality] = mapped_column(
        Enum(AssetCriticality), default=AssetCriticality.MEDIUM, nullable=False
    )
    tags: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # JSON array stored as text
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_in_cde: Mapped[bool] = mapped_column(default=False, nullable=False)  # PCI CDE scope

    groups: Mapped[List["AssetGroup"]] = relationship(
        "AssetGroup", secondary=asset_group_members, back_populates="assets"
    )
    scans: Mapped[List["Scan"]] = relationship(  # type: ignore[name-defined]
        "Scan", secondary=scan_assets, back_populates="assets"
    )
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship(  # type: ignore[name-defined]
        "Vulnerability", back_populates="asset"
    )


class AssetGroup(Base, TimestampMixin):
    """Logical grouping of assets."""

    __tablename__ = "asset_groups"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    assets: Mapped[List[Asset]] = relationship(
        "Asset", secondary=asset_group_members, back_populates="groups"
    )
