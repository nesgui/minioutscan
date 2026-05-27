# minioutscan/models/scan.py
"""Scan model for network, web, agent and PCI scans."""

from enum import Enum as PyEnum
from typing import List, Optional
from datetime import datetime
from sqlalchemy import String, Enum, Text, DateTime, Float, Integer, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from models.base import Base, TimestampMixin
from models.asset import scan_assets


class ScanType(str, PyEnum):
    NETSEC = "netsec"
    APPSEC = "appsec"
    AGENT = "agent"
    PCI = "pci"


class ScanStatus(str, PyEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Scan(Base, TimestampMixin):
    """Represents a scan job (network, web, agent, or PCI)."""

    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    scan_type: Mapped[ScanType] = mapped_column(Enum(ScanType), nullable=False)
    status: Mapped[ScanStatus] = mapped_column(
        Enum(ScanStatus), default=ScanStatus.PENDING, nullable=False
    )
    targets: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # JSON list of targets
    celery_task_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    progress: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    # Schedule (cron expression or None for one-shot)
    schedule_cron: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    # Raw result stored as JSON text
    raw_result: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    assets: Mapped[List["Asset"]] = relationship(  # type: ignore[name-defined]
        "Asset", secondary=scan_assets, back_populates="scans"
    )
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship(  # type: ignore[name-defined]
        "Vulnerability", back_populates="scan", cascade="all, delete-orphan"
    )
    pci_findings: Mapped[List["PCIFinding"]] = relationship(  # type: ignore[name-defined]
        "PCIFinding", back_populates="scan", cascade="all, delete-orphan"
    )
