# minioutscan/models/pci_finding.py
"""PCI DSS finding model."""

from enum import Enum as PyEnum
from typing import Optional
from sqlalchemy import String, Enum, Text, Integer, ForeignKey, Boolean
from sqlalchemy.orm import Mapped, mapped_column, relationship
from models.base import Base, TimestampMixin


class PCIFindingStatus(str, PyEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    DISPUTED = "DISPUTED"


class PCIFinding(Base, TimestampMixin):
    """A PCI DSS compliance finding for a specific requirement."""

    __tablename__ = "pci_findings"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(Integer, ForeignKey("scans.id"), nullable=False)

    requirement_id: Mapped[str] = mapped_column(String(20), nullable=False)  # e.g. "1.2.1"
    requirement_title: Mapped[str] = mapped_column(String(500), nullable=False)

    status: Mapped[PCIFindingStatus] = mapped_column(
        Enum(PCIFindingStatus), nullable=False
    )

    target_host: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    target_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    evidence: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    recommendation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Dispute fields
    disputed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    dispute_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    dispute_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    scan: Mapped["Scan"] = relationship("Scan", back_populates="pci_findings")  # type: ignore[name-defined]
