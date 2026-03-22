"""
Compliance export ingestion for Tenable.io.

Tenable.io provides a separate compliance export endpoint (/compliance/export)
that returns benchmark check results (CIS, DISA STIG, PCI DSS, etc.).
This module ingests those exports, normalises each check into a
ComplianceFinding, persists results, and provides query helpers.

Usage:
    ingestor = ComplianceIngestor(io_client=io, db_session=db)
    findings = ingestor.ingest(since_epoch=last_run_ts)
    failed   = ingestor.get_failed(asset_id="uuid")
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import structlog
from sqlalchemy import Column, Integer, String, DateTime, JSON, Text, Boolean
from sqlalchemy.orm import Session

from src.models.vulnerability import Base

log = structlog.get_logger()


# ─────────────────────────────────────────────────────────────────────────────
# SQLAlchemy model (defined inline per spec)
# ─────────────────────────────────────────────────────────────────────────────

class ComplianceFindingModel(Base):
    """
    Persisted compliance check result.

    Keyed on (asset_id, check_id) — upserted on each ingestion run so the
    table always reflects the latest scan state.
    """
    __tablename__ = "compliance_findings"

    id              = Column(Integer, primary_key=True, autoincrement=True)
    asset_id        = Column(String(128), nullable=False, index=True)
    asset_name      = Column(String(256), nullable=True)
    ip_address      = Column(String(64), nullable=True)
    check_name      = Column(Text, nullable=True)
    check_id        = Column(String(128), nullable=True, index=True)
    audit_file      = Column(String(256), nullable=True, index=True)
    status          = Column(String(32), nullable=True, index=True)   # FAILED/PASSED/WARNING
    expected_value  = Column(Text, nullable=True)
    actual_value    = Column(Text, nullable=True)
    first_failed    = Column(DateTime, nullable=True)
    last_failed     = Column(DateTime, nullable=True)
    references      = Column(JSON, default=list)
    remediation_text = Column(Text, nullable=True)
    raw             = Column(JSON, nullable=True)
    created_at      = Column(DateTime, default=datetime.utcnow)
    updated_at      = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    is_active       = Column(Boolean, default=True)


# ─────────────────────────────────────────────────────────────────────────────
# Dataclass representation (in-memory)
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ComplianceFinding:
    """In-memory representation of a single compliance check result."""

    asset_id:         str
    asset_name:       str
    ip_address:       str
    check_name:       str
    check_id:         str
    audit_file:       str
    status:           str           # "FAILED" | "PASSED" | "WARNING"
    expected_value:   str
    actual_value:     str
    first_failed:     datetime | None
    last_failed:      datetime | None
    reference:        list[str]
    remediation_text: str
    raw:              dict = field(repr=False, default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "asset_id":         self.asset_id,
            "asset_name":       self.asset_name,
            "ip_address":       self.ip_address,
            "check_name":       self.check_name,
            "check_id":         self.check_id,
            "audit_file":       self.audit_file,
            "status":           self.status,
            "expected_value":   self.expected_value,
            "actual_value":     self.actual_value,
            "first_failed":     self.first_failed.isoformat() if self.first_failed else None,
            "last_failed":      self.last_failed.isoformat() if self.last_failed else None,
            "reference":        self.reference,
            "remediation_text": self.remediation_text,
        }


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _parse_epoch(value: Any) -> datetime | None:
    if value is None:
        return None
    try:
        ts = int(value)
        return datetime.fromtimestamp(ts, tz=timezone.utc) if ts > 0 else None
    except (ValueError, TypeError, OSError):
        return None


def _parse_iso(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        s = str(value).replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


# ─────────────────────────────────────────────────────────────────────────────
# Ingestor
# ─────────────────────────────────────────────────────────────────────────────

class ComplianceIngestor:
    """
    Ingests compliance export chunks from Tenable.io, normalises each check
    result, and stores them in the compliance_findings table.

    Each ingest run upserts records keyed on (asset_id, check_id) so the
    table stays current with the latest scan data.
    """

    def __init__(
        self,
        io_client,        # TenableIOClient
        db_session: Session,
    ) -> None:
        self._io = io_client
        self._db = db_session

    def ingest(self, since_epoch: int | None = None) -> list[ComplianceFinding]:
        """
        Run a compliance export and persist all findings.

        Args:
            since_epoch: Optional Unix timestamp — only fetch checks last
                         observed since this time (incremental sync).

        Returns:
            List of ComplianceFinding dataclasses for this run.
        """
        log.info("compliance.ingest_start", since_epoch=since_epoch)
        results: list[ComplianceFinding] = []

        for raw in self._io.export_compliance(since=since_epoch):
            try:
                finding = self._normalize(raw)
                results.append(finding)
                self._upsert(finding)
            except Exception as exc:
                log.warning(
                    "compliance.normalize_error",
                    error=str(exc),
                    check_id=raw.get("check_id"),
                    asset=raw.get("asset", {}).get("uuid"),
                )

        try:
            self._db.commit()
        except Exception as exc:
            self._db.rollback()
            log.error("compliance.commit_failed", error=str(exc))

        log.info("compliance.ingest_done", count=len(results))
        return results

    def _normalize(self, raw: dict) -> ComplianceFinding:
        """
        Map a raw Tenable.io compliance export dict to a ComplianceFinding.

        Tenable.io compliance export fields:
          asset.uuid, asset.hostname, asset.ipv4,
          check_name, check_id, audit_file,
          status (FAILED/PASSED/WARNING),
          expected_value, actual_value,
          first_failed (ISO string), last_failed (ISO string),
          reference (list of strings),
          solution / remediation_text
        """
        asset = raw.get("asset", {})

        # Asset details
        asset_id   = asset.get("uuid") or ""
        asset_name = asset.get("hostname") or asset.get("fqdn") or ""
        ip_raw     = asset.get("ipv4") or ""
        ip_address = ip_raw[0] if isinstance(ip_raw, list) and ip_raw else str(ip_raw)

        # Check details
        check_name = raw.get("check_name") or raw.get("name") or ""
        check_id   = str(raw.get("check_id") or raw.get("plugin_id") or "")
        audit_file = raw.get("audit_file") or raw.get("audit_name") or ""

        # Status — normalise to uppercase
        status = (raw.get("status") or "UNKNOWN").upper()

        # Values
        expected = raw.get("expected_value") or raw.get("expected") or ""
        actual   = raw.get("actual_value")   or raw.get("actual")   or ""

        # Timestamps
        first_failed = _parse_iso(raw.get("first_failed")) or _parse_epoch(raw.get("first_seen"))
        last_failed  = _parse_iso(raw.get("last_failed"))  or _parse_epoch(raw.get("last_seen"))

        # References — IO returns a list of dicts or strings
        ref_raw = raw.get("reference") or raw.get("references") or []
        if isinstance(ref_raw, list):
            reference = [
                r if isinstance(r, str) else str(r.get("value") or r)
                for r in ref_raw
            ]
        else:
            reference = [str(ref_raw)] if ref_raw else []

        remediation = raw.get("solution") or raw.get("remediation_text") or ""

        return ComplianceFinding(
            asset_id         = asset_id,
            asset_name       = asset_name,
            ip_address       = ip_address,
            check_name       = check_name,
            check_id         = check_id,
            audit_file       = audit_file,
            status           = status,
            expected_value   = str(expected),
            actual_value     = str(actual),
            first_failed     = first_failed,
            last_failed      = last_failed,
            reference        = reference,
            remediation_text = remediation,
            raw              = raw,
        )

    def _upsert(self, finding: ComplianceFinding) -> None:
        """Insert or update a compliance finding record."""
        record = (
            self._db.query(ComplianceFindingModel)
            .filter(
                ComplianceFindingModel.asset_id == finding.asset_id,
                ComplianceFindingModel.check_id == finding.check_id,
            )
            .first()
        )

        if not record:
            record = ComplianceFindingModel(
                asset_id=finding.asset_id,
                check_id=finding.check_id,
            )
            self._db.add(record)

        record.asset_name       = finding.asset_name
        record.ip_address       = finding.ip_address
        record.check_name       = finding.check_name
        record.audit_file       = finding.audit_file
        record.status           = finding.status
        record.expected_value   = finding.expected_value
        record.actual_value     = finding.actual_value
        record.first_failed     = finding.first_failed
        record.last_failed      = finding.last_failed
        record.references       = finding.reference
        record.remediation_text = finding.remediation_text
        record.raw              = {k: v for k, v in finding.raw.items()
                                   if not isinstance(v, bytes)}
        record.is_active        = True
        record.updated_at       = datetime.utcnow()

    def get_failed(
        self,
        asset_id: str | None = None,
        audit_file: str | None = None,
        status: str | None = None,
    ) -> list[ComplianceFinding]:
        """
        Query persisted compliance findings.

        Args:
            asset_id:   Filter by asset UUID.
            audit_file: Filter by audit file name.
            status:     Filter by status string ("FAILED", "PASSED", "WARNING").
                        Defaults to "FAILED" if no other filter is provided.

        Returns:
            List of ComplianceFinding dataclass instances.
        """
        q = self._db.query(ComplianceFindingModel).filter(
            ComplianceFindingModel.is_active == True  # noqa: E712
        )

        if asset_id:
            q = q.filter(ComplianceFindingModel.asset_id == asset_id)
        if audit_file:
            q = q.filter(ComplianceFindingModel.audit_file == audit_file)

        # Default to FAILED if caller doesn't request a specific status
        effective_status = status or ("FAILED" if not asset_id else None)
        if effective_status:
            q = q.filter(ComplianceFindingModel.status == effective_status.upper())

        records = q.order_by(ComplianceFindingModel.last_failed.desc()).all()

        return [
            ComplianceFinding(
                asset_id         = r.asset_id,
                asset_name       = r.asset_name or "",
                ip_address       = r.ip_address or "",
                check_name       = r.check_name or "",
                check_id         = r.check_id or "",
                audit_file       = r.audit_file or "",
                status           = r.status or "",
                expected_value   = r.expected_value or "",
                actual_value     = r.actual_value or "",
                first_failed     = r.first_failed,
                last_failed      = r.last_failed,
                reference        = r.references or [],
                remediation_text = r.remediation_text or "",
                raw              = r.raw or {},
            )
            for r in records
        ]
