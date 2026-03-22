"""
SyncState SQLAlchemy model.

Persists incremental export cursors for both Tenable.io and Tenable.sc
so that each polling cycle only fetches new or changed findings.
"""
from datetime import datetime

from sqlalchemy import Column, Integer, String, DateTime, BigInteger
from src.models.vulnerability import Base


class SyncState(Base):
    """
    Tracks the last successful export cursor per (source, export_type) pair.

    source:       "tenable_io" | "tenable_sc"
    export_type:  "vulns" | "assets" | "compliance"
    last_cursor:  For Tenable.io — the indexed_at Unix timestamp of the last
                  exported finding. For Tenable.sc — the lastSeen epoch value
                  used as the since_epoch filter on the next run.
    """
    __tablename__ = "sync_states"

    id                  = Column(Integer, primary_key=True, autoincrement=True)
    source              = Column(String(32), nullable=False, index=True)
    export_type         = Column(String(32), nullable=False, index=True)
    last_cursor         = Column(BigInteger, nullable=True, default=None)
    last_run_at         = Column(DateTime, nullable=True, default=None)
    findings_exported   = Column(Integer, nullable=False, default=0)

    def __repr__(self) -> str:
        return (
            f"<SyncState source={self.source!r} "
            f"export_type={self.export_type!r} "
            f"last_cursor={self.last_cursor}>"
        )
