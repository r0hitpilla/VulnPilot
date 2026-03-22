"""
Asset SQLAlchemy model with ACR and exposure risk scores.

Tenable assigns each asset:
  ACR (Asset Criticality Rating): 0–10, how important the asset is
  AES (Asset Exposure Score):     0–1000, overall exposure based on vulns

These scores drive prioritization — a critical vuln on an ACR-10 asset
is more urgent than the same vuln on an ACR-2 dev box.
"""
from datetime import datetime

from sqlalchemy import Column, Integer, String, DateTime, JSON
from src.models.vulnerability import Base, AssetType


class Asset(Base):
    """
    Represents a tracked asset with enriched Tenable metadata.

    Synced from Tenable.io asset exports or Tenable.sc asset API.
    The asset_uuid is the Tenable.io UUID (or a synthetic key for SC-only assets).
    """
    __tablename__ = "assets"

    id              = Column(Integer, primary_key=True, autoincrement=True)

    # Tenable identity
    asset_uuid      = Column(String(128), unique=True, nullable=False, index=True)
    hostname        = Column(String(256), nullable=True, index=True)
    ip_address      = Column(String(64), nullable=True, index=True)
    fqdn            = Column(String(256), nullable=True)
    os              = Column(String(256), nullable=True)

    # Asset classification
    asset_type      = Column(
        String(32),
        nullable=False,
        default=AssetType.UNKNOWN.value,
        index=True,
    )

    # Tenable risk scores
    # ACR: 0-10. Higher = more critical to the business.
    acr_score       = Column(Integer, nullable=True)
    # AES: 0-1000. Composite exposure based on open vulnerabilities.
    exposure_score  = Column(Integer, nullable=True)

    # Tenable tags: [{"category": "Environment", "value": "Production"}, ...]
    tags            = Column(JSON, default=list)

    # Lifecycle
    last_seen       = Column(DateTime, nullable=True)
    created_at      = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at      = Column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
        nullable=False,
    )

    def __repr__(self) -> str:
        return (
            f"<Asset uuid={self.asset_uuid!r} "
            f"hostname={self.hostname!r} "
            f"acr={self.acr_score} "
            f"exposure={self.exposure_score}>"
        )

    def to_dict(self) -> dict:
        return {
            "id":             self.id,
            "asset_uuid":     self.asset_uuid,
            "hostname":       self.hostname,
            "ip_address":     self.ip_address,
            "fqdn":           self.fqdn,
            "os":             self.os,
            "asset_type":     self.asset_type,
            "acr_score":      self.acr_score,
            "exposure_score": self.exposure_score,
            "tags":           self.tags or [],
            "last_seen":      self.last_seen.isoformat() if self.last_seen else None,
            "created_at":     self.created_at.isoformat() if self.created_at else None,
            "updated_at":     self.updated_at.isoformat() if self.updated_at else None,
        }
