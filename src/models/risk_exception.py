"""
RiskException SQLAlchemy model.

Records every accept-risk and recast-severity decision made through the
platform. This provides a full audit trail of which vulnerabilities were
formally accepted, who approved them, which Jira ticket captured the
justification, and when the exception expires.

The is_active flag is set to False when:
  - expires_at is reached (daily expiry check task)
  - The exception is manually revoked via the API
  - The corresponding Tenable rule is deleted
"""
from datetime import datetime

from sqlalchemy import Column, Integer, String, DateTime, Boolean, Text
from src.models.vulnerability import Base


class RiskException(Base):
    """
    Audit record for a risk acceptance or severity recast decision.

    One record per unique (plugin_id, asset_uuid, exception_type) decision.
    Historical decisions are preserved even after expiry (is_active=False).
    """
    __tablename__ = "risk_exceptions"

    id                  = Column(Integer, primary_key=True, autoincrement=True)

    # Vulnerability identity
    plugin_id           = Column(Integer, nullable=False, index=True)
    asset_uuid          = Column(String(128), nullable=False, index=True)

    # Exception details
    exception_type      = Column(
        String(32),
        nullable=False,
        index=True,
    )  # "accept_risk" | "recast_severity"

    original_severity   = Column(String(16), nullable=True)
    new_severity        = Column(String(16), nullable=True)   # recast only

    rationale           = Column(Text, nullable=False)

    # Approver traceability
    approved_by         = Column(String(256), nullable=True)   # Jira username
    jira_ticket_key     = Column(String(64), nullable=True, index=True)

    # Tenable rule ID returned by the API
    tenable_rule_id     = Column(String(128), nullable=True)

    # Lifecycle
    expires_at          = Column(DateTime, nullable=True, index=True)
    created_at          = Column(DateTime, default=datetime.utcnow, nullable=False)
    is_active           = Column(Boolean, default=True, nullable=False, index=True)

    def __repr__(self) -> str:
        return (
            f"<RiskException plugin={self.plugin_id} "
            f"asset={self.asset_uuid!r} "
            f"type={self.exception_type!r} "
            f"active={self.is_active}>"
        )

    def is_expired(self) -> bool:
        """Return True if the exception has passed its expiry date."""
        if not self.expires_at:
            return False
        return datetime.utcnow() > self.expires_at

    def to_dict(self) -> dict:
        return {
            "id":               self.id,
            "plugin_id":        self.plugin_id,
            "asset_uuid":       self.asset_uuid,
            "exception_type":   self.exception_type,
            "original_severity": self.original_severity,
            "new_severity":     self.new_severity,
            "rationale":        self.rationale,
            "approved_by":      self.approved_by,
            "jira_ticket_key":  self.jira_ticket_key,
            "tenable_rule_id":  self.tenable_rule_id,
            "expires_at":       self.expires_at.isoformat() if self.expires_at else None,
            "created_at":       self.created_at.isoformat() if self.created_at else None,
            "is_active":        self.is_active,
        }
