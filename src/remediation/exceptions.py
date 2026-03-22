"""
Risk exception manager.

Creates accept-risk and recast-severity rules in Tenable when a vulnerability
is formally accepted by security or development teams via the approval workflow.

For Tenable.io:
  - accept_risk  → POST /v1/accept-risk/rules
  - recast       → POST /v1/recast/rules
  - exclusion    → POST /exclusions

For Tenable.sc:
  - accept_risk  → POST /rest/acceptRiskRule
  - recast       → POST /rest/recastRiskRule
  - exclusion    → use accept_risk with hostValue = IP/CIDR (SC has no exclusion API)
"""
from __future__ import annotations

import structlog

from src.tenable.normalizer import NormalizedFinding

log = structlog.get_logger()


class ExceptionManager:
    """
    Manages risk exceptions in Tenable.io and/or Tenable.sc.

    Instantiate with whichever client(s) are configured; each method
    dispatches to the correct backend based on finding.source.
    """

    def __init__(
        self,
        io_client=None,   # TenableIOClient | None
        sc_client=None,   # TenableSCClient | None
        sc_repository_id: int | None = None,
    ) -> None:
        self._io = io_client
        self._sc = sc_client
        # Default Tenable.sc repository to scope rules when not derivable from finding
        self._sc_repo_id = sc_repository_id

    # ── ACCEPT RISK ───────────────────────────────────────────────────────────

    def accept_risk(
        self,
        finding: NormalizedFinding,
        rationale: str,
        expires_days: int = 365,
    ) -> dict:
        """
        Create an accept-risk rule that suppresses the finding in the UI.

        For Tenable.io: calls create_recast_rule with new_severity="info"
          (IO does not have a native accept-risk rule endpoint in the public API;
           creating an INFO recast is the functional equivalent).
        For Tenable.sc: calls create_accept_risk_rule which creates a true
          acceptRiskRule record with an expiry timestamp.

        Args:
            finding:      The NormalizedFinding to accept.
            rationale:    Business justification text.
            expires_days: Days until the exception expires (default 1 year).

        Returns:
            Dict with rule details from the Tenable API response.

        Raises:
            RuntimeError: If no appropriate client is available.
        """
        log.info(
            "exception.accept_risk",
            source=finding.source,
            plugin_id=finding.plugin_id,
            asset=finding.asset_id,
            expires_days=expires_days,
        )

        if finding.source == "tenable_io":
            if not self._io:
                raise RuntimeError("TenableIOClient not configured for ExceptionManager.")
            # IO: recast to Info to suppress from critical/high dashboards
            result = self._io.create_recast_rule(
                plugin_id=finding.plugin_id,
                asset_uuid=finding.asset_id,
                new_severity="info",
                rationale=f"[ACCEPTED] {rationale}",
            )
            log.info(
                "exception.accept_risk_io_ok",
                plugin_id=finding.plugin_id,
                rule=result.get("id"),
            )
            return result

        if finding.source == "tenable_sc":
            if not self._sc:
                raise RuntimeError("TenableSCClient not configured for ExceptionManager.")
            repo_id = self._sc_repo_id or 1   # fallback repo
            result = self._sc.create_accept_risk_rule(
                plugin_id=finding.plugin_id,
                repo_id=repo_id,
                host_value=finding.ip_address or "all",
                comment=rationale,
                expires_days=expires_days,
            )
            log.info(
                "exception.accept_risk_sc_ok",
                plugin_id=finding.plugin_id,
                rule=result.get("id"),
            )
            return result

        raise ValueError(f"Unknown finding source: {finding.source!r}")

    # ── RECAST SEVERITY ───────────────────────────────────────────────────────

    def recast_severity(
        self,
        finding: NormalizedFinding,
        new_severity: str,
        rationale: str,
    ) -> dict:
        """
        Override the displayed severity of a finding.

        Useful when a vulnerability is contextually lower-risk than the
        default severity (e.g., compensating controls reduce impact).

        Args:
            finding:      The NormalizedFinding to recast.
            new_severity: Target severity — "critical"/"high"/"medium"/"low"/"info".
            rationale:    Reason for the recast.

        Returns:
            Dict with rule details from the Tenable API response.

        Raises:
            ValueError: If new_severity is not a valid Tenable severity name.
            RuntimeError: If no appropriate client is available.
        """
        valid = {"critical", "high", "medium", "low", "info"}
        if new_severity.lower() not in valid:
            raise ValueError(
                f"Invalid severity {new_severity!r}. Must be one of: {sorted(valid)}"
            )

        log.info(
            "exception.recast_severity",
            source=finding.source,
            plugin_id=finding.plugin_id,
            asset=finding.asset_id,
            original=finding.severity,
            new=new_severity,
        )

        if finding.source == "tenable_io":
            if not self._io:
                raise RuntimeError("TenableIOClient not configured for ExceptionManager.")
            result = self._io.create_recast_rule(
                plugin_id=finding.plugin_id,
                asset_uuid=finding.asset_id,
                new_severity=new_severity.lower(),
                rationale=rationale,
            )
            log.info(
                "exception.recast_io_ok",
                plugin_id=finding.plugin_id,
                rule=result.get("id"),
            )
            return result

        if finding.source == "tenable_sc":
            if not self._sc:
                raise RuntimeError("TenableSCClient not configured for ExceptionManager.")
            repo_id = self._sc_repo_id or 1
            result = self._sc.create_recast_risk_rule(
                plugin_id=finding.plugin_id,
                repo_id=repo_id,
                host_value=finding.ip_address or "all",
                new_severity=new_severity.lower(),
                comment=rationale,
            )
            log.info(
                "exception.recast_sc_ok",
                plugin_id=finding.plugin_id,
                rule=result.get("id"),
            )
            return result

        raise ValueError(f"Unknown finding source: {finding.source!r}")

    # ── EXCLUSION (Tenable.io only) ───────────────────────────────────────────

    def create_exclusion(
        self,
        ip_or_cidr: str,
        name: str,
        reason: str,
    ) -> dict:
        """
        Add an IP address or CIDR range to the Tenable.io scan exclusion list.

        Excluded hosts are not scanned, so no new findings will be generated
        for them. Use when a system is decommissioned, quarantined, or
        operated under a separate scanning program.

        NOTE: This method is Tenable.io only. For Tenable.sc, use
        accept_risk with host_value set to the IP/CIDR range instead,
        as SC does not have a dedicated exclusion endpoint.

        Args:
            ip_or_cidr: IP address (e.g. "192.168.1.5") or CIDR
                        (e.g. "10.0.0.0/24") to exclude.
            name:       Human-readable name for the exclusion rule.
            reason:     Business justification.

        Returns:
            Dict with the created exclusion object from Tenable.io.

        Raises:
            RuntimeError: If TenableIOClient is not configured.
        """
        if not self._io:
            raise RuntimeError(
                "TenableIOClient not configured. "
                "For Tenable.sc, use accept_risk with host_value=<IP/CIDR> instead."
            )

        log.info(
            "exception.create_exclusion",
            ip_or_cidr=ip_or_cidr,
            name=name,
        )

        result = self._io.create_exclusion(
            name=name,
            members=ip_or_cidr,
            description=reason,
        )

        log.info(
            "exception.exclusion_created",
            exclusion_id=result.get("id"),
            name=name,
            ip=ip_or_cidr,
        )
        return result
