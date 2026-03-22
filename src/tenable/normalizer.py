"""
Unified finding schema normalizer.

Takes raw vulnerability dicts from either Tenable.io (export endpoint)
or Tenable.sc (/rest/analysis) and returns a common NormalizedFinding
dataclass for downstream processing.

Usage:
    from src.tenable.normalizer import normalize_findings, NormalizedFinding

    findings = normalize_findings(raw_list, source="tenable_io")
    findings = normalize_findings(raw_list, source="tenable_sc")
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
import structlog

log = structlog.get_logger()

# Severity string → integer mapping (used by both sources)
_SEVERITY_STR_TO_INT: dict[str, int] = {
    "critical": 4,
    "high":     3,
    "medium":   2,
    "low":      1,
    "info":     0,
    "none":     0,
}

# Tenable.sc numeric severity ID → name
_SC_SEVERITY_ID_TO_STR: dict[str, str] = {
    "4": "critical",
    "3": "high",
    "2": "medium",
    "1": "low",
    "0": "info",
}


def _parse_epoch(value: Any) -> datetime | None:
    """Convert an epoch integer or string to a UTC-aware datetime."""
    if value is None:
        return None
    try:
        ts = int(value)
        if ts <= 0:
            return None
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    except (ValueError, TypeError, OSError):
        return None


def _parse_iso(value: Any) -> datetime | None:
    """Parse an ISO-8601 datetime string to a UTC-aware datetime."""
    if not value:
        return None
    try:
        # Handle both "Z" suffix and "+00:00"
        s = str(value).replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError):
        return None


def _safe_float(value: Any) -> float | None:
    """Convert a value to float, returning None on failure."""
    if value is None or value == "":
        return None
    try:
        f = float(value)
        return f if f > 0 else None
    except (ValueError, TypeError):
        return None


def _safe_int(value: Any) -> int | None:
    """Convert a value to int, returning None on failure."""
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None


# ─────────────────────────────────────────────────────────────────────────────
# Unified dataclass
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class NormalizedFinding:
    # ── Identity ──────────────────────────────────────────────────────────────
    source: str           # "tenable_io" | "tenable_sc"
    plugin_id: int
    plugin_name: str
    plugin_family: str
    cve_list: list[str]

    # ── Asset ─────────────────────────────────────────────────────────────────
    asset_id: str         # Tenable.io UUID or SC asset uniqueness key
    asset_name: str       # hostname or netbios name
    ip_address: str
    fqdn: str
    os: str

    # ── Severity & Risk ───────────────────────────────────────────────────────
    severity: str         # critical/high/medium/low/info
    severity_int: int     # 4/3/2/1/0
    vpr_score: float | None
    cvss3_score: float | None
    cvss3_vector: str | None

    # ── State ─────────────────────────────────────────────────────────────────
    state: str            # open/reopened/fixed/new
    first_found: datetime | None
    last_found: datetime | None
    indexed_at: int | None   # Tenable.io incremental sync cursor; None for SC

    # ── Plugin details ────────────────────────────────────────────────────────
    description: str
    solution: str
    synopsis: str

    # ── Raw payload ───────────────────────────────────────────────────────────
    raw: dict = field(repr=False)

    # ── Convenience properties ────────────────────────────────────────────────

    @property
    def unique_key(self) -> str:
        """Stable dedup key: plugin_id + asset identifier."""
        return f"{self.plugin_id}_{self.asset_id}"

    def to_dict(self) -> dict:
        """Return a JSON-safe dict (excludes raw)."""
        return {
            "source":       self.source,
            "plugin_id":    self.plugin_id,
            "plugin_name":  self.plugin_name,
            "plugin_family": self.plugin_family,
            "cve_list":     self.cve_list,
            "asset_id":     self.asset_id,
            "asset_name":   self.asset_name,
            "ip_address":   self.ip_address,
            "fqdn":         self.fqdn,
            "os":           self.os,
            "severity":     self.severity,
            "severity_int": self.severity_int,
            "vpr_score":    self.vpr_score,
            "cvss3_score":  self.cvss3_score,
            "cvss3_vector": self.cvss3_vector,
            "state":        self.state,
            "first_found":  self.first_found.isoformat() if self.first_found else None,
            "last_found":   self.last_found.isoformat() if self.last_found else None,
            "indexed_at":   self.indexed_at,
            "description":  self.description,
            "solution":     self.solution,
            "synopsis":     self.synopsis,
        }


# ─────────────────────────────────────────────────────────────────────────────
# Tenable.io normalizer
# ─────────────────────────────────────────────────────────────────────────────

def normalize_io_finding(raw: dict) -> NormalizedFinding:
    """
    Map a Tenable.io bulk export vulnerability dict to NormalizedFinding.

    Expected fields (from /vulns/export chunks):
      plugin.id, plugin.name, plugin.family.name, plugin.cve,
      asset.uuid, asset.hostname, asset.ipv4, asset.fqdn,
      asset.operating_system, severity, vpr_score,
      plugin.cvss3_base_score, plugin.cvss3_vector,
      state, first_found, last_found, indexed_at,
      plugin.description, plugin.solution, plugin.synopsis
    """
    plugin = raw.get("plugin", {})
    asset  = raw.get("asset",  {})

    # CVE list — Tenable.io returns a list of strings
    cve_list: list[str] = []
    raw_cves = plugin.get("cve") or []
    if isinstance(raw_cves, list):
        cve_list = [c.strip().upper() for c in raw_cves if c]
    elif isinstance(raw_cves, str) and raw_cves:
        cve_list = [raw_cves.strip().upper()]

    severity_raw = (raw.get("severity") or "info").lower()
    severity_int = _SEVERITY_STR_TO_INT.get(severity_raw, 0)

    # OS — IO returns a list for this field
    os_raw = asset.get("operating_system")
    if isinstance(os_raw, list):
        os_str = ", ".join(os_raw)
    else:
        os_str = str(os_raw) if os_raw else ""

    # Asset identification
    asset_uuid = asset.get("uuid") or ""
    hostname = asset.get("hostname") or asset.get("fqdn") or ""
    ipv4 = asset.get("ipv4") or ""
    if isinstance(ipv4, list):
        ipv4 = ipv4[0] if ipv4 else ""
    fqdn = asset.get("fqdn") or hostname

    return NormalizedFinding(
        source          = "tenable_io",
        plugin_id       = int(plugin.get("id") or 0),
        plugin_name     = plugin.get("name") or "",
        plugin_family   = (plugin.get("family") or {}).get("name") or "",
        cve_list        = cve_list,
        asset_id        = asset_uuid,
        asset_name      = hostname,
        ip_address      = ipv4,
        fqdn            = fqdn,
        os              = os_str,
        severity        = severity_raw,
        severity_int    = severity_int,
        vpr_score       = _safe_float(raw.get("vpr_score")),
        cvss3_score     = _safe_float(plugin.get("cvss3_base_score")),
        cvss3_vector    = plugin.get("cvss3_vector") or None,
        state           = (raw.get("state") or "open").lower(),
        first_found     = _parse_iso(raw.get("first_found")),
        last_found      = _parse_iso(raw.get("last_found")),
        indexed_at      = _safe_int(raw.get("indexed_at")),
        description     = plugin.get("description") or "",
        solution        = plugin.get("solution") or "",
        synopsis        = plugin.get("synopsis") or "",
        raw             = raw,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Tenable.sc normalizer
# ─────────────────────────────────────────────────────────────────────────────

def normalize_sc_finding(raw: dict) -> NormalizedFinding:
    """
    Map a Tenable.sc /rest/analysis (vulndetails) result dict to NormalizedFinding.

    Expected fields:
      pluginID, pluginName, family.name,
      cve (comma-separated string),
      uniqueness, netbiosName, dnsName, ip, operatingSystem,
      severity.name, severity.id,
      vprScore (string),
      cvssV3BaseScore, cvssV3Vector,
      pluginText, solution, synopsis,
      firstSeen, lastSeen (epoch strings)
    """
    # CVE list — SC returns comma-separated string, may be empty
    cve_raw = raw.get("cve") or ""
    if cve_raw:
        cve_list = [c.strip().upper() for c in cve_raw.split(",") if c.strip()]
    else:
        cve_list = []

    # Severity
    severity_obj = raw.get("severity") or {}
    severity_name = (severity_obj.get("name") or "info").lower()
    severity_id   = str(severity_obj.get("id") or "0")
    # SC uses "Info" — map to 0
    severity_int = _SEVERITY_STR_TO_INT.get(severity_name, 0)
    if severity_int == 0 and severity_id in _SC_SEVERITY_ID_TO_STR:
        severity_name = _SC_SEVERITY_ID_TO_STR[severity_id]
        severity_int  = _SEVERITY_STR_TO_INT[severity_name]

    # Asset identification — SC uses "uniqueness" as a composite key
    # (ip + plugin + port + protocol), so we use it as asset_id
    asset_id   = raw.get("uniqueness") or raw.get("ip") or ""
    netbios    = raw.get("netbiosName") or ""
    dns_name   = raw.get("dnsName") or ""
    asset_name = netbios or dns_name or raw.get("ip") or ""
    ip_address = raw.get("ip") or ""
    fqdn       = dns_name or asset_name

    # State — SC doesn't have a dedicated state field; derive from context
    # SC cumulative = open, patched = fixed
    state = "open"

    return NormalizedFinding(
        source          = "tenable_sc",
        plugin_id       = int(raw.get("pluginID") or 0),
        plugin_name     = raw.get("pluginName") or "",
        plugin_family   = (raw.get("family") or {}).get("name") or "",
        cve_list        = cve_list,
        asset_id        = asset_id,
        asset_name      = asset_name,
        ip_address      = ip_address,
        fqdn            = fqdn,
        os              = raw.get("operatingSystem") or "",
        severity        = severity_name,
        severity_int    = severity_int,
        vpr_score       = _safe_float(raw.get("vprScore")),
        cvss3_score     = _safe_float(raw.get("cvssV3BaseScore")),
        cvss3_vector    = raw.get("cvssV3Vector") or None,
        state           = state,
        first_found     = _parse_epoch(raw.get("firstSeen")),
        last_found      = _parse_epoch(raw.get("lastSeen")),
        indexed_at      = None,   # not available in SC
        description     = raw.get("pluginText") or "",
        solution        = raw.get("solution") or "",
        synopsis        = raw.get("synopsis") or "",
        raw             = raw,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Dispatcher
# ─────────────────────────────────────────────────────────────────────────────

def normalize_findings(findings: list[dict], source: str) -> list[NormalizedFinding]:
    """
    Normalize a list of raw vulnerability dicts from either source.

    Args:
        findings: List of raw finding dicts.
        source: "tenable_io" or "tenable_sc"

    Returns:
        List of NormalizedFinding objects. Findings that fail normalization
        are logged and skipped.
    """
    if source not in ("tenable_io", "tenable_sc"):
        raise ValueError(f"Unknown source: {source!r}. Expected 'tenable_io' or 'tenable_sc'.")

    normalizer = normalize_io_finding if source == "tenable_io" else normalize_sc_finding
    results: list[NormalizedFinding] = []

    for idx, raw in enumerate(findings):
        try:
            results.append(normalizer(raw))
        except Exception as exc:
            log.warning(
                "normalizer.skip",
                source=source,
                index=idx,
                error=str(exc),
                plugin_id=raw.get("plugin", {}).get("id") or raw.get("pluginID"),
            )

    log.info(
        "normalizer.done",
        source=source,
        input=len(findings),
        output=len(results),
        skipped=len(findings) - len(results),
    )
    return results
