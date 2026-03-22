"""
Tenable.io client — fetches vulnerability findings and asset details.
Docs: https://developer.tenable.com/reference
"""
import httpx
from typing import Any
from tenacity import retry, stop_after_attempt, wait_exponential
from src.config import settings
import structlog

log = structlog.get_logger()

HEADERS = {
    "X-ApiKeys": f"accessKey={settings.TENABLE_ACCESS_KEY}; secretKey={settings.TENABLE_SECRET_KEY}",
    "Content-Type": "application/json",
    "Accept": "application/json",
}


class TenableClient:
    def __init__(self):
        self.base = settings.TENABLE_URL
        self.client = httpx.Client(headers=HEADERS, timeout=30)

    # ── VULNERABILITIES ───────────────────────────────────────────────────────

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    def get_vulnerabilities(
        self,
        severity: list[str] | None = None,
        last_found_days: int = 1,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        """
        Pull vulnerability workbench findings.
        severity: ["critical","high","medium","low"]  — None = all
        last_found_days: only findings discovered in the last N days
        """
        filters = []
        if severity:
            for s in severity:
                filters.append({"quality": "eq", "filter": "severity", "value": s})

        payload = {
            "filters": filters,
            "last_found": last_found_days * 86400,  # seconds
        }
        r = self.client.post(
            f"{self.base}/workbenches/vulnerabilities",
            json={"filters": payload["filters"]},
            params={"limit": limit, "offset": offset, "age": last_found_days * 86400},
        )
        r.raise_for_status()
        return r.json()

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(min=2, max=10))
    def get_vulnerability_detail(self, asset_id: str, plugin_id: int) -> dict[str, Any]:
        """Full plugin output for a specific asset+plugin combination."""
        r = self.client.get(
            f"{self.base}/workbenches/assets/{asset_id}/vulnerabilities/{plugin_id}/outputs"
        )
        r.raise_for_status()
        return r.json()

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(min=2, max=10))
    def get_plugin_info(self, plugin_id: int) -> dict[str, Any]:
        """Plugin metadata — description, solution, CVE list, CVSS."""
        r = self.client.get(f"{self.base}/plugins/plugin/{plugin_id}")
        r.raise_for_status()
        return r.json()

    # ── ASSETS ────────────────────────────────────────────────────────────────

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(min=2, max=10))
    def get_asset(self, asset_id: str) -> dict[str, Any]:
        """Full asset details — hostname, IP, OS, tags, cloud metadata."""
        r = self.client.get(f"{self.base}/workbenches/assets/{asset_id}/info")
        r.raise_for_status()
        return r.json()

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(min=2, max=10))
    def get_assets(self, limit: int = 200) -> dict[str, Any]:
        r = self.client.get(f"{self.base}/assets", params={"limit": limit})
        r.raise_for_status()
        return r.json()

    # ── HELPERS ───────────────────────────────────────────────────────────────

    def normalize_finding(self, finding: dict, asset: dict, plugin: dict) -> dict:
        """
        Flatten Tenable's nested response into a clean dict used across
        the pipeline.
        """
        attr = plugin.get("attributes", {})
        cves = [
            ref["value"]
            for ref in attr.get("see_also", [])
            if ref.get("value", "").startswith("CVE-")
        ]
        # Tenable also surfaces CVEs directly
        cves += [c.get("id") for c in attr.get("cve", []) if c.get("id")]
        cves = list(set(cves))

        asset_info = asset.get("info", asset)
        tags = {t["key"]: t["value"] for t in asset_info.get("tags", [])}

        return {
            "plugin_id":      finding.get("plugin_id") or plugin.get("id"),
            "plugin_name":    attr.get("plugin_name") or finding.get("plugin_name", ""),
            "cve_ids":        cves,
            "cvss_score":     float(attr.get("cvss_base_score", 0) or 0),
            "severity":       finding.get("severity", {}).get("name", "").lower(),
            "asset_id":       asset_info.get("id", ""),
            "asset_hostname": asset_info.get("hostname") or asset_info.get("fqdn") or "",
            "asset_ip":       (asset_info.get("ipv4s") or [""])[0],
            "asset_os":       asset_info.get("operating_system") or "",
            "asset_tags":     tags,
            "description":    attr.get("description", ""),
            "solution":       attr.get("solution", ""),
            "plugin_output":  finding.get("plugin_output", ""),
        }
