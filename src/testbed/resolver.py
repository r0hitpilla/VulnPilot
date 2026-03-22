"""
Testbed Resolver — maps a production asset to its testbed counterpart.

Three resolution strategies (tried in order):
  1. Explicit map in config  TESTBED_HOST_MAP = {"prod-web-01": "tb-web-01", ...}
  2. Asset tag              tenable tag  testbed:peer = <testbed-hostname-or-ip>
  3. Naming convention      prod-* → tb-*  /  p- → t-  (configurable prefix swap)

If no testbed is found, the pipeline skips testbed execution and marks the
finding as needing manual verification before the developer can approve.
"""
import re
from src.config import settings
import structlog

log = structlog.get_logger()


class TestbedResolver:

    def resolve(self, finding: dict) -> str | None:
        """
        Returns the testbed IP/hostname for a production finding,
        or None if no testbed mapping exists.
        """
        hostname = finding.get("asset_hostname", "")
        ip       = finding.get("asset_ip", "")
        tags     = finding.get("asset_tags", {})

        # Strategy 1 — explicit config map  {"prod-web-01": "10.0.2.50"}
        host_map: dict = settings.TESTBED_HOST_MAP
        if hostname in host_map:
            log.info("testbed.resolved_via_config", prod=hostname, testbed=host_map[hostname])
            return host_map[hostname]
        if ip in host_map:
            return host_map[ip]

        # Strategy 2 — Tenable tag  testbed:peer
        if tags.get("testbed:peer"):
            peer = tags["testbed:peer"]
            log.info("testbed.resolved_via_tag", prod=hostname, testbed=peer)
            return peer

        # Strategy 3 — naming convention prefix swap
        swap_from, swap_to = settings.TESTBED_PREFIX_SWAP  # e.g. ("prod-", "tb-")
        if swap_from and hostname.startswith(swap_from):
            testbed = swap_to + hostname[len(swap_from):]
            log.info("testbed.resolved_via_prefix", prod=hostname, testbed=testbed)
            return testbed

        log.warning("testbed.no_mapping_found", hostname=hostname, ip=ip)
        return None
