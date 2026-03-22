"""
Tenable.sc (SecurityCenter) on-premises client.

Authentication:
  - Session token: POST /rest/token with username/password,
    then use X-SecurityCenter header
  - API key: x-apikey header with accesskey=X; secretkey=Y

All endpoints: /rest/<resource>
Pagination: startOffset / endOffset query params (chunks of 1000)
"""
import time
from datetime import datetime, timezone, timedelta
from typing import Any, Generator
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type
import structlog

log = structlog.get_logger()

_CHUNK_SIZE = 1000


class TenableSCAuthError(Exception):
    """Raised when authentication with Tenable.sc fails."""


class TenableSCClient:
    """
    Client for Tenable.sc (SecurityCenter) on-premises installations.

    Supports both session-token auth (username + password) and
    API key auth (access_key + secret_key).
    """

    def __init__(
        self,
        base_url: str,
        username: str | None = None,
        password: str | None = None,
        access_key: str | None = None,
        secret_key: str | None = None,
        verify_ssl: bool = True,
    ) -> None:
        self.base = base_url.rstrip("/")
        self._username = username
        self._password = password
        self._access_key = access_key
        self._secret_key = secret_key
        self._session_token: str | None = None

        # Build the base headers
        if access_key and secret_key:
            auth_headers = {
                "x-apikey": f"accesskey={access_key}; secretkey={secret_key}",
            }
        else:
            # Will add X-SecurityCenter after login
            auth_headers = {}

        self._http = httpx.Client(
            base_url=self.base,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                **auth_headers,
            },
            verify=verify_ssl,
            timeout=60,
        )

        # Perform login if using username/password
        if username and password:
            self._login()

    # ── AUTH ──────────────────────────────────────────────────────────────────

    def _login(self) -> None:
        """
        POST /rest/token to obtain a session token.
        Stores token and adds X-SecurityCenter header to all future requests.
        """
        log.info("tenable_sc.login", base=self.base)
        try:
            r = self._http.post(
                "/rest/token",
                json={"username": self._username, "password": self._password},
            )
            r.raise_for_status()
            data = r.json()
            token = data.get("response", {}).get("token")
            if not token:
                raise TenableSCAuthError(f"No token in login response: {data}")
            self._session_token = token
            self._http.headers["X-SecurityCenter"] = str(token)
            log.info("tenable_sc.login_ok")
        except httpx.HTTPStatusError as exc:
            raise TenableSCAuthError(f"Login failed: {exc.response.status_code} {exc.response.text}") from exc

    def _logout(self) -> None:
        """DELETE /rest/token to invalidate the session."""
        if self._session_token:
            try:
                self._http.delete("/rest/token")
            except Exception:
                pass
            self._session_token = None

    def __enter__(self) -> "TenableSCClient":
        return self

    def __exit__(self, *args: Any) -> None:
        if self._username and self._password:
            self._logout()
        self._http.close()

    # ── INTERNAL HELPERS ──────────────────────────────────────────────────────

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(min=2, max=15),
        retry=retry_if_exception_type(httpx.HTTPStatusError),
    )
    def _get(self, path: str, params: dict | None = None) -> dict:
        r = self._http.get(path, params=params or {})
        r.raise_for_status()
        return r.json()

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(min=2, max=15),
        retry=retry_if_exception_type(httpx.HTTPStatusError),
    )
    def _post(self, path: str, payload: dict) -> dict:
        r = self._http.post(path, json=payload)
        r.raise_for_status()
        return r.json()

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(min=2, max=15),
        retry=retry_if_exception_type(httpx.HTTPStatusError),
    )
    def _patch(self, path: str, payload: dict) -> dict:
        r = self._http.patch(path, json=payload)
        r.raise_for_status()
        return r.json()

    def _response(self, data: dict) -> Any:
        """Extract the 'response' key from a Tenable.sc API envelope."""
        return data.get("response", data)

    # ── VULNERABILITIES (paginated analysis query) ────────────────────────────

    def query_vulnerabilities(
        self,
        severity: list[str] | None = None,
        repositories: list[int] | None = None,
        since_epoch: int | None = None,
        state: str = "cumulative",
        limit: int = 1000,
    ) -> Generator[dict, None, None]:
        """
        Paginated POST /rest/analysis query.

        Args:
            severity: List of severity names to filter, e.g. ["Critical", "High"].
                      Tenable.sc uses "Critical"/"High"/"Medium"/"Low"/"Info".
            repositories: Optional list of repository IDs to scope the query.
            since_epoch: Unix timestamp — return only findings with lastSeen >= this value.
            state: "cumulative" (all open) | "individual" | "patched"
            limit: Page size (max chunk per request, capped at 1000).

        Yields:
            Individual vulnerability dicts from the analysis response.
        """
        filters: list[dict] = []

        if severity:
            # Tenable.sc severity filter uses names like "Critical", "High"
            filters.append({
                "filterName": "severity",
                "operator":   "=",
                "value":      ",".join(s.capitalize() for s in severity),
            })

        if repositories:
            filters.append({
                "filterName": "repository",
                "operator":   "=",
                "value":      [{"id": str(rid)} for rid in repositories],
            })

        if since_epoch:
            filters.append({
                "filterName": "lastSeen",
                "operator":   "=",
                "value":      str(since_epoch),
            })

        start_offset = 0
        page_size = min(limit, _CHUNK_SIZE)
        total_fetched = 0

        log.info("tenable_sc.query_vulns_start", state=state, filters=len(filters))

        while True:
            payload: dict[str, Any] = {
                "type":        "vuln",
                "sourceType":  state,
                "startOffset": start_offset,
                "endOffset":   start_offset + page_size - 1,
                "query": {
                    "tool":    "vulndetails",
                    "filters": filters,
                },
            }

            data = self._post("/rest/analysis", payload)
            response = self._response(data)
            results = response.get("results", [])
            total_records = int(response.get("totalRecords", 0))

            for vuln in results:
                yield vuln
                total_fetched += 1

            log.debug(
                "tenable_sc.query_vulns_page",
                offset=start_offset,
                returned=len(results),
                total=total_records,
            )

            if not results or (start_offset + page_size) >= total_records:
                break

            start_offset += page_size

        log.info("tenable_sc.query_vulns_done", total=total_fetched)

    # ── ASSETS ────────────────────────────────────────────────────────────────

    def get_asset_list(self) -> list[dict]:
        """GET /rest/asset — return all managed assets."""
        log.info("tenable_sc.get_assets")
        data = self._get("/rest/asset", params={"fields": "id,name,type,description,ipList,tags"})
        return self._response(data).get("usable", [])

    # ── REPOSITORIES ──────────────────────────────────────────────────────────

    def get_repositories(self) -> list[dict]:
        """GET /rest/repository — list all scan repositories."""
        log.info("tenable_sc.get_repositories")
        data = self._get("/rest/repository", params={"fields": "id,name,description,type,dataFormat"})
        return self._response(data).get("usable", [])

    # ── ACCEPT RISK RULES ────────────────────────────────────────────────────

    def create_accept_risk_rule(
        self,
        plugin_id: int,
        repo_id: int,
        host_value: str,
        comment: str,
        expires_days: int = 365,
    ) -> dict:
        """
        POST /rest/acceptRiskRule — create an accept-risk exception.

        Args:
            plugin_id: Nessus plugin ID.
            repo_id: Repository ID to scope the rule.
            host_value: IP address, CIDR range, or "all".
            comment: Business justification for acceptance.
            expires_days: Days until the rule expires (default 1 year).

        Returns:
            The created rule object from Tenable.sc.
        """
        expires_epoch = int((datetime.now(timezone.utc) + timedelta(days=expires_days)).timestamp())
        payload = {
            "plugin":       {"id": str(plugin_id)},
            "repository":   {"id": str(repo_id)},
            "hostValue":    host_value,
            "comment":      comment,
            "expires":      str(expires_epoch),
        }
        log.info(
            "tenable_sc.accept_risk_rule",
            plugin_id=plugin_id,
            repo_id=repo_id,
            host_value=host_value,
            expires_days=expires_days,
        )
        data = self._post("/rest/acceptRiskRule", payload)
        return self._response(data)

    # ── RECAST RISK RULES ────────────────────────────────────────────────────

    def create_recast_risk_rule(
        self,
        plugin_id: int,
        repo_id: int,
        host_value: str,
        new_severity: str,
        comment: str,
    ) -> dict:
        """
        POST /rest/recastRiskRule — override the severity of a finding.

        Args:
            plugin_id: Nessus plugin ID.
            repo_id: Repository ID to scope the rule.
            host_value: IP address, CIDR range, or "all".
            new_severity: Target severity — "critical"/"high"/"medium"/"low"/"info".
            comment: Reason for recasting.

        Returns:
            The created recast rule object.
        """
        severity_map = {
            "critical": "4",
            "high":     "3",
            "medium":   "2",
            "low":      "1",
            "info":     "0",
        }
        new_sev_id = severity_map.get(new_severity.lower(), "2")
        payload = {
            "plugin":       {"id": str(plugin_id)},
            "repository":   {"id": str(repo_id)},
            "hostValue":    host_value,
            "newSeverity":  {"id": new_sev_id},
            "comment":      comment,
        }
        log.info(
            "tenable_sc.recast_risk_rule",
            plugin_id=plugin_id,
            repo_id=repo_id,
            new_severity=new_severity,
        )
        data = self._post("/rest/recastRiskRule", payload)
        return self._response(data)

    # ── NATIVE TICKETS ────────────────────────────────────────────────────────

    def create_ticket(
        self,
        name: str,
        description: str,
        assignee_id: int,
        plugin_id: int | None = None,
    ) -> dict:
        """
        POST /rest/ticket — create a native Tenable.sc ticket.

        Args:
            name: Ticket name/title.
            description: Full description / remediation notes.
            assignee_id: Tenable.sc user ID to assign the ticket to.
            plugin_id: Optional Nessus plugin ID to link the ticket.

        Returns:
            The created ticket object.
        """
        payload: dict[str, Any] = {
            "name":        name,
            "description": description,
            "assignee":    {"id": str(assignee_id)},
            "status":      "Assigned",
        }
        if plugin_id:
            payload["queries"] = [{"tool": "vulndetails", "filters": [
                {"filterName": "pluginID", "operator": "=", "value": str(plugin_id)}
            ]}]

        log.info("tenable_sc.create_ticket", name=name, assignee=assignee_id)
        data = self._post("/rest/ticket", payload)
        return self._response(data)

    def update_ticket(
        self,
        ticket_id: int,
        status: str,
        comment: str | None = None,
    ) -> dict:
        """
        PATCH /rest/ticket/{id} — update ticket status.

        Args:
            ticket_id: Tenable.sc ticket ID.
            status: "Assigned" | "Resolved" | "Closed"
            comment: Optional note to attach.

        Returns:
            The updated ticket object.
        """
        payload: dict[str, Any] = {"status": status}
        if comment:
            payload["notes"] = comment

        log.info("tenable_sc.update_ticket", ticket_id=ticket_id, status=status)
        data = self._patch(f"/rest/ticket/{ticket_id}", payload)
        return self._response(data)

    # ── ALERTS ────────────────────────────────────────────────────────────────

    def list_alerts(self) -> list[dict]:
        """
        GET /rest/alert — list all configured alerts.
        Tenable.sc alerts are the closest equivalent to webhooks —
        they fire on defined conditions (new critical vuln, scan completion, etc.).
        """
        log.info("tenable_sc.list_alerts")
        data = self._get("/rest/alert")
        return self._response(data).get("usable", [])

    def create_alert(
        self,
        name: str,
        condition: dict,
        actions: list[dict],
        schedule: dict | None = None,
    ) -> dict:
        """
        POST /rest/alert — create a new alert.

        Args:
            name: Alert name.
            condition: Alert trigger condition dict.
            actions: List of action dicts (email, syslog, report, etc.).
            schedule: Optional schedule dict. Defaults to "on trigger".
        """
        payload: dict[str, Any] = {
            "name":      name,
            "condition": condition,
            "actions":   actions,
        }
        if schedule:
            payload["schedule"] = schedule

        log.info("tenable_sc.create_alert", name=name)
        data = self._post("/rest/alert", payload)
        return self._response(data)

    # ── SCAN LAUNCH / STOP ────────────────────────────────────────────────────

    def launch_scan(self, scan_id: int) -> dict:
        """
        POST /rest/scan/{id}/launch — start an active scan.

        Returns:
            Scan result object with scanResult.id for status polling.
        """
        log.info("tenable_sc.launch_scan", scan_id=scan_id)
        data = self._post(f"/rest/scan/{scan_id}/launch", {})
        return self._response(data)

    def stop_scan(self, scan_result_id: int) -> dict:
        """POST /rest/scanResult/{id}/stop — stop a running scan."""
        log.info("tenable_sc.stop_scan", scan_result_id=scan_result_id)
        data = self._post(f"/rest/scanResult/{scan_result_id}/stop", {})
        return self._response(data)

    def get_scan_result(self, scan_result_id: int) -> dict:
        """
        GET /rest/scanResult/{id} — get the status and metadata of a completed
        or in-progress scan result.
        """
        log.debug("tenable_sc.get_scan_result", scan_result_id=scan_result_id)
        data = self._get(
            f"/rest/scanResult/{scan_result_id}",
            params={"fields": "id,name,status,startTime,finishTime,scanDuration,importStatus,owner,repository"},
        )
        return self._response(data)

    def wait_for_scan(self, scan_result_id: int, timeout_seconds: int = 3600, poll_interval: int = 30) -> dict:
        """
        Poll GET /rest/scanResult/{id} until status is 'Completed' or times out.

        Returns:
            Final scan result dict.

        Raises:
            TimeoutError: If the scan does not complete within timeout_seconds.
            RuntimeError: If the scan ends in an error state.
        """
        deadline = time.time() + timeout_seconds
        terminal_states = {"Completed", "Error", "Stopped", "Interrupted"}

        while time.time() < deadline:
            result = self.get_scan_result(scan_result_id)
            status = result.get("status", "")
            log.debug("tenable_sc.scan_poll", scan_result_id=scan_result_id, status=status)

            if status in terminal_states:
                if status != "Completed":
                    raise RuntimeError(f"Scan {scan_result_id} ended with status: {status}")
                return result

            time.sleep(poll_interval)

        raise TimeoutError(
            f"Scan result {scan_result_id} did not complete within {timeout_seconds}s"
        )

    # ── SCAN ZONES ────────────────────────────────────────────────────────────

    def get_scan_zones(self) -> list[dict]:
        """GET /rest/zone — list all configured scan zones."""
        data = self._get("/rest/zone", params={"fields": "id,name,description,ipList,activeScanners"})
        return self._response(data).get("usable", [])

    # ── PLUGIN FEED INFO ─────────────────────────────────────────────────────

    def get_feed_info(self) -> dict:
        """GET /rest/feed — plugin feed and SC version information."""
        data = self._get("/rest/feed")
        return self._response(data)
