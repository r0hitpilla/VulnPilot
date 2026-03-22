"""
Incremental export state manager.

Wraps TenableIOClient and TenableSCClient with cursor-based incremental
sync so each run only fetches findings that are new or changed since the
previous run.  Cursors are persisted in the sync_states database table.

Usage:
    exporter = IncrementalExporter(
        io_client=io,
        sc_client=sc,
        db_session=db,
    )

    # Stream new/changed IO vulns since last run
    for finding in exporter.export_vulns_io(severity=["critical", "high"]):
        process(finding)

    # Stream SC vulns since last run
    for finding in exporter.export_vulns_sc(severity=["Critical", "High"]):
        process(finding)
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Generator

import structlog
from sqlalchemy.orm import Session

from src.models.sync_state import SyncState
from src.tenable.normalizer import NormalizedFinding, normalize_io_finding, normalize_sc_finding

log = structlog.get_logger()


class IncrementalExporter:
    """
    Coordinates incremental vulnerability and asset exports from Tenable.io
    and/or Tenable.sc, persisting sync cursors between runs.
    """

    def __init__(
        self,
        io_client=None,   # TenableIOClient | None
        sc_client=None,   # TenableSCClient | None
        db_session: Session | None = None,
    ) -> None:
        self._io = io_client
        self._sc = sc_client
        self._db = db_session

    # ── TENABLE.IO VULNERABILITIES ────────────────────────────────────────────

    def export_vulns_io(
        self,
        severity: list[str] | None = None,
        state: list[str] | None = None,
        tag_filters: dict | None = None,
    ) -> Generator[NormalizedFinding, None, None]:
        """
        Yield NormalizedFinding objects from Tenable.io, using the stored
        indexed_at cursor to fetch only new/changed findings since the last run.

        Args:
            severity: Severity list passed to the export filter.
            state: State list passed to the export filter (e.g. ["open", "reopened"]).
            tag_filters: Tag filters dict passed to the export filter.

        Yields:
            NormalizedFinding for each raw finding from the export.
        """
        if not self._io:
            raise RuntimeError("No TenableIOClient configured for IncrementalExporter.")

        cursor = self._get_cursor("tenable_io", "vulns")
        log.info("exporter.io_vulns_start", cursor=cursor, severity=severity)

        count = 0
        max_indexed_at = cursor or 0

        for raw in self._io.export_vulnerabilities(
            severity=severity,
            state=state,
            indexed_at=cursor,
            tag_filters=tag_filters,
        ):
            try:
                finding = normalize_io_finding(raw)
            except Exception as exc:
                log.warning("exporter.io_normalize_error", error=str(exc))
                continue

            # Track the highest indexed_at seen — use as next cursor
            if finding.indexed_at and finding.indexed_at > max_indexed_at:
                max_indexed_at = finding.indexed_at

            count += 1
            yield finding

        # Persist cursor even if 0 findings (records that a run happened)
        new_cursor = max_indexed_at if max_indexed_at > 0 else cursor
        self._save_cursor("tenable_io", "vulns", new_cursor, count)
        log.info("exporter.io_vulns_done", count=count, new_cursor=new_cursor)

    # ── TENABLE.SC VULNERABILITIES ────────────────────────────────────────────

    def export_vulns_sc(
        self,
        severity: list[str] | None = None,
        repositories: list[int] | None = None,
        state: str = "cumulative",
    ) -> Generator[NormalizedFinding, None, None]:
        """
        Yield NormalizedFinding objects from Tenable.sc, using the stored
        since_epoch cursor to filter findings by lastSeen.

        Args:
            severity: Severity list for the SC analysis filter.
            repositories: Optional repository IDs to scope the query.
            state: SC source type — "cumulative" | "individual" | "patched".

        Yields:
            NormalizedFinding for each raw finding returned by the analysis API.
        """
        if not self._sc:
            raise RuntimeError("No TenableSCClient configured for IncrementalExporter.")

        cursor = self._get_cursor("tenable_sc", "vulns")
        log.info("exporter.sc_vulns_start", cursor=cursor, severity=severity)

        count = 0
        # SC doesn't have a per-finding indexed_at, so we use the run timestamp
        # as the next cursor after a successful run
        run_start = int(time.time())

        for raw in self._sc.query_vulnerabilities(
            severity=severity,
            repositories=repositories,
            since_epoch=cursor,
            state=state,
        ):
            try:
                finding = normalize_sc_finding(raw)
            except Exception as exc:
                log.warning("exporter.sc_normalize_error", error=str(exc))
                continue

            count += 1
            yield finding

        self._save_cursor("tenable_sc", "vulns", run_start, count)
        log.info("exporter.sc_vulns_done", count=count, new_cursor=run_start)

    # ── TENABLE.IO ASSETS ─────────────────────────────────────────────────────

    def export_assets_io(self) -> Generator[dict, None, None]:
        """
        Yield raw asset dicts from Tenable.io export.
        Uses the last_cursor as a 'since' filter if available.

        Yields:
            Raw asset dicts as returned by the Tenable.io asset export.
        """
        if not self._io:
            raise RuntimeError("No TenableIOClient configured for IncrementalExporter.")

        cursor = self._get_cursor("tenable_io", "assets")
        log.info("exporter.io_assets_start", cursor=cursor)

        count = 0
        run_start = int(time.time())

        for asset in self._io.export_assets(since=cursor):
            count += 1
            yield asset

        self._save_cursor("tenable_io", "assets", run_start, count)
        log.info("exporter.io_assets_done", count=count)

    # ── CURSOR MANAGEMENT ────────────────────────────────────────────────────

    def _get_cursor(self, source: str, export_type: str) -> int | None:
        """
        Read the last_cursor for a (source, export_type) pair from the database.

        Returns:
            The stored cursor value, or None if no prior run exists.
        """
        if not self._db:
            return None

        record = (
            self._db.query(SyncState)
            .filter(
                SyncState.source == source,
                SyncState.export_type == export_type,
            )
            .first()
        )
        return record.last_cursor if record else None

    def _save_cursor(
        self,
        source: str,
        export_type: str,
        cursor: int | None,
        count: int,
    ) -> None:
        """
        Upsert the sync cursor for a (source, export_type) pair.

        Args:
            source: "tenable_io" | "tenable_sc"
            export_type: "vulns" | "assets" | "compliance"
            cursor: New cursor value to persist.
            count: Number of findings exported in this run.
        """
        if not self._db:
            log.debug("exporter.no_db_skip_cursor", source=source, export_type=export_type)
            return

        record = (
            self._db.query(SyncState)
            .filter(
                SyncState.source == source,
                SyncState.export_type == export_type,
            )
            .first()
        )

        if not record:
            record = SyncState(source=source, export_type=export_type)
            self._db.add(record)

        record.last_cursor        = cursor
        record.last_run_at        = datetime.now(timezone.utc)
        record.findings_exported  = (record.findings_exported or 0) + count

        try:
            self._db.commit()
            log.debug(
                "exporter.cursor_saved",
                source=source,
                export_type=export_type,
                cursor=cursor,
                cumulative=record.findings_exported,
            )
        except Exception as exc:
            self._db.rollback()
            log.error("exporter.cursor_save_failed", error=str(exc))
