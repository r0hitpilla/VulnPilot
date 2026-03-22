"""
Risk-ranked remediation prioritizer.

Scores each NormalizedFinding using a weighted formula combining VPR,
CVSS3, finding age, and state. Produces PrioritizedFinding objects
grouped into P1/P2/P3/P4 buckets for efficient triage.

Scoring formula:
    priority_score = (vpr * 4.0) + (cvss3 * 2.0) + age_bonus + state_bonus

age_bonus:
    first_found > 180 days ago → +15
    first_found > 90 days ago  → +10
    first_found > 30 days ago  → +5
    otherwise                  → 0

state_bonus:
    "reopened" → +8
    "new"      → +3
    "open"     → 0

Buckets:
    P1: score >= 35
    P2: score >= 25
    P3: score >= 15
    P4: score <  15
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Sequence

import structlog

from src.tenable.normalizer import NormalizedFinding

log = structlog.get_logger()

# ── Constants ─────────────────────────────────────────────────────────────────

_VPR_WEIGHT   = 4.0
_CVSS3_WEIGHT = 2.0

_AGE_30_BONUS  =  5.0
_AGE_90_BONUS  = 10.0
_AGE_180_BONUS = 15.0

_STATE_BONUS: dict[str, float] = {
    "reopened": 8.0,
    "new":      3.0,
    "open":     0.0,
    "fixed":    0.0,
}

_BUCKET_THRESHOLDS: list[tuple[float, str]] = [
    (35.0, "P1"),
    (25.0, "P2"),
    (15.0, "P3"),
]


# ── Dataclass ─────────────────────────────────────────────────────────────────

@dataclass
class PrioritizedFinding:
    """A NormalizedFinding decorated with a numeric priority score and bucket."""

    finding:        NormalizedFinding
    priority_score: float
    bucket:         str    # "P1" | "P2" | "P3" | "P4"

    @property
    def asset_id(self) -> str:
        return self.finding.asset_id

    @property
    def plugin_id(self) -> int:
        return self.finding.plugin_id

    @property
    def severity(self) -> str:
        return self.finding.severity

    def __repr__(self) -> str:
        return (
            f"<PrioritizedFinding {self.bucket} score={self.priority_score:.1f} "
            f"plugin={self.finding.plugin_id} asset={self.finding.asset_id!r}>"
        )


# ── Scoring helpers ───────────────────────────────────────────────────────────

def _age_bonus(first_found: datetime | None) -> float:
    """Return age-based bonus based on days since first_found."""
    if first_found is None:
        return 0.0
    now = datetime.now(timezone.utc)
    # Make first_found timezone-aware if it isn't
    if first_found.tzinfo is None:
        first_found = first_found.replace(tzinfo=timezone.utc)
    days_old = (now - first_found).days
    if days_old > 180:
        return _AGE_180_BONUS
    if days_old > 90:
        return _AGE_90_BONUS
    if days_old > 30:
        return _AGE_30_BONUS
    return 0.0


def _state_bonus(state: str) -> float:
    """Return state-based bonus."""
    return _STATE_BONUS.get(state.lower(), 0.0)


def _assign_bucket(score: float) -> str:
    """Map a numeric score to a P1/P2/P3/P4 bucket."""
    for threshold, bucket in _BUCKET_THRESHOLDS:
        if score >= threshold:
            return bucket
    return "P4"


def _score_finding(finding: NormalizedFinding) -> float:
    """Compute the priority score for a single finding."""
    vpr   = finding.vpr_score   if finding.vpr_score   is not None else 0.0
    cvss3 = finding.cvss3_score if finding.cvss3_score is not None else 0.0

    # Fallback: if no VPR/CVSS3, derive from severity_int (0-4 → scale to 0-10)
    if vpr == 0.0 and cvss3 == 0.0:
        cvss3 = finding.severity_int * 2.5   # crude proxy

    return (
        vpr   * _VPR_WEIGHT
        + cvss3 * _CVSS3_WEIGHT
        + _age_bonus(finding.first_found)
        + _state_bonus(finding.state)
    )


# ── Public API ────────────────────────────────────────────────────────────────

def prioritize(findings: Sequence[NormalizedFinding]) -> list[PrioritizedFinding]:
    """
    Score and sort findings from highest to lowest priority.

    Args:
        findings: Any sequence of NormalizedFinding objects.

    Returns:
        List of PrioritizedFinding, sorted descending by priority_score.
    """
    results: list[PrioritizedFinding] = []

    for f in findings:
        score = _score_finding(f)
        bucket = _assign_bucket(score)
        results.append(PrioritizedFinding(finding=f, priority_score=score, bucket=bucket))

    results.sort(key=lambda pf: pf.priority_score, reverse=True)

    bucket_counts: dict[str, int] = {}
    for pf in results:
        bucket_counts[pf.bucket] = bucket_counts.get(pf.bucket, 0) + 1

    log.info(
        "prioritizer.done",
        total=len(results),
        buckets=bucket_counts,
    )
    return results


def batch_by_asset(
    prioritized: list[PrioritizedFinding],
) -> dict[str, list[PrioritizedFinding]]:
    """
    Group prioritized findings by asset_id.

    This allows the remediation engine to batch-apply multiple fixes to
    the same host in a single SSH or Ansible connection, reducing overhead
    and avoiding conflicting package manager locks.

    Returns:
        Dict mapping asset_id → sorted list of PrioritizedFinding (desc score).
    """
    batches: dict[str, list[PrioritizedFinding]] = {}
    for pf in prioritized:
        batches.setdefault(pf.asset_id, []).append(pf)

    # Each batch is already in priority order (input is pre-sorted)
    log.debug("prioritizer.batch_by_asset", asset_count=len(batches))
    return batches


def filter_actionable(
    prioritized: list[PrioritizedFinding],
    max_per_run: int = 50,
) -> list[PrioritizedFinding]:
    """
    Return the top N actionable findings, skipping INFO-severity items.

    INFO findings (severity_int == 0) are never auto-remediated because
    they represent informational observations, not security defects.

    Args:
        prioritized: Pre-sorted list of PrioritizedFinding.
        max_per_run: Maximum number of findings to return.

    Returns:
        Filtered and capped list, still in descending priority order.
    """
    actionable = [
        pf for pf in prioritized
        if pf.finding.severity_int > 0
    ]
    result = actionable[:max_per_run]

    log.info(
        "prioritizer.filter_actionable",
        input=len(prioritized),
        after_info_filter=len(actionable),
        returned=len(result),
        max_per_run=max_per_run,
    )
    return result
