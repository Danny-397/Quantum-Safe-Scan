"""Quantum Risk Score calculation.

The score is derived purely from real findings — never hardcoded:

    HIGH   finding  -> +15 points
    MEDIUM finding  -> +5 points
    LOW    finding  -> +1 point

The total is the score up to 80. Above that it rises slowly, so that large
codebases can still be told apart: a fixed cap gave 7 and 1,000 HIGH findings
the same 100. Each step from 81 to 100 takes about 30% more points than the last, and
100 needs 15,000 points (1,000 HIGH findings). Bands:

    0-30   Low      — good quantum hygiene (only with no HIGH finding;
                       otherwise Medium: one HIGH finding is already
                       cryptography a quantum computer breaks)
    31-60  Medium   — plan migration
    61-80  High     — prioritize migration
    81-100 Critical — immediate action required
"""

from __future__ import annotations

import math

from .scanner import RISK_HIGH, RISK_LOW, RISK_MEDIUM, Finding

POINTS = {RISK_HIGH: 15, RISK_MEDIUM: 5, RISK_LOW: 1}
MAX_SCORE = 100
LINEAR_UP_TO = 80        # the top of the High band, so no band depends on the curve
MAX_SCORE_POINTS = 15_000


def count_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = {RISK_HIGH: 0, RISK_MEDIUM: 0, RISK_LOW: 0}
    for f in findings:
        if f.risk_level in counts:
            counts[f.risk_level] += 1
    return counts


def calculate_score(findings: list[Finding]) -> int:
    return score_from_points(sum(POINTS.get(f.risk_level, 0) for f in findings))


def score_from_points(points: int) -> int:
    """Turn a points total into the 0-100 score. Mirrored in frontend/app.js."""
    if points <= LINEAR_UP_TO:
        return points
    first = LINEAR_UP_TO + 1
    climb = math.log(points / first) / math.log(MAX_SCORE_POINTS / first)
    return min(MAX_SCORE, first + math.floor((MAX_SCORE - first) * climb + 1e-9))


def risk_band(score: int, high: int = 0) -> str:
    if score <= 30 and not high:
        return "Low"
    if score <= 60:
        return "Medium"
    if score <= 80:
        return "High"
    return "Critical"


def band_message(band: str) -> str:
    return {
        "Low": "Good quantum hygiene.",
        "Medium": "Plan migration.",
        "High": "Prioritize migration.",
        "Critical": "Immediate action required.",
    }.get(band, "")
