"""Tests for risk scoring and recommendations."""

import pytest

from quantumsafe.recommender import recommend
from quantumsafe.scanner import RISK_HIGH, RISK_LOW, RISK_MEDIUM, Finding
from quantumsafe.scorer import (
    calculate_score,
    count_by_severity,
    risk_band,
    score_from_points,
)


def _f(level, family="rsa"):
    return Finding("f.py", 1, "X", level, "why", family)


def test_score_formula():
    findings = [_f(RISK_HIGH), _f(RISK_MEDIUM), _f(RISK_LOW)]  # 15 + 5 + 1
    assert calculate_score(findings) == 21


@pytest.mark.parametrize("points,score", [
    (80, 80), (81, 81), (105, 81), (1_335, 91), (7_500, 97), (14_999, 99), (15_000, 100), (10**9, 100),
])
def test_score_rises_slowly_above_80(points, score):
    assert score_from_points(points) == score


def test_score_never_falls_as_points_grow():
    scores = [score_from_points(p) for p in range(0, 16_000)]
    assert scores == sorted(scores)


def test_large_codebases_get_different_scores():
    assert calculate_score([_f(RISK_HIGH)] * 20) < calculate_score([_f(RISK_HIGH)] * 200) < 100


def test_dashboard_demo_uses_the_same_curve():
    """frontend/app.js repeats the formula, so the landing page must agree."""
    import re
    import shutil
    import subprocess
    from pathlib import Path

    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    js = (Path(__file__).parent.parent / "frontend" / "app.js").read_text(encoding="utf-8")
    func = re.search(r"  function scoreFromPoints\(points\) \{.*?\n  \}", js, re.S).group(0)
    points = [0, 15, 80, 81, 105, 106, 1_335, 7_500, 14_999, 15_000, 20_000]
    out = subprocess.run([node, "-e", f"{func}; console.log({points}.map(scoreFromPoints).join())"],
                         capture_output=True, text=True, check=True).stdout
    assert [int(x) for x in out.split(",")] == [score_from_points(p) for p in points]


def test_empty_score_is_zero():
    assert calculate_score([]) == 0


@pytest.mark.parametrize("score,band", [
    (0, "Low"), (30, "Low"), (31, "Medium"), (60, "Medium"),
    (61, "High"), (80, "High"), (81, "Critical"), (100, "Critical"),
])
def test_risk_band_boundaries(score, band):
    assert risk_band(score) == band


def test_count_by_severity():
    findings = [_f(RISK_HIGH), _f(RISK_HIGH), _f(RISK_MEDIUM), _f(RISK_LOW)]
    counts = count_by_severity(findings)
    assert counts == {RISK_HIGH: 2, RISK_MEDIUM: 1, RISK_LOW: 1}


def test_recommend_known_family():
    rec = recommend("rsa")
    assert "Kyber" in rec.replacement or "ML-KEM" in rec.replacement
    assert "FIPS 203" in rec.nist_reference


def test_recommend_unknown_family_falls_back():
    rec = recommend("does-not-exist")
    assert rec.replacement and rec.nist_reference


def test_a_high_finding_is_never_low():
    assert risk_band(15, high=1) == "Medium"
    assert risk_band(30, high=2) == "Medium"
    assert risk_band(30, high=0) == "Low"


def test_report_with_two_high_findings_is_medium_not_good_hygiene():
    from quantumsafe.reporter import build_report

    report = build_report([_f(RISK_HIGH), _f(RISK_HIGH)], "t")
    assert report["risk_score"] == 30
    assert report["risk_band"] == "Medium"
    assert "hygiene" not in report["risk_message"].lower()
