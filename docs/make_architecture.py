"""Render the QuantumSafe architecture diagram to docs/architecture.png and .svg.

Pure matplotlib, in the colours of the site (frontend/style.css). The README
embeds the PNG.

Usage:  python docs/make_architecture.py
"""

from __future__ import annotations

import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

plt.rcParams["font.family"] = ["Segoe UI", "DejaVu Sans"]
plt.rcParams["svg.hashsalt"] = "quantumsafe"    # same input, same file

BG = "#0d1117"
PANEL = "#10151d"
BOX = "#161b22"
STROKE = "#2b3442"
ACCENT = "#5b73e8"
HEAD = "#8ea0f2"
TXT = "#e6edf3"
SUB = "#9aa6b5"
EDGE = "#6b7787"

HERE = os.path.dirname(os.path.abspath(__file__))


def box(ax, x, y, w, h, title, sub="", *, accent=False):
    ax.add_patch(FancyBboxPatch(
        (x, y), w, h, boxstyle="round,pad=0,rounding_size=0.14",
        linewidth=1.5 if accent else 1.1,
        edgecolor=ACCENT if accent else STROKE, facecolor=BOX, zorder=2))
    ax.text(x + 0.25, y + h / 2 + 0.05, title, color=TXT, fontsize=11.5,
            fontweight="bold", zorder=3, va="bottom")
    ax.text(x + 0.25, y + h / 2 - 0.08, sub, color=SUB, fontsize=9, zorder=3, va="top")


def panel(ax, x, y, w, h, title):
    ax.add_patch(FancyBboxPatch(
        (x, y), w, h, boxstyle="round,pad=0,rounding_size=0.2",
        linewidth=1.1, edgecolor=STROKE, facecolor=PANEL, zorder=0))
    ax.text(x + 0.4, y + h - 0.35, title, color=HEAD, fontsize=10.5,
            fontweight="bold", zorder=3, va="top")


def arrow(ax, p1, p2, color=EDGE):
    ax.add_patch(FancyArrowPatch(p1, p2, arrowstyle="-|>", mutation_scale=13,
                                 lw=1.5, color=color, zorder=1, shrinkA=0, shrinkB=0))


def main() -> None:
    fig, ax = plt.subplots(figsize=(13, 7.6))
    fig.subplots_adjust(0, 0, 1, 1)
    fig.patch.set_facecolor(BG)
    ax.set_xlim(0, 26)
    ax.set_ylim(0, 15.2)
    ax.axis("off")

    ax.text(0.6, 14.2, "QuantumSafe architecture", color=TXT, fontsize=20, fontweight="bold")
    ax.text(0.6, 13.55, "One detection engine behind the CLI, the API and the dashboard",
            color=SUB, fontsize=11)

    # How a scan starts
    panel(ax, 0.6, 7.0, 5.8, 5.9, "Entry points")
    box(ax, 1.0, 10.5, 5.0, 1.4, "CLI", "pip install quantumsafe-scan")
    box(ax, 1.0, 8.9, 5.0, 1.4, "Web dashboard", "static site, vanilla JS")
    box(ax, 1.0, 7.3, 5.0, 1.4, "REST API", "Flask, JWT, API keys")
    arrow(ax, (3.5, 8.9), (3.5, 8.7))

    # The engine
    panel(ax, 7.6, 7.0, 10.8, 5.9, "Shared detection engine (cli/)")
    box(ax, 8.0, 10.1, 4.6, 1.6, "scanner", "AST + regex, 11 languages", accent=True)
    box(ax, 13.4, 10.1, 4.6, 1.6, "scorer", "0\u2013100 risk and band", accent=True)
    box(ax, 13.4, 7.5, 4.6, 1.6, "recommender", "NIST / FIPS mapping", accent=True)
    box(ax, 8.0, 7.5, 4.6, 1.6, "reporter", "findings, fixes, export", accent=True)
    arrow(ax, (12.6, 10.9), (13.4, 10.9), HEAD)
    arrow(ax, (15.7, 10.1), (15.7, 9.1), HEAD)
    arrow(ax, (13.4, 8.3), (12.6, 8.3), HEAD)
    arrow(ax, (6.4, 9.95), (7.6, 9.95))

    # What comes out
    panel(ax, 19.6, 7.0, 5.8, 5.9, "Output")
    box(ax, 20.0, 9.9, 5.0, 1.8, "Reports", "JSON, HTML, SARIF, CBOM, SVG")
    box(ax, 20.0, 7.5, 5.0, 1.8, "Database", "users, scans, findings")
    arrow(ax, (18.4, 9.95), (19.6, 9.95))

    # Off the request path
    panel(ax, 0.6, 2.4, 12.1, 3.9, "quantum/: why the findings matter")
    box(ax, 1.0, 2.8, 3.5, 2.3, "shor.py", "breaks RSA / ECC")
    box(ax, 4.9, 2.8, 3.5, 2.3, "grover.py", "halves key strength")
    box(ax, 8.8, 2.8, 3.5, 2.3, "resources.py", "cost vs. RSA-2048")
    panel(ax, 13.3, 2.4, 12.1, 3.9, "pqc/: what the fix looks like")
    box(ax, 13.7, 2.8, 5.5, 2.3, "lwe_kem.py", "lattice KEM, the idea behind ML-KEM")
    box(ax, 19.5, 2.8, 5.5, 2.3, "benchmark.py", "sizes and speed vs. RSA, ML-KEM")

    ax.text(0.6, 1.2, "Runs on:  Vercel (site)  \u2192  Render (API)  \u2192  Postgres.   "
            "The CLI runs on your machine and can send a report to the dashboard.",
            color=SUB, fontsize=10.5, va="center")

    for ext in ("png", "svg"):
        out = os.path.join(HERE, f"architecture.{ext}")
        fig.savefig(out, dpi=150, facecolor=BG, metadata={"Date": None} if ext == "svg" else None)
        print(f"wrote {os.path.relpath(out, os.path.dirname(HERE))}")
    plt.close(fig)


if __name__ == "__main__":
    main()
