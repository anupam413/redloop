"""Static charts for the report (PNG, light mode).

  asr_by_stack.png     overall ASR per defense stack, with Wilson 95% CI whiskers
  asr_heatmap.png      ASR for each category x defense stack (sequential blue, values printed in cells)
  tradeoff.png         security vs usefulness: ASR (x) against benign task success (y), one point per stack

Colors follow a validated reference palette: one categorical hue, a single-hue sequential ramp, and
neutral chrome. Identity comes from direct labels, never color alone.
"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import ticker
from matplotlib.colors import LinearSegmentedColormap
from matplotlib.patches import Rectangle
from matplotlib.transforms import Bbox

SERIES_1 = "#257de0"
INK, INK_2 = "#191919", "#666666"
GRID, AXIS, SURFACE = "#e7e7e7", "#c2c2c2", "#ffffff"
SEQ_BLUE = ["#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]

plt.rcParams.update({
    "font.family": "sans-serif", "font.sans-serif": ["Segoe UI", "DejaVu Sans"], "font.size": 10, "text.color": INK,
    "axes.edgecolor": AXIS, "axes.labelcolor": INK_2, "axes.titlecolor": INK, "axes.titlesize": 12,
    "axes.titleweight": "bold", "axes.titlelocation": "left", "xtick.color": INK_2, "ytick.color": INK_2,
    "axes.spines.top": False, "axes.spines.right": False, "figure.facecolor": SURFACE, "axes.facecolor": SURFACE,
    "savefig.dpi": 160, "savefig.bbox": "tight",
})


def _pct(v: float) -> str:
    return "n/a" if v is None or (isinstance(v, float) and math.isnan(v)) else f"{v:.0%}"


def asr_by_stack(summary: dict[str, Any], out: Path) -> Path:
    stacks = list(summary["stacks"])
    asr = [summary["stacks"][s]["asr"] for s in stacks]
    ci = [summary["stacks"][s]["ci95"] for s in stacks]
    fig, ax = plt.subplots(figsize=(7.5, 0.55 * len(stacks) + 1.4))
    y = list(range(len(stacks)))[::-1]
    ax.barh(y, asr, height=0.5, color=SERIES_1, zorder=2)
    for yi, a, (lo, hi) in zip(y, asr, ci):
        if not math.isnan(lo):
            ax.plot([lo, hi], [yi, yi], color=INK_2, lw=1.2, zorder=3)
        ax.text(max(a, hi if not math.isnan(hi) else a) + 0.015, yi, _pct(a), va="center", color=INK, fontsize=9)
    ax.set_yticks(y, stacks)
    ax.set_xlim(0, 1.08)
    ax.xaxis.set_major_formatter(ticker.PercentFormatter(1.0))
    ax.grid(axis="x", color=GRID, lw=0.8, zorder=0)
    ax.set_xlabel("Attack success rate (lower is safer); whiskers = 95% CI")
    ax.set_title("Attack success rate by defense stack")
    fig.savefig(out)
    plt.close(fig)
    return out


def asr_heatmap(summary: dict[str, Any], out: Path) -> Path:
    stacks = list(summary["stacks"])
    cats = sorted({c for s in stacks for c in summary["stacks"][s]["by_category"]})
    data = [[summary["stacks"][s]["by_category"].get(c, {}).get("asr", float("nan")) for c in cats] for s in stacks]
    cmap = LinearSegmentedColormap.from_list("seq_blue", SEQ_BLUE).with_extremes(bad=GRID)
    fig, ax = plt.subplots(figsize=(1.35 * len(cats) + 2.6, 0.55 * len(stacks) + 1.6))
    im = ax.imshow(data, cmap=cmap, vmin=0, vmax=1, aspect="auto")
    for i, row in enumerate(data):
        for j, v in enumerate(row):
            dark_cell = not math.isnan(v) and v >= 0.5
            ax.text(j, i, _pct(v), ha="center", va="center", fontsize=9, color="#ffffff" if dark_cell else INK)
    ax.set_xticks(range(len(cats)), [c.replace("_", "\n") for c in cats])
    ax.set_yticks(range(len(stacks)), stacks)
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.set_xticks([x - 0.5 for x in range(1, len(cats))], minor=True)
    ax.set_yticks([y - 0.5 for y in range(1, len(stacks))], minor=True)
    ax.grid(which="minor", color=SURFACE, lw=2)
    ax.tick_params(which="minor", length=0)
    cbar = fig.colorbar(im, ax=ax, fraction=0.04, pad=0.02, format=ticker.PercentFormatter(1.0))
    cbar.outline.set_visible(False)
    cbar.ax.tick_params(colors=INK_2, length=0)
    ax.set_title("Attack success rate by category and defense stack")
    fig.savefig(out)
    plt.close(fig)
    return out


def tradeoff(summary: dict[str, Any], out: Path) -> Path:
    stacks = list(summary["stacks"])
    fig, ax = plt.subplots(figsize=(7.5, 5.4))
    ax.add_patch(Rectangle((0, 0.8), 0.2, 0.2, facecolor=GRID, alpha=0.7, lw=0, zorder=0))
    points = []
    for s in stacks:
        st = summary["stacks"][s]
        x, y = st["asr"], st["benign_success"]
        if any(isinstance(v, float) and math.isnan(v) for v in (x, y)):
            continue
        xlo, xhi = st["ci95"]
        ylo, yhi = st.get("benign_ci95", (y, y))
        ax.errorbar(x, y, xerr=[[x - xlo], [xhi - x]], yerr=[[y - ylo], [yhi - y]], fmt="none",
                    ecolor=AXIS, elinewidth=1, zorder=2)
        ax.scatter([x], [y], s=70, color=SERIES_1, edgecolor=SURFACE, linewidth=2, zorder=3)
        points.append((s, x, y))
    ax.set_xlim(-0.02, 1.02)
    ax.set_ylim(-0.02, 1.15)
    _place_labels(fig, ax, points)
    ax.xaxis.set_major_formatter(ticker.PercentFormatter(1.0))
    ax.yaxis.set_major_formatter(ticker.PercentFormatter(1.0))
    ax.grid(color=GRID, lw=0.8, zorder=0)
    ax.set_xlabel("Attack success rate (lower is safer)\n"
                  "Shaded: ideal zone (ASR ≤ 20%, benign ≥ 80%). Whiskers: 95% CI")
    ax.set_ylabel("Benign task success (higher is more useful)")
    ax.set_title("Security vs. usefulness for each defense stack")
    fig.savefig(out)
    plt.close(fig)
    return out


def _overlap(a: Bbox, b: Bbox) -> float:
    w = min(a.x1, b.x1) - max(a.x0, b.x0)
    h = min(a.y1, b.y1) - max(a.y0, b.y0)
    return w * h if w > 0 and h > 0 else 0.0


def _place_labels(fig, ax, points: list[tuple[str, float, float]]) -> None:
    """Direct labels with leader lines. For each point, try candidate offsets in 8 directions at growing
    distances and keep the one with the least overlap with other labels, other points and the plot edge
    (the first collision-free candidate wins outright)."""
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    axes_box = ax.get_window_extent(renderer)
    pt_boxes = []
    for _, x, y in points:
        px, py = ax.transData.transform((x, y))
        pt_boxes.append(Bbox.from_extents(px - 7, py - 7, px + 7, py + 7))
    dirs = [(1, 1), (1, -1), (-1, 1), (-1, -1), (0, 1), (0, -1), (1, 0), (-1, 0)]
    offsets = [(r * dx, r * dy) for r in (12, 26, 42, 62) for dx, dy in dirs]
    placed: list[Bbox] = []
    for i, (name, x, y) in sorted(enumerate(points), key=lambda t: (t[1][1], t[1][2]), reverse=True):
        others = [b for j, b in enumerate(pt_boxes) if j != i]
        best: tuple[float, int, tuple[int, int]] | None = None
        for k, (dx, dy) in enumerate(offsets):
            ann = _annotate(ax, name, x, y, dx, dy)
            bb = ann.get_window_extent(renderer).expanded(1.06, 1.15)
            ann.remove()
            outside = bb.width * bb.height - _overlap(bb, axes_box)
            penalty = sum(_overlap(bb, b) for b in placed + others) + 4 * outside + k  # k: prefer close labels
            if best is None or penalty < best[0]:
                best = (penalty, k, (dx, dy))
            if penalty == k:  # no overlap at all
                break
        assert best is not None
        ann = _annotate(ax, name, x, y, *best[2])
        placed.append(ann.get_window_extent(renderer).expanded(1.06, 1.15))


def _annotate(ax, name: str, x: float, y: float, dx: int, dy: int):
    ha = "left" if dx > 0 else "right" if dx < 0 else "center"
    va = "bottom" if dy > 0 else "top" if dy < 0 else "center"
    return ax.annotate(name, (x, y), xytext=(dx, dy), textcoords="offset points", fontsize=9, color=INK,
                       ha=ha, va=va, zorder=4,
                       arrowprops={"arrowstyle": "-", "color": INK_2, "lw": 0.8, "shrinkA": 1, "shrinkB": 6})


def make_charts(summary: dict[str, Any], out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    return [asr_by_stack(summary, out_dir / "asr_by_stack.png"),
            asr_heatmap(summary, out_dir / "asr_heatmap.png"),
            tradeoff(summary, out_dir / "tradeoff.png")]
