"""Analysis script for blast radius predictor research experiment.

Controlled experiment comparing analyst decisions:
  - Condition A: raw alert only
  - Condition B: raw alert + blast radius panel

Usage:
    python -m research.analyse

Reads:  research/results.csv
Writes: research/summary.txt, research/plots/*.png
"""

import csv
import json
import os
import sys
from collections import defaultdict
from pathlib import Path

# ── Paths ──────────────────────────────────────────────────────

RESEARCH_DIR = Path(__file__).parent
RESULTS_CSV = RESEARCH_DIR / "results.csv"
SCENARIOS_DIR = RESEARCH_DIR / "scenarios"
SUMMARY_TXT = RESEARCH_DIR / "summary.txt"
PLOTS_DIR = RESEARCH_DIR / "plots"


def load_results(filepath: str = None) -> list[dict]:
    """Load results CSV into a list of dicts."""
    path = filepath or RESULTS_CSV
    if not Path(path).exists():
        print(f"  ERROR: {path} not found.")
        return []
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    # Convert numeric fields
    for r in rows:
        r["scenario_id"] = int(r["scenario_id"])
        r["time_to_decision_sec"] = float(r["time_to_decision_sec"])
        r["containment_scope"] = int(r["containment_scope"])
        r["false_containment"] = r["false_containment"].lower() in ("true", "1", "yes")
        r["confidence_rating"] = int(r["confidence_rating"])
    return rows


def group_by_condition(rows: list[dict]) -> dict[str, list[dict]]:
    """Group results by condition (A or B)."""
    groups = defaultdict(list)
    for r in rows:
        groups[r["condition"].upper()].append(r)
    return dict(groups)


def group_by_scenario(rows: list[dict]) -> dict[int, list[dict]]:
    """Group results by scenario_id."""
    groups = defaultdict(list)
    for r in rows:
        groups[r["scenario_id"]].append(r)
    return dict(groups)


# ── Statistical helpers ────────────────────────────────────────

def mean(values: list[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def std_dev(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    m = mean(values)
    variance = sum((x - m) ** 2 for x in values) / (len(values) - 1)
    return variance ** 0.5


def rate(count: int, total: int) -> float:
    return (count / total * 100) if total > 0 else 0.0


def cohens_d(group_a: list[float], group_b: list[float]) -> float:
    """Compute Cohen's d effect size between two groups."""
    if len(group_a) < 2 or len(group_b) < 2:
        return 0.0
    m_a, m_b = mean(group_a), mean(group_b)
    s_a, s_b = std_dev(group_a), std_dev(group_b)
    pooled_sd = ((s_a ** 2 + s_b ** 2) / 2) ** 0.5
    if pooled_sd == 0:
        return 0.0
    return (m_a - m_b) / pooled_sd


# ── Analysis functions ─────────────────────────────────────────

def analyse_time_to_design(rows_by_condition: dict) -> str:
    """Compare mean time to decision between conditions."""
    lines = ["\n═══ Time to Decision (seconds) ═══\n"]
    for cond, rows in sorted(rows_by_condition.items()):
        times = [r["time_to_decision_sec"] for r in rows]
        lines.append(
            f"  Condition {cond}: mean={mean(times):.1f}s, "
            f"std={std_dev(times):.1f}, n={len(times)}"
        )

    if "A" in rows_by_condition and "B" in rows_by_condition:
        a_times = [r["time_to_decision_sec"] for r in rows_by_condition["A"]]
        b_times = [r["time_to_decision_sec"] for r in rows_by_condition["B"]]
        d = cohens_d(a_times, b_times)
        lines.append(f"  Cohen's d: {d:.2f}")
        diff = mean(b_times) - mean(a_times)
        lines.append(f"  Difference (B - A): {diff:+.1f}s")
    return "\n".join(lines)


def analyse_false_containment(rows_by_condition: dict) -> str:
    """Compare false containment rate between conditions."""
    lines = ["\n═══ False Containment Rate ═══\n"]
    for cond, rows in sorted(rows_by_condition.items()):
        n_false = sum(1 for r in rows if r["false_containment"])
        n_total = len(rows)
        pct = rate(n_false, n_total)
        lines.append(
            f"  Condition {cond}: {n_false}/{n_total} "
            f"({pct:.1f}%) false containment decisions"
        )

    if "A" in rows_by_condition and "B" in rows_by_condition:
        a = rows_by_condition["A"]
        b = rows_by_condition["B"]
        a_rate = rate(sum(1 for r in a if r["false_containment"]), len(a))
        b_rate = rate(sum(1 for r in b if r["false_containment"]), len(b))
        lines.append(f"  Improvement (A - B): {a_rate - b_rate:.1f} percentage points")
    return "\n".join(lines)


def analyse_confidence(rows_by_condition: dict) -> str:
    """Compare analyst confidence between conditions."""
    lines = ["\n═══ Analyst Confidence Rating (1–5) ═══\n"]
    for cond, rows in sorted(rows_by_condition.items()):
        ratings = [r["confidence_rating"] for r in rows]
        lines.append(
            f"  Condition {cond}: mean={mean(ratings):.2f}, "
            f"std={std_dev(ratings):.2f}, n={len(ratings)}"
        )

    if "A" in rows_by_condition and "B" in rows_by_condition:
        a_ratings = [r["confidence_rating"] for r in rows_by_condition["A"]]
        b_ratings = [r["confidence_rating"] for r in rows_by_condition["B"]]
        d = cohens_d(a_ratings, b_ratings)
        lines.append(f"  Cohen's d: {d:.2f}")
        diff = mean(b_ratings) - mean(a_ratings)
        lines.append(f"  Difference (B - A): {diff:+.2f}")
    return "\n".join(lines)


def analyse_containment_scope(rows_by_condition: dict) -> str:
    """Compare containment scope between conditions."""
    lines = ["\n═══ Containment Scope (number of assets quarantined) ═══\n"]
    for cond, rows in sorted(rows_by_condition.items()):
        scopes = [r["containment_scope"] for r in rows]
        lines.append(
            f"  Condition {cond}: mean={mean(scopes):.1f}, "
            f"std={std_dev(scopes):.1f}, n={len(scopes)}"
        )
    return "\n".join(lines)


def analyse_by_scenario(rows: list[dict]) -> str:
    """Per-scenario breakdown."""
    lines = ["\n═══ Per-Scenario Breakdown ═══\n"]
    by_scenario = group_by_scenario(rows)
    for sid in sorted(by_scenario.keys()):
        srows = by_scenario[sid]
        scenario = load_scenario(sid)
        title = scenario.get("title", f"Scenario {sid}") if scenario else f"Scenario {sid}"
        cond_a = [r for r in srows if r["condition"].upper() == "A"]
        cond_b = [r for r in srows if r["condition"].upper() == "B"]

        lines.append(f"\n  Scenario {sid}: {title}")
        lines.append(f"    Target: {srows[0].get('target_ip', 'N/A')} | Correct: {scenario.get('correct_decision', 'N/A')}")

        for cond, crows in [("A", cond_a), ("B", cond_b)]:
            if not crows:
                continue
            avg_time = mean([r["time_to_decision_sec"] for r in crows])
            n_false = sum(1 for r in crows if r["false_containment"])
            avg_conf = mean([r["confidence_rating"] for r in crows])
            lines.append(
                f"    Condition {cond} (n={len(crows)}): "
                f"time={avg_time:.0f}s, false={n_false}, confidence={avg_conf:.1f}"
            )
    return "\n".join(lines)


def load_scenario(scenario_id: int) -> dict | None:
    """Load a scenario JSON file by ID."""
    for f in SCENARIOS_DIR.glob(f"*_{scenario_id}_*.json"):
        with open(f) as fh:
            data = json.load(fh)
            if data.get("scenario_id") == scenario_id:
                return data
    return None


# ── Plot generation ────────────────────────────────────────────

def generate_plots(rows_by_condition: dict) -> list[str]:
    """Generate matplotlib charts and save to research/plots/."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return ["  matplotlib not installed — skipping plot generation."]

    PLOTS_DIR.mkdir(exist_ok=True)
    generated = []

    # ── Plot 1: Time to decision (box plot) ────────────────────
    fig, ax = plt.subplots(figsize=(8, 5))
    conditions = sorted(rows_by_condition.keys())
    data = [[r["time_to_decision_sec"] for r in rows_by_condition[c]] for c in conditions]
    bp = ax.boxplot(data, tick_labels=[f"Condition {c}" for c in conditions], patch_artist=True)
    colors = {"A": "#f85149", "B": "#3fb950"}
    for patch, cond in zip(bp["boxes"], conditions):
        patch.set_facecolor(colors.get(cond, "#58a6ff"))
        patch.set_alpha(0.7)
    ax.set_ylabel("Time to Decision (seconds)")
    ax.set_title("Decision Time: Raw Alert (A) vs Blast Radius Panel (B)")
    ax.grid(axis="y", alpha=0.3)
    path = PLOTS_DIR / "time_to_decision.png"
    fig.savefig(path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    generated.append(f"  {path}")

    # ── Plot 2: False containment rate (bar chart) ────────────
    fig, ax = plt.subplots(figsize=(8, 5))
    rates = []
    for c in conditions:
        rows = rows_by_condition[c]
        n_false = sum(1 for r in rows if r["false_containment"])
        rates.append(rate(n_false, len(rows)))
    bars = ax.bar([f"Condition {c}" for c in conditions], rates,
                  color=[colors.get(c, "#58a6ff") for c in conditions], alpha=0.8)
    ax.set_ylabel("False Containment Rate (%)")
    ax.set_title("False Containment Rate: Raw Alert (A) vs Blast Radius Panel (B)")
    ax.set_ylim(0, 100)
    for bar, val in zip(bars, rates):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 2,
                f"{val:.1f}%", ha="center", fontsize=12, fontweight="bold")
    ax.grid(axis="y", alpha=0.3)
    path = PLOTS_DIR / "false_containment_rate.png"
    fig.savefig(path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    generated.append(f"  {path}")

    # ── Plot 3: Confidence rating (grouped bar) ───────────────
    fig, ax = plt.subplots(figsize=(8, 5))
    conf_data = []
    for c in conditions:
        rows = rows_by_condition[c]
        conf_data.append(mean([r["confidence_rating"] for r in rows]))
    bars = ax.bar([f"Condition {c}" for c in conditions], conf_data,
                  color=[colors.get(c, "#58a6ff") for c in conditions], alpha=0.8)
    ax.set_ylabel("Mean Confidence Rating (1–5)")
    ax.set_title("Analyst Confidence: Raw Alert (A) vs Blast Radius Panel (B)")
    ax.set_ylim(0, 5.5)
    for bar, val in zip(bars, conf_data):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.1,
                f"{val:.2f}", ha="center", fontsize=12, fontweight="bold")
    ax.grid(axis="y", alpha=0.3)
    path = PLOTS_DIR / "confidence_rating.png"
    fig.savefig(path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    generated.append(f"  {path}")

    return generated


# ── Main ───────────────────────────────────────────────────────

def main():
    print("═══════════════════════════════════════════")
    print("  Blast Radius Predictor — Experiment Analysis")
    print("═══════════════════════════════════════════\n")

    # Load data
    rows = load_results()
    if not rows:
        print("No data found. Collect experiment data first.")
        print(f"Expected format in {RESULTS_CSV}:")
        print("  session_id,condition,scenario_id,time_to_decision_sec,")
        print("  containment_scope,false_containment,confidence_rating,timestamp")
        sys.exit(1)

    print(f"Loaded {len(rows)} records from {RESULTS_CSV}\n")
    by_condition = group_by_condition(rows)
    print(f"Conditions found: {', '.join(sorted(by_condition.keys()))}")
    for c, r in sorted(by_condition.items()):
        print(f"  Condition {c}: {len(r)} records")

    # Run analyses
    sections = [
        analyse_time_to_design(by_condition),
        analyse_false_containment(by_condition),
        analyse_confidence(by_condition),
        analyse_containment_scope(by_condition),
        analyse_by_scenario(rows),
    ]

    report = "\n".join(sections)

    # Write summary
    report = (
        "═══════════════════════════════════════════\n"
        "  Blast Radius Predictor — Experiment Results Summary\n"
        f"  Total records: {len(rows)} | Conditions: {', '.join(sorted(by_condition.keys()))}\n"
        "═══════════════════════════════════════════"
        + report
    )

    print(report)

    with open(SUMMARY_TXT, "w") as f:
        f.write(report + "\n")
    print(f"\nSummary written to {SUMMARY_TXT}")

    # Generate plots
    print("\n═══ Plots ═══")
    plot_results = generate_plots(by_condition)
    for p in plot_results:
        print(p)

    print("\nDone.")


if __name__ == "__main__":
    main()
