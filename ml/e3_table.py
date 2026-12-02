#!/usr/bin/env python3
"""QuantumSOC E3: Figure - detection rate per CIC-PQC_OAV scenario, as a heat-table.

Reads ml/results/cic_per_subtype.csv (written by e3_ml_vs_rules.py) and draws a
table where each cell's shade shows the detection rate (light = little, dark = all).
The normal-traffic row is the false-positive rate, so it is drawn uncoloured.
Usage: python ml/e3_table.py ml/results
"""
import os, sys
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap

RES = sys.argv[1] if len(sys.argv) > 1 else "ml/results"
d = pd.read_csv(os.path.join(RES, "cic_per_subtype.csv")).set_index("subtype")

# CIC's own taxonomy (scenario_manifest.csv: taxonomy_class), plain-English names
GROUPS = [
    ("Threat", [("kem_mismatch", "KEM mismatch"), ("pqc_over_tls12", "PQC over TLS 1.2"),
                ("raf_alg_mismatch", "Algorithm mismatch"), ("data_exfil", "Data exfiltration"),
                ("raf_downgrade_overt", "Overt downgrade"), ("hybrid_pki", "Hybrid PKI")]),
    ("Protocol", [("malformed_keyshare", "Malformed key share")]),
    ("Model", [("gray_mimicry", "Gray mimicry")]),
    ("Network", [("high_jitter_classic", "High jitter"), ("high_latency", "High latency"),
                 ("high_loss", "High packet loss")]),
]
METHODS = [("QSOC_rules", "QSOC rules"), ("RandomForest", "Random Forest"), ("IsolationForest", "Isolation Forest")]

# one-hue sequential ramp (light -> dark blue)
ramp = LinearSegmentedColormap.from_list("seq", ["#eef5fe", "#9dc8f7", "#338ced", "#1757ac", "#0e3d7e"])
INK, INK2, GRID = "#191919", "#666666", "#d9d9d9"

rows = [("Normal traffic", "baseline_normal", "fp")]
for g, items in GROUPS:
    rows.append((g, None, "group"))
    rows += [(label, key, "data") for key, label in items]

total = 1.0 + 0.8 * len(rows) + 1.0            # header + rows + footnote, in table units
fig, ax = plt.subplots(figsize=(9.2, 0.52 * total + 0.4))
ax.set_xlim(0, 10); ax.set_ylim(total, 0); ax.axis("off")
col_x = [0.1, 3.6, 4.9, 6.6, 8.3]           # label, rows, then one column per method
col_w = 1.6

ax.text(col_x[0], 0.55, "Scenario", fontsize=10, weight="bold", color=INK, va="center")
ax.text(col_x[1] + 0.45, 0.55, "Test rows", fontsize=10, weight="bold", color=INK, va="center", ha="center")
for (k, name), x in zip(METHODS, col_x[2:]):
    ax.text(x + col_w / 2, 0.55, name, fontsize=10, weight="bold", color=INK, va="center", ha="center")
ax.plot([0, 10], [1.0, 1.0], color=INK, lw=1)

y = 1.0
for label, key, kind in rows:
    if kind == "group":
        ax.text(col_x[0], y + 0.62, label.upper(), fontsize=8.5, weight="bold", color=INK2, va="center")
        y += 0.8; continue
    r = d.loc[key]
    ax.text(col_x[0] + (0 if kind == "fp" else 0.25), y + 0.4, label, fontsize=9.5, color=INK, va="center")
    ax.text(col_x[1] + 0.45, y + 0.4, f"{int(r['rows']):,}", fontsize=9, color=INK2, va="center", ha="center")
    for (k, _), x in zip(METHODS, col_x[2:]):
        v = float(r[k])
        if kind == "fp":                       # false-positive rate: lower is better, no shading
            ax.add_patch(plt.Rectangle((x, y + 0.06), col_w, 0.68, facecolor="#f5f5f5", edgecolor="white", lw=2))
            ax.text(x + col_w / 2, y + 0.4, f"{v*100:.1f}% FP", fontsize=9.5, color=INK, va="center", ha="center")
        else:
            ax.add_patch(plt.Rectangle((x, y + 0.06), col_w, 0.68, facecolor=ramp(v), edgecolor="white", lw=2))
            ax.text(x + col_w / 2, y + 0.4, f"{v*100:.0f}%", fontsize=9.5, va="center", ha="center",
                    color="white" if v >= 0.55 else INK)
    y += 0.8
    if kind == "fp":
        ax.plot([0, 10], [y + 0.05, y + 0.05], color=GRID, lw=0.8)

ax.text(0.1, y + 0.55, "Cell shade = share of the scenario's test sessions detected (white 0%  →  dark blue 100%). "
        "Normal traffic row = false-positive rate (lower is better).", fontsize=8, color=INK2, va="center")
fig.suptitle("Detection rate per CIC-PQC_OAV scenario (test split, 8,002 sessions)", fontsize=12, weight="bold",
             color=INK, x=0.02, ha="left", y=0.995)
plt.subplots_adjust(left=0.01, right=0.99, top=0.95, bottom=0.01)
out = os.path.join(RES, "e3_cic_per_scenario.png")
plt.savefig(out, dpi=200, facecolor="white")
print("saved", out)
