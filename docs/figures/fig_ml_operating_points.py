#!/usr/bin/env python3
"""Figure 8.4 - Detection operating points of QSOC rules and two ML models (E3).

Each point is (false-positive rate, recall) on the held-out test data.
Filled marker = QuantumSOC lab data (three benign client personas),
hollow marker = CIC-PQC_OAV test split; the arrow joins the same model on both datasets.
Source: ml/results/results.json (e3_ml_vs_rules.py, fixed seed 42); Random Forest lab point from
ml/results_e3b (grouped split: whole attack runs held out, mean of 10 seeds). The random split
scored 99.9% / 0.7% because near-duplicate flood rows leaked into the test set.

  python docs\\figures\\fig_ml_operating_points.py          report (monochrome)
  python docs\\figures\\fig_ml_operating_points.py --color  slides
"""
import os, sys
import matplotlib.pyplot as plt

COLOR = "--color" in sys.argv
plt.rcParams["font.family"] = "serif"
plt.rcParams["font.serif"] = ["Times New Roman", "Liberation Serif", "DejaVu Serif"]
plt.rcParams["pdf.fonttype"] = 42

# model: (marker, colour, (lab FPR %, lab recall %), (CIC FPR %, CIC recall %), label offsets)
MODELS = {
    "QSOC rules":       ("o", "#162B45", (1.85, 95.06), (0.00, 52.89)),
    "Random Forest":    ("s", "#16856B", (0.38, 95.29), (1.81, 83.63)),   # lab = grouped split (E3b, mean of 10 seeds)
    "Isolation Forest": ("^", "#C94C4C", (10.55, 1.57), (0.90, 3.29)),
}
INK = "#162B45" if COLOR else "black"
LABELS = {  # (text, x, y, ha) placed by hand to avoid overlaps
    ("QSOC rules", "lab"): ("Rules (lab)\n95.1% recall, 1.9% FPR", 2.35, 92.0, "left"),
    ("QSOC rules", "cic"): ("Rules (CIC)\n52.9%, 0.0%", 0.45, 50.0, "left"),
    ("Random Forest", "lab"): ("Random Forest (lab, grouped split)\n95.3%, 0.4%", 0.25, 106.5, "left"),
    ("Random Forest", "cic"): ("Random Forest (CIC)\n83.6%, 1.8%", 2.3, 80.5, "left"),
    ("Isolation Forest", "lab"): ("Isolation Forest (lab)\n1.6%, 10.5%", 10.3, 10.5, "right"),
    ("Isolation Forest", "cic"): ("Isolation Forest (CIC)\n3.3%, 0.9%", 1.4, 12.0, "left"),
}

fig, ax = plt.subplots(figsize=(6.6, 4.3))
for name, (mk, col, lab, cic) in MODELS.items():
    c = col if COLOR else "black"
    ax.annotate("", xy=cic, xytext=lab, arrowprops=dict(arrowstyle="->", color=c, lw=0.8, ls=(0, (3, 2)),
                                                          shrinkA=6, shrinkB=6))
    ax.scatter(*lab, marker=mk, s=70, facecolor=c, edgecolor=c, linewidth=1.1, zorder=3)
    ax.scatter(*cic, marker=mk, s=70, facecolor="white", edgecolor=c, linewidth=1.2, zorder=3)
    for which in ("lab", "cic"):
        text, x, y, ha = LABELS[(name, which)]
        ax.text(x, y, text, fontsize=7.8, ha=ha, va="center", color=c, linespacing=1.1)

ax.set_xlim(-0.4, 12); ax.set_ylim(-4, 113)
ax.set_xlabel("False-positive rate (%)", fontsize=9, color=INK)
ax.set_ylabel("Recall (%)", fontsize=9, color=INK)
ax.set_yticks([0, 25, 50, 75, 100])
ax.tick_params(labelsize=8.5, colors=INK)
for s in ("top", "right"):
    ax.spines[s].set_visible(False)
for s in ("left", "bottom"):
    ax.spines[s].set_color(INK)
ax.text(11.8, 104, "ideal: top left", fontsize=7.5, fontstyle="italic", ha="right", color=INK, alpha=0.8)

from matplotlib.lines import Line2D
handles = [Line2D([], [], marker=m, ls="", markersize=7, markerfacecolor=(c if COLOR else "black"),
                  markeredgecolor=(c if COLOR else "black"), label=n) for n, (m, c, *_ ) in MODELS.items()]
handles += [Line2D([], [], marker="o", ls="", markersize=7, markerfacecolor="black", markeredgecolor="black", label="Lab data (filled)"),
            Line2D([], [], marker="o", ls="", markersize=7, markerfacecolor="white", markeredgecolor="black", label="CIC-PQC_OAV (hollow)")]
ax.legend(handles=handles, loc="center right", bbox_to_anchor=(1.0, 0.55), frameon=False, fontsize=7.8)
fig.subplots_adjust(left=0.10, right=0.98, top=0.97, bottom=0.12)

base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Fig_ml_operating_points" + ("_color" if COLOR else ""))
fig.savefig(base + ".png", dpi=300, facecolor="white"); fig.savefig(base + ".pdf", facecolor="white")
print("saved", base + ".png and .pdf")
