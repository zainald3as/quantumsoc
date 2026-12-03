#!/usr/bin/env python3
"""Figure - Quantum readiness score breakdown per server (QSOC-E4).

Each bar is the server's score out of 100, split into the four E4 criteria:
key exchange (40/35/0), no downgrades (25), signature (20/8/5), modern protocol (15).
Source: QSOC-E4 report (corrected grading: Quantum-ready requires an ML-DSA signature).

  python docs\\figures\\fig_readiness_breakdown.py          report (monochrome)
  python docs\\figures\\fig_readiness_breakdown.py --color  slides
"""
import os, sys
import matplotlib.pyplot as plt

COLOR = "--color" in sys.argv
plt.rcParams["font.family"] = "serif"
plt.rcParams["font.serif"] = ["Times New Roman", "Liberation Serif", "DejaVu Serif"]
plt.rcParams["pdf.fonttype"] = 42

# port, label, kex, no-downgrade, signature, protocol, grade
SERVERS = [
    ("4435", "Hybrid, ML-DSA-65",            40, 25, 20, 15, "Quantum-ready"),
    ("4434", "Pure ML-KEM, ML-DSA-65",       35, 25, 20, 15, "Quantum-ready"),
    ("4440", "nginx tuple list, ECDSA",      40, 25,  8, 15, "Transitioning"),
    ("4436", "Mixed, ML-DSA-65",             40,  0, 20, 15, "Transitioning"),
    ("4439", "nginx colon list, ECDSA",      40,  0,  8, 15, "Transitioning"),
    ("4437", "Classical, ECDSA P-256",        0,  0,  8, 15, "Quantum-vulnerable"),
    ("4438", "Classical, RSA-3072",           0,  0,  8, 15, "Quantum-vulnerable"),
    ("4433", "Classical, RSA-2048",           0,  0,  5, 15, "Quantum-vulnerable"),
]
PARTS = ["Key exchange (max 40)", "No downgrades (max 25)", "Signature (max 20)", "Modern protocol (max 15)"]
if COLOR:
    FILL = ["#1F5C99", "#16856B", "#D99A16", "#94A3B8"]; HATCH = [None] * 4; INK = "#162B45"
else:
    FILL = ["#1A1A1A", "#6E6E6E", "#B5B5B5", "white"]; HATCH = [None, None, None, "////"]; INK = "black"

fig, ax = plt.subplots(figsize=(7.2, 3.9))
ys = range(len(SERVERS))[::-1]
for y, (port, label, *vals, grade) in zip(ys, SERVERS):
    left = 0
    for i, v in enumerate(vals):
        if v:
            ax.barh(y, v, left=left, height=0.62, color=FILL[i], edgecolor=INK, linewidth=0.6, hatch=HATCH[i])
        left += v
    ax.text(left + 1.2, y, f"{left}", va="center", ha="left", fontsize=9, fontweight="bold", color=INK)
    ax.text(110, y, grade, va="center", ha="left", fontsize=8.5, color=INK,
            fontstyle="normal" if grade == "Quantum-ready" else "italic")

ax.set_yticks(list(ys))
ax.set_yticklabels([f"{p}  {l}" for p, l, *_ in SERVERS], fontsize=8.5, color=INK)
ax.set_xlim(0, 100); ax.set_xticks([0, 20, 40, 60, 80, 100])
ax.set_xlabel("Readiness score (0–100)", fontsize=9, color=INK)
ax.tick_params(axis="x", labelsize=8.5, colors=INK); ax.tick_params(axis="y", length=0)
for s in ["top", "right", "left"]:
    ax.spines[s].set_visible(False)
ax.spines["bottom"].set_color(INK)
for x in (30, 60, 85):     # grade thresholds
    ax.axvline(x, color=INK, lw=0.5, ls=(0, (2, 2)), zorder=0)
ax.text(85, len(SERVERS) - 0.35, "Quantum-ready ≥ 85\n(requires ML-DSA)", fontsize=7, ha="center", va="bottom", color=INK)
ax.text(60, len(SERVERS) - 0.35, "Transitioning ≥ 60", fontsize=7, ha="center", va="bottom", color=INK)
ax.text(30, len(SERVERS) - 0.35, "At risk ≥ 30", fontsize=7, ha="center", va="bottom", color=INK)
ax.set_ylim(-0.6, len(SERVERS) + 0.35)

handles = [plt.Rectangle((0, 0), 1, 1, facecolor=FILL[i], edgecolor=INK, linewidth=0.6, hatch=HATCH[i]) for i in range(4)]
ax.legend(handles, PARTS, loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=4, frameon=False, fontsize=7.8,
          handlelength=1.4, columnspacing=1.2)
fig.subplots_adjust(left=0.30, right=0.78, top=0.92, bottom=0.22)

base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Fig_readiness_breakdown" + ("_color" if COLOR else ""))
fig.savefig(base + ".png", dpi=300, facecolor="white"); fig.savefig(base + ".pdf", facecolor="white")
print("saved", base + ".png and .pdf")
