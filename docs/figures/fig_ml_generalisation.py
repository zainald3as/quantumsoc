#!/usr/bin/env python3
"""Figure - Random Forest recall per attack type under four evaluation protocols (E3b).

Random split (original E3) vs grouped split (whole attack episodes held out) vs
leave-one-attack-out (attack type never seen in training), with the QSOC rules for reference.
Points = mean of 10 seeds, bars = bootstrap 95 % CI. Source: ml/results_e3b/e3b_per_technique.csv

  python docs\\figures\\fig_ml_generalisation.py          report (monochrome)
  python docs\\figures\\fig_ml_generalisation.py --color  slides
"""
import os, sys, json
import pandas as pd
import matplotlib.pyplot as plt

COLOR = "--color" in sys.argv
plt.rcParams["font.family"] = "serif"
plt.rcParams["font.serif"] = ["Times New Roman", "Liberation Serif", "DejaVu Serif"]
plt.rcParams["pdf.fonttype"] = 42
HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, "..", "..", "ml", "results_e3b")
pt = pd.read_csv(os.path.join(RES, "e3b_per_technique.csv"))
pt = pt[pt.variant == "all features"]
rules = json.load(open(os.path.join(RES, "e3b_results.json")))["rules_per_technique"]

NAMES = {"A1": "A1 Downgrade probe", "A2": "A2 Forced downgrade", "A3": "A3 Handshake flood",
         "A4": "A4 Legacy TLS", "A5": "A5 Oversized handshake", "A6": "A6 Non-standard port",
         "A7": "A7 PQC reconnaissance", "A8": "A8 Malformed key share", "A10": "A10 Fallback after failures"}
ORDER = ["A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A10"]
PROTO = [("R random", "Random split (original E3)", "o"),
         ("G grouped", "Grouped split (episodes held out)", "s"),
         ("L leave-one-attack-out", "Attack type unseen in training", "^")]
if COLOR:
    INK = "#162B45"; FILL = {"o": "#94A3B8", "s": "#1F5C99", "^": "#D99A16"}; RULE = "#16856B"
else:
    INK = "black"; FILL = {"o": "white", "s": "#7A7A7A", "^": "black"}; RULE = "black"

fig, ax = plt.subplots(figsize=(7.2, 4.2))
ys = list(range(len(ORDER)))[::-1]
off = {"o": 0.22, "s": 0.0, "^": -0.22}
for y, t in zip(ys, ORDER):
    for p, lab, mk in PROTO:
        r = pt[(pt.protocol == p) & (pt.technique == t)]
        if r.empty:
            continue
        r = r.iloc[0]; yy = y + off[mk]
        if pd.notna(r.lo):
            ax.plot([100 * r.lo, 100 * r.hi], [yy, yy], color=INK, lw=0.8, zorder=2)
        ax.plot(100 * r.recall, yy, marker=mk, ms=5.5, mfc=FILL[mk], mec=INK, mew=0.8, ls="none", zorder=3, clip_on=False)
    ax.plot(100 * rules[t], y, marker="|", ms=13, mew=1.6, color=RULE, ls="none", zorder=4, clip_on=False)
ax.set_yticks(ys); ax.set_yticklabels([NAMES[t] for t in ORDER], fontsize=8.5, color=INK)
ax.set_xlim(0, 100); ax.set_xticks(range(0, 101, 20))
ax.set_xlabel("Recall (% of attack connections detected)", fontsize=9, color=INK)
ax.tick_params(axis="x", labelsize=8.5, colors=INK); ax.tick_params(axis="y", length=0)
for s in ("top", "right", "left"):
    ax.spines[s].set_visible(False)
ax.spines["bottom"].set_color(INK)
for yy in ys[:-1]:
    ax.axhline(yy - 0.5, color=INK, lw=0.3, alpha=0.35)
h = [plt.Line2D([], [], marker=mk, mfc=FILL[mk], mec=INK, ls="none", ms=5.5) for _, _, mk in PROTO]
h.append(plt.Line2D([], [], marker="|", color=RULE, ls="none", ms=11, mew=1.6))
ax.legend(h, [l for _, l, _ in PROTO] + ["QSOC rules"], loc="upper center", bbox_to_anchor=(0.45, -0.13),
          ncol=2, frameon=False, fontsize=7.8)
fig.subplots_adjust(left=0.27, right=0.97, top=0.97, bottom=0.24)
base = os.path.join(HERE, "Fig_ml_generalisation" + ("_color" if COLOR else ""))
fig.savefig(base + ".png", dpi=300, facecolor="white"); fig.savefig(base + ".pdf", facecolor="white")
print("saved", base + ".png/.pdf")
