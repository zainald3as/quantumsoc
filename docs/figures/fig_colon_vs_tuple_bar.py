#!/usr/bin/env python3
"""Figure 8.2 - Key exchange delivered by nginx with a colon list vs a tuple list (100% stacked bar).

Same clients, same nginx and OpenSSL 3.5.9; only the separator in ssl_ecdh_curve differs.
Source: Zeek ssl.log, A10-Q test (HTTP/3), 2 Dec 2026, 17 sessions per server.

  python docs\\figures\\fig_colon_vs_tuple_bar.py          report (monochrome)
  python docs\\figures\\fig_colon_vs_tuple_bar.py --color  slides
"""
import os, sys
import matplotlib.pyplot as plt

COLOR = "--color" in sys.argv
plt.rcParams["font.family"] = "serif"
plt.rcParams["font.serif"] = ["Times New Roman", "Liberation Serif", "DejaVu Serif"]
plt.rcParams["pdf.fonttype"] = 42
plt.rcParams["hatch.linewidth"] = 0.7

SEGMENTS = ["Hybrid PQC", "Hybrid PQC after HelloRetryRequest", "Silent downgrade to classical", "Classical-only client (expected)"]
BARS = [  # label, counts per segment
    ("4440   X25519MLKEM768 / X25519\n(tuple list)", [7, 5, 0, 5]),
    ("4439   X25519MLKEM768 : X25519\n(colon list)", [7, 0, 5, 5]),
]
if COLOR:
    INK = "#162B45"
    FACE = ["#16856B", "#5FB3A0", "#C94C4C", "#CBD2DA"]; HATCH = [None, None, None, None]
    TXT = ["white", "white", "white", INK]
else:
    INK = "black"
    FACE = ["#3A3A3A", "#8C8C8C", "white", "#E2E2E2"]; HATCH = [None, None, "////", None]
    TXT = ["white", "white", "black", "black"]

fig, ax = plt.subplots(figsize=(7.4, 2.5))
for y, (label, counts) in enumerate(BARS):
    total = sum(counts); left = 0
    for i, n in enumerate(counts):
        if n == 0:
            continue
        w = 100 * n / total
        ax.barh(y, w, left=left, height=0.55, color=FACE[i], edgecolor=INK, linewidth=0.6, hatch=HATCH[i])
        ax.text(left + w / 2, y, str(n), ha="center", va="center", fontsize=9.5, fontweight="bold", color=TXT[i],
                bbox=dict(boxstyle="square,pad=0.12", facecolor="white", edgecolor="none") if HATCH[i] else None)
        left += w

ax.set_yticks(range(len(BARS)))
ax.set_yticklabels([b[0] for b in BARS], fontsize=8.8, color=INK, linespacing=1.15)
ax.set_xlim(0, 100); ax.set_xticks([0, 25, 50, 75, 100])
ax.set_xticklabels(["0%", "25%", "50%", "75%", "100%"], fontsize=8.5, color=INK)
ax.set_xlabel("Share of sessions (17 per server)", fontsize=9, color=INK)
ax.tick_params(axis="y", length=0)
for s in ("top", "right", "left"):
    ax.spines[s].set_visible(False)
ax.spines["bottom"].set_color(INK)

handles = [plt.Rectangle((0, 0), 1, 1, facecolor=FACE[i], edgecolor=INK, linewidth=0.6, hatch=HATCH[i]) for i in range(4)]
ax.legend(handles, SEGMENTS, loc="upper center", bbox_to_anchor=(0.42, -0.42), ncol=2, frameon=False, fontsize=8.2,
          handlelength=1.4, columnspacing=1.5)
ax.set_ylim(-0.55, len(BARS) - 0.45)
fig.subplots_adjust(left=0.33, right=0.97, top=0.96, bottom=0.42)

base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Fig_colon_vs_tuple_bar" + ("_color" if COLOR else ""))
fig.savefig(base + ".png", dpi=300, facecolor="white"); fig.savefig(base + ".pdf", facecolor="white")
print("saved", base + ".png and .pdf")
