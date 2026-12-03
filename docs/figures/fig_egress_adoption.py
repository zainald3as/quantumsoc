#!/usr/bin/env python3
"""Figure 8.5 - Hybrid PQC delivered to internal users by popular global and UAE services.

Weekly egress scan from the QuantumSOC internal network (UAE), 2 Dec 2026, scan_version 2:
a site counts as hybrid PQC only if it completes a TLS 1.3 handshake offering X25519MLKEM768 alone.
Two Microsoft sites that blocked all probes are excluded (38 reachable sites).
Source: ~/qsoc-logs/egress/pqc_scan.log (testbed/egress/egress_scan.sh).

  python docs\\figures\\fig_egress_adoption.py          report (monochrome)
  python docs\\figures\\fig_egress_adoption.py --color  slides
"""
import os, sys
import matplotlib.pyplot as plt

COLOR = "--color" in sys.argv
plt.rcParams["font.family"] = "serif"
plt.rcParams["font.serif"] = ["Times New Roman", "Liberation Serif", "DejaVu Serif"]
plt.rcParams["pdf.fonttype"] = 42
plt.rcParams["hatch.linewidth"] = 0.7

SEGMENTS = ["Hybrid PQC (X25519MLKEM768)", "TLS 1.3, classical key exchange", "TLS 1.2 only (cannot carry hybrid)"]
REGIONS = [  # label, counts, classical sites named
    ("UAE services\n(10 sites)", [5, 0, 5], "TLS 1.2: u.ae, dubaipolice.gov.ae,\netisalat.ae, du.ae, gulfnews.com"),
    ("Global services\n(28 sites)", [25, 3, 0], "TLS 1.3 classical:\nwikipedia.org, netflix.com, github.com"),
]
if COLOR:
    INK = "#162B45"; FACE = ["#16856B", "#D99A16", "#C94C4C"]; HATCH = [None, None, None]; TXT = ["white", INK, "white"]
else:
    INK = "black"; FACE = ["#3A3A3A", "#BDBDBD", "white"]; HATCH = [None, None, "////"]; TXT = ["white", "black", "black"]

fig, ax = plt.subplots(figsize=(7.6, 2.5))
for y, (label, counts, names) in enumerate(REGIONS):
    total = sum(counts); left = 0
    for i, n in enumerate(counts):
        if not n:
            continue
        w = 100 * n / total
        ax.barh(y, w, left=left, height=0.55, color=FACE[i], edgecolor=INK, linewidth=0.6, hatch=HATCH[i])
        pct = f"{n}  ({100 * n / total:.0f}%)" if w > 14 else str(n)
        ax.text(left + w / 2, y, pct, ha="center", va="center", fontsize=9, fontweight="bold", color=TXT[i],
                bbox=dict(boxstyle="square,pad=0.12", facecolor="white", edgecolor="none") if HATCH[i] else None)
        left += w
    ax.text(102.5, y, names, ha="left", va="center", fontsize=7.8, fontstyle="italic", color=INK, linespacing=1.15)

ax.set_yticks(range(len(REGIONS)))
ax.set_yticklabels([r[0] for r in REGIONS], fontsize=8.8, color=INK, linespacing=1.15)
ax.set_xlim(0, 100); ax.set_xticks([0, 25, 50, 75, 100])
ax.set_xticklabels(["0%", "25%", "50%", "75%", "100%"], fontsize=8.5, color=INK)
ax.set_xlabel("Share of reachable sites (scan of 2 December 2026, from the UAE)", fontsize=8.8, color=INK)
ax.tick_params(axis="y", length=0)
for s in ("top", "right", "left"):
    ax.spines[s].set_visible(False)
ax.spines["bottom"].set_color(INK)
handles = [plt.Rectangle((0, 0), 1, 1, facecolor=FACE[i], edgecolor=INK, linewidth=0.6, hatch=HATCH[i]) for i in range(3)]
ax.legend(handles, SEGMENTS, loc="upper center", bbox_to_anchor=(0.5, -0.42), ncol=3, frameon=False, fontsize=8,
          handlelength=1.4, columnspacing=1.4)
ax.set_ylim(-0.55, len(REGIONS) - 0.45)
fig.subplots_adjust(left=0.15, right=0.70, top=0.96, bottom=0.40)

base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Fig_egress_adoption" + ("_color" if COLOR else ""))
fig.savefig(base + ".png", dpi=300, facecolor="white"); fig.savefig(base + ".pdf", facecolor="white")
print("saved", base + ".png and .pdf")
