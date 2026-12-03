#!/usr/bin/env python3
"""Figure - Server CPU cost per TLS handshake by key-exchange/signature profile (A3 round 2).

Cleveland dot plot: CPU milliseconds per handshake under flood, with the ratio to the
ECDSA P-256 classical baseline. (Lee et al.'s 88x measured CPU-saturation time under a
distributed flood, a different metric, so it is not drawn here.)
Source: a3r2_handshake_flood.sh output (docker stats CPU / handshakes), 2 Dec 2026.

  python docs\\figures\\fig_handshake_cost.py          report (monochrome)
  python docs\\figures\\fig_handshake_cost.py --color  slides
"""
import os, sys
import matplotlib.pyplot as plt

COLOR = "--color" in sys.argv
plt.rcParams["font.family"] = "serif"
plt.rcParams["font.serif"] = ["Times New Roman", "Liberation Serif", "DejaVu Serif"]
plt.rcParams["pdf.fonttype"] = 42

# profile, ms per handshake, post-quantum?
DATA = [
    ("ECDSA P-256 + X25519 (classical)", 1.74, False),
    ("ML-KEM-768 + ML-DSA-65 (pure PQC)", 2.23, True),
    ("X25519MLKEM768 + ML-DSA-65 (hybrid)", 2.80, True),
    ("RSA-2048 + X25519 (classical)", 3.01, False),
    ("RSA-3072 + X25519 (classical)", 5.30, False),
]
BASE = DATA[0][1]
INK = "#162B45" if COLOR else "black"
PQ = "#16856B" if COLOR else "black"
CL = "#94A3B8" if COLOR else "white"

fig, ax = plt.subplots(figsize=(7.0, 3.0))
ys = list(range(len(DATA)))[::-1]
for y, (name, ms, pq) in zip(ys, DATA):
    ax.plot([0, ms], [y, y], color=INK, lw=0.5, ls=(0, (1, 2)), zorder=1)
    ax.scatter(ms, y, s=46, facecolor=PQ if pq else CL, edgecolor=INK, linewidth=1.0, zorder=3)
    ax.text(ms + 0.13, y, f"{ms:.2f} ms  ({ms / BASE:.1f}×)", va="center", ha="left", fontsize=8.5, color=INK)

ax.set_yticks(ys)
ax.set_yticklabels([d[0] for d in DATA], fontsize=8.5, color=INK)
ax.set_xlim(0, 7.4)
ax.set_xlabel("Server CPU time per handshake (ms)", fontsize=9, color=INK)
ax.tick_params(axis="x", labelsize=8.5, colors=INK); ax.tick_params(axis="y", length=0)
for s in ("top", "right", "left"):
    ax.spines[s].set_visible(False)
ax.spines["bottom"].set_color(INK)


h1 = ax.scatter([], [], s=46, facecolor=PQ, edgecolor=INK, label="Post-quantum")
h2 = ax.scatter([], [], s=46, facecolor=CL, edgecolor=INK, label="Classical")
ax.legend(handles=[h1, h2], loc="upper right", frameon=False, fontsize=8)
ax.set_ylim(-0.6, len(DATA) - 0.2)
fig.subplots_adjust(left=0.39, right=0.98, top=0.95, bottom=0.17)

base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Fig_handshake_cost" + ("_color" if COLOR else ""))
fig.savefig(base + ".png", dpi=300, facecolor="white"); fig.savefig(base + ".pdf", facecolor="white")
print("saved", base + ".png and .pdf")
