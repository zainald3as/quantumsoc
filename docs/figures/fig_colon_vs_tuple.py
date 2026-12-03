#!/usr/bin/env python3
"""Figure - One character decides PQC: nginx ssl_ecdh_curve colon list vs tuple list.

Two flow diagrams (same clients, same nginx/OpenSSL 3.5.9, only the separator differs).
Bands go from the client type to the key exchange the server negotiated.
Source: Zeek ssl.log, A10-Q test (HTTP/3), 2 Dec 2026, 17 sessions per server.

  python docs\\figures\\fig_colon_vs_tuple.py          report (monochrome)
  python docs\\figures\\fig_colon_vs_tuple.py --color  slides
"""
import os, sys
import matplotlib.pyplot as plt
from matplotlib.path import Path
from matplotlib.patches import PathPatch, Rectangle

COLOR = "--color" in sys.argv
plt.rcParams["font.family"] = "serif"
plt.rcParams["font.serif"] = ["Times New Roman", "Liberation Serif", "DejaVu Serif"]
plt.rcParams["pdf.fonttype"] = 42
plt.rcParams["hatch.linewidth"] = 0.6

CLIENTS = ["Hybrid-first client", "PQC-capable client,\nclassical key share first", "Classical-only client"]
OUTCOMES = ["X25519MLKEM768\n(hybrid PQC)", "x25519\n(classical)"]
# flows[(client, outcome)] = sessions ; kind: ok / hrr / downgrade / legacy
PANELS = [
    ("Port 4439   ssl_ecdh_curve X25519MLKEM768 : X25519",
     [(0, 0, 7, "ok"), (1, 1, 5, "downgrade"), (2, 1, 5, "legacy")],
     "5 of 10 PQC-capable sessions silently downgraded"),
    ("Port 4440   ssl_ecdh_curve X25519MLKEM768 / X25519",
     [(0, 0, 7, "ok"), (1, 0, 5, "hrr"), (2, 1, 5, "legacy")],
     "0 downgrades: HelloRetryRequest forces hybrid"),
]
if COLOR:
    INK = "#162B45"
    STYLE = {"ok": ("#16856B", None), "hrr": ("#16856B", None), "downgrade": ("#C94C4C", None), "legacy": ("#B8C1CC", None)}
    NODE = "#162B45"
else:
    INK = "black"
    STYLE = {"ok": ("#4D4D4D", None), "hrr": ("#4D4D4D", None), "downgrade": ("white", "////"), "legacy": ("#D9D9D9", None)}
    NODE = "black"

SCALE, GAP, NODE_W = 0.11, 0.35, 0.10      # height per session, gap between nodes, node width
XL, XR = 2.15, 4.25                         # node x positions in each panel


def stacks(sizes, top):
    out, y = [], top
    for s in sizes:
        out.append([y, y + s * SCALE]); y += s * SCALE + GAP
    return out


def band(ax, x0, y0a, y0b, x1, y1a, y1b, face, hatch):
    xm = (x0 + x1) / 2
    verts = [(x0, y0a), (xm, y0a), (xm, y1a), (x1, y1a), (x1, y1b), (xm, y1b), (xm, y0b), (x0, y0b), (x0, y0a)]
    codes = [Path.MOVETO, Path.CURVE4, Path.CURVE4, Path.CURVE4, Path.LINETO, Path.CURVE4, Path.CURVE4, Path.CURVE4, Path.CLOSEPOLY]
    ax.add_patch(PathPatch(Path(verts, codes), facecolor=face, edgecolor=INK, lw=0.5, hatch=hatch, alpha=0.95))


fig, axes = plt.subplots(1, 2, figsize=(10.2, 3.9))
for ax, (title, flows, verdict) in zip(axes, PANELS):
    ax.set_xlim(0, 6.3); ax.set_ylim(3.35, -0.55); ax.axis("off")
    csz = [sum(f[2] for f in flows if f[0] == c) for c in range(3)]
    osz = [sum(f[2] for f in flows if f[1] == o) for o in range(2)]
    cn = stacks(csz, 0.15)
    on = stacks(osz, 0.15 + (sum(csz) - sum(osz)) * SCALE / 2 + GAP)
    cfill = [y[0] for y in cn]; ofill = [y[0] for y in on]
    for c, o, n, kind in flows:
        h = n * SCALE
        face, hatch = STYLE[kind]
        band(ax, XL + NODE_W, cfill[c], cfill[c] + h, XR, ofill[o], ofill[o] + h, face, hatch)
        if kind in ("downgrade", "hrr"):
            label = "silent downgrade" if kind == "downgrade" else "HelloRetryRequest"
            ax.text((XL + XR) / 2 + NODE_W / 2, (cfill[c] + ofill[o]) / 2 + h / 2, label, ha="center", va="center",
                    fontsize=7.6, fontstyle="italic", color=INK,
                    bbox=dict(boxstyle="square,pad=0.15", facecolor="white", edgecolor="none"))
        cfill[c] += h; ofill[o] += h
    for i, (y0, y1) in enumerate(cn):
        ax.add_patch(Rectangle((XL, y0), NODE_W, y1 - y0, facecolor=NODE, edgecolor=NODE))
        ax.text(XL - 0.08, (y0 + y1) / 2, f"{CLIENTS[i]} ({csz[i]})", ha="right", va="center", fontsize=8, color=INK, linespacing=1.0)
    for i, (y0, y1) in enumerate(on):
        if y1 <= y0:
            continue
        ax.add_patch(Rectangle((XR, y0), NODE_W, y1 - y0, facecolor=NODE, edgecolor=NODE))
        ax.text(XR + NODE_W + 0.08, (y0 + y1) / 2, f"{OUTCOMES[i]}\n{osz[i]} sessions", ha="left", va="center",
                fontsize=8, color=INK, linespacing=1.0)
    ax.text(3.15, -0.38, title, ha="center", va="center", fontsize=9, fontweight="bold", color=INK, family="monospace" if False else None)
    ax.text(3.15, 3.18, verdict, ha="center", va="center", fontsize=8.6, fontstyle="italic", color=INK)

fig.text(0.5, 0.015, "Same clients, same nginx and OpenSSL 3.5.9; only the separator in ssl_ecdh_curve differs. "
         "Sessions recorded by Zeek during the A10-Q test (HTTP/3).", ha="center", fontsize=7.6, color=INK)
fig.subplots_adjust(left=0.01, right=0.99, top=0.97, bottom=0.07, wspace=0.05)
base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Fig_colon_vs_tuple" + ("_color" if COLOR else ""))
fig.savefig(base + ".png", dpi=300, facecolor="white"); fig.savefig(base + ".pdf", facecolor="white")
print("saved", base + ".png and .pdf")
