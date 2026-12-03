#!/usr/bin/env python3
"""Figure - Handshake benchmark v2: cryptographic cost vs process start-up (review point E).

(a) ms per full TLS 1.3 handshake measured inside one process (openssl s_time -new),
    mean of 5 x 10 s runs with 95 % CI, client and server on the same host;
    the dashed line is the start-up time of the openssl binary alone, which v1 included.
(b) handshake bytes received and sent by the client.
Source: testbed/results/benchmark_v2_*.csv (newest file, or the path given as argument)

  python docs\\figures\\fig_benchmark_v2.py [csv]          report (monochrome)
  python docs\\figures\\fig_benchmark_v2.py [csv] --color  slides
"""
import os, sys, glob, math
import pandas as pd
import matplotlib.pyplot as plt

COLOR = "--color" in sys.argv
args = [a for a in sys.argv[1:] if a != "--color"]
HERE = os.path.dirname(os.path.abspath(__file__))
csv = args[0] if args else sorted(glob.glob(os.path.join(HERE, "..", "..", "testbed", "results", "benchmark_v2_*.csv")))[-1]
d = pd.read_csv(csv)
plt.rcParams["font.family"] = "serif"
plt.rcParams["font.serif"] = ["Times New Roman", "Liberation Serif", "DejaVu Serif"]
plt.rcParams["pdf.fonttype"] = 42
T95 = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776, 6: 2.571, 7: 2.447, 8: 2.365, 9: 2.306, 10: 2.262}

ORDER = ["Classical ECDSA P-256", "Classical RSA-2048", "Post-quantum ML-KEM-768 + ML-DSA-65", "Hybrid X25519MLKEM768 + ML-DSA-65"]
LABEL = {"Classical ECDSA P-256": "Classical\nX25519 + ECDSA P-256", "Classical RSA-2048": "Classical\nX25519 + RSA-2048",
         "Post-quantum ML-KEM-768 + ML-DSA-65": "Post-quantum\nML-KEM-768 + ML-DSA-65",
         "Hybrid X25519MLKEM768 + ML-DSA-65": "Hybrid\nX25519MLKEM768 + ML-DSA-65"}
if COLOR:
    INK, FILL, FILL2 = "#162B45", "#1F5C99", "#94A3B8"
else:
    INK, FILL, FILL2 = "black", "#5A5A5A", "white"

def stats(v):
    v = list(v); n = len(v); m = sum(v) / n
    if n < 2: return m, 0.0
    sd = math.sqrt(sum((x - m) ** 2 for x in v) / (n - 1))
    return m, T95.get(n, 1.96) * sd / math.sqrt(n)

ip = d[d.measure == "in-process"]
start = d[d.measure == "startup"].ms_per_handshake
s_m, s_h = stats(start)
fig, (a, b) = plt.subplots(1, 2, figsize=(7.2, 3.6), gridspec_kw=dict(width_ratios=[1.15, 1]))
ys = list(range(len(ORDER)))[::-1]
for y, c in zip(ys, ORDER):
    m, h = stats(ip[ip.config == c].ms_per_handshake)
    a.plot([m - h, m + h], [y, y], color=INK, lw=1)
    for x in (m - h, m + h):
        a.plot([x, x], [y - 0.12, y + 0.12], color=INK, lw=1)
    a.plot(m, y, "o", ms=6, color=FILL, mec=INK, mew=0.8, zorder=3)
    a.text(m + h + 0.25, y, f"{m:.2f} ms", va="center", fontsize=8, color=INK)
a.axvline(s_m, color=INK, ls=(0, (3, 2)), lw=0.8)
a.text(s_m - 0.15, len(ORDER) - 0.45, f"openssl start-up alone\n{s_m:.1f} ms (excluded)", ha="right", va="top", fontsize=7.5, color=INK)
a.set_yticks(ys); a.set_yticklabels([LABEL[c] for c in ORDER], fontsize=8, color=INK)
a.set_xlim(0, max(11, s_m + 1)); a.set_xlabel("ms per full handshake (mean, 95 % CI)", fontsize=8.5, color=INK)
a.set_title("(a) Cryptographic cost", fontsize=9, color=INK, loc="left")

by = ip.groupby("config")[["bytes_read", "bytes_written"]].first()
w = 0.36
for y, c in zip(ys, ORDER):
    r, s = by.loc[c, "bytes_read"], by.loc[c, "bytes_written"]
    b.barh(y + w / 2, r, height=w, color=FILL, edgecolor=INK, lw=0.6)
    b.barh(y - w / 2, s, height=w, color=FILL2, edgecolor=INK, lw=0.6, hatch=None if COLOR else "////")
    b.text(r + 200, y + w / 2, f"{int(r):,}", va="center", fontsize=7.5, color=INK)
    b.text(s + 200, y - w / 2, f"{int(s):,}", va="center", fontsize=7.5, color=INK)
b.set_yticks(ys); b.set_yticklabels([]); b.set_xlim(0, 12500)
b.set_xlabel("Handshake bytes (client view)", fontsize=8.5, color=INK)
b.set_title("(b) Data on the wire", fontsize=9, color=INK, loc="left")
h = [plt.Rectangle((0, 0), 1, 1, fc=FILL, ec=INK, lw=0.6), plt.Rectangle((0, 0), 1, 1, fc=FILL2, ec=INK, lw=0.6, hatch=None if COLOR else "////")]
b.legend(h, ["Received", "Sent"], loc="lower right", frameon=False, fontsize=7.5)
for ax in (a, b):
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    ax.tick_params(axis="x", labelsize=8, colors=INK); ax.tick_params(axis="y", length=0)
fig.subplots_adjust(left=0.25, right=0.98, top=0.9, bottom=0.15, wspace=0.08)
base = os.path.join(HERE, "Fig_benchmark_v2" + ("_color" if COLOR else ""))
fig.savefig(base + ".png", dpi=300, facecolor="white"); fig.savefig(base + ".pdf", facecolor="white")
print("saved", base + ".png/.pdf")
