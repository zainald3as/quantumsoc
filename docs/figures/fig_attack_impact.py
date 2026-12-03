#!/usr/bin/env python3
"""Table 8.2 - Experimental attack outcomes and detection coverage across QuantumSOC
and baseline SOC components (Harvey-ball coverage matrix).

Default: monochrome, for the report.   --color: colour version for slides and poster.
Writes PNG (300 dpi) and PDF (vector) next to this script.

  python docs\\figures\\fig_attack_impact.py
  python docs\\figures\\fig_attack_impact.py --color
"""
import os, sys
import matplotlib.pyplot as plt
from matplotlib.patches import Circle, Wedge, Rectangle

COLOR = "--color" in sys.argv
plt.rcParams["font.family"] = "serif"
plt.rcParams["font.serif"] = ["Times New Roman", "Liberation Serif", "DejaVu Serif"]
plt.rcParams["pdf.fonttype"] = 42                       # editable text in the PDF

# ---------------------------------------------------------------- data (Tables 8.1 and 8.3)
# f = full coverage, p = partial coverage, c = configured but not demonstrated,
# n = no coverage, x = not applicable (no automated response by design)
ROWS = [
    # id,      attack,                   impact,             observed outcome,                            Zeek Suri Splunk SOAR Base
    ("A1",    "Classical-only probe",   "PQC lost",         "Classical accepted (10/10)",                  "f", "f", "f", "x", "n"),
    ("A2",    "Forced downgrade",       "None",             "PQC-only servers refused (40/40)",            "f", "f", "f", "x", "n"),
    ("A3",    "Handshake flood",        "None",             "No outage (45,290 handshakes)",               "f", "n", "f", "x", "n"),
    ("A4",    "Malformed key share",    "None",             "Malformed key shares rejected (36/36)",       "f", "p", "f", "x", "n"),
    ("A5",    "Reconnaissance",         "Exposure",         "PQC servers identified via ML-DSA",           "f", "f", "f", "x", "n"),
    ("A6",    "HNDL exposure",          "Exposure",         "20 MB over classical key exchange",           "f", "n", "f", "x", "n"),
    ("A7",    "Middlebox drop",         "Disruption",       "Classical fallback (10/10)",                  "f", "p", "f", "c", "n"),
    ("A8",    "Low-and-slow downgrade", "PQC lost",         "Downgraded (10/10)",                          "f", "f", "f", "x", "n"),
    ("A9",    "Configuration drift",    "PQC lost",         "Downgraded (10/10)",                          "f", "f", "f", "c", "n"),
    ("A10",   "Classical fallback",     "PQC lost",         "Colon-list servers downgraded",               "f", "p", "f", "f", "n"),
    ("A10-Q", "Fallback over HTTP/3",   "PQC lost",         "Downgraded (5/5)",                            "p", "n", "f", "c", "n"),
    ("A11",   "TLS-inspecting proxy",   "PQC lost",         "Stripped (12/12); ML-DSA servers unreachable","p", "n", "f", "x", "n"),
    ("SSH",   "SSH downgrade",          "PQC lost",         "Downgraded (3/3)",                            "f", "n", "f", "c", "n"),
]
GROUPS = [("Network monitoring", ["Zeek", "Suricata"]), ("Alerting", ["Splunk"]),
          ("Response", ["SOAR"]), ("Baseline", ["Baseline\nSOC"])]

INK = "#162B45" if COLOR else "black"
PAL = {"f": "#16856B", "p": "#D99A16", "c": "#D99A16", "n": "#C94C4C", "x": "#94A3B8"} if COLOR else \
      {k: "black" for k in "fpcnx"}
BAND = "#F5F6F8" if COLOR else "#F4F4F4"

# ---------------------------------------------------------------- layout (inches)
ROW, FS = 0.255, 8.6
X = {"id": 0.06, "attack": 0.60, "impact": 2.06, "outcome": 2.86}
D0, DW = 5.95, 0.66                                     # detection columns
WIDTH = D0 + 5 * DW + 0.06
H1, H2 = 0.20, 0.50                                     # group header, column header
TOPROW = 0.72
N = len(ROWS)
SUMMARY = 1                                             # one summary row
HEIGHT = TOPROW + (N + SUMMARY) * ROW + 0.12 + 0.95

fig = plt.figure(figsize=(WIDTH, HEIGHT))
ax = fig.add_axes([0, 0, 1, 1])
ax.set_xlim(0, WIDTH); ax.set_ylim(HEIGHT, 0); ax.set_aspect("equal"); ax.axis("off")


def rule(y, lw, x0=0.03, x1=None):
    ax.plot([x0, x1 or WIDTH - 0.03], [y, y], color=INK, lw=lw, solid_capstyle="butt")


def ball(cx, cy, code, r=0.058):
    col = PAL[code]
    if code == "x":
        ax.plot([cx - 0.06, cx + 0.06], [cy, cy], color=col, lw=0.9); return
    if code == "c":   # dashed outline = configured, not demonstrated
        ax.add_patch(Circle((cx, cy), r, facecolor="white", edgecolor=col, lw=0.8, ls=(0, (1.5, 1.2)))); return
    ax.add_patch(Circle((cx, cy), r, facecolor="white", edgecolor=col, lw=0.8))
    if code == "f":
        ax.add_patch(Circle((cx, cy), r, facecolor=col, edgecolor=col, lw=0.8))
    elif code == "p":
        ax.add_patch(Wedge((cx, cy), r, 90, 270, facecolor=col, edgecolor=col, lw=0.8))


# header
rule(0.04, 1.1)
ax.text((X["id"] + X["outcome"] + 2.9) / 2 - 0.4, H1, "Experimental scenario", ha="center", va="center",
        fontsize=FS, fontweight="bold", color=INK)
rule(0.31, 0.5, 0.06, D0 - 0.12)
col = 0
for gname, cols in GROUPS:
    x0, x1 = D0 + col * DW, D0 + (col + len(cols)) * DW
    ax.text((x0 + x1) / 2, H1, gname, ha="center", va="center", fontsize=FS - 0.6, fontweight="bold", color=INK)
    rule(0.31, 0.5, x0 + 0.05, x1 - 0.05)
    for c in cols:
        ax.text(D0 + (col + 0.5) * DW, H2, c, ha="center", va="center", fontsize=FS - 0.4, color=INK, linespacing=0.95)
        col += 1
for k, lab in [("id", "ID"), ("attack", "Attack"), ("impact", "Impact"), ("outcome", "Observed outcome")]:
    ax.text(X[k], H2, lab, ha="left", va="center", fontsize=FS - 0.4, color=INK)
rule(TOPROW - 0.02, 0.6)

# body
for r, (aid, name, impact, outcome, *det) in enumerate(ROWS):
    y = TOPROW + r * ROW; cy = y + ROW / 2
    if r % 2:
        ax.add_patch(Rectangle((0.03, y), WIDTH - 0.06, ROW, facecolor=BAND, edgecolor="none"))
    ax.text(X["id"], cy, aid, ha="left", va="center", fontsize=FS, color=INK)
    ax.text(X["attack"], cy, name, ha="left", va="center", fontsize=FS, color=INK)
    ax.text(X["impact"], cy, impact, ha="left", va="center", fontsize=FS, color=INK,
            fontstyle="italic" if impact == "None" else "normal")
    ax.text(X["outcome"], cy, outcome, ha="left", va="center", fontsize=FS - 0.5, color=INK)
    for i, code in enumerate(det):
        ball(D0 + (i + 0.5) * DW, cy, code)

# summary row: full coverage out of applicable scenarios
y = TOPROW + N * ROW
rule(y, 0.6)
ax.text(X["id"], y + ROW / 2, "Full coverage (of applicable scenarios)", ha="left", va="center",
        fontsize=FS, fontweight="bold", color=INK)
for i in range(5):
    codes = [row[4 + i] for row in ROWS]
    applicable = [c for c in codes if c != "x"]
    full = sum(c == "f" for c in applicable)
    ax.text(D0 + (i + 0.5) * DW, y + ROW / 2, f"{full}/{len(applicable)}", ha="center", va="center",
            fontsize=FS, fontweight="bold", color=INK)
yb = y + ROW
rule(yb, 1.1)

# key and notes
ky = yb + 0.24
key = [("f", "Full coverage"), ("p", "Partial coverage"), ("c", "Configured, not demonstrated"),
       ("n", "No coverage"), ("x", "Not applicable (no automated response by design)")]
for x, (code, lab) in zip([0.08, 1.12, 2.24, 3.92, 4.92], key):
    ball(x + 0.07, ky, code)
    ax.text(x + 0.18, ky, lab, ha="left", va="center", fontsize=FS - 1, color=INK)
notes = ("Impact: outcome for the targeted service. PQC lost = session completed on classical key exchange although post-quantum "
         "protection was available.\nPartial: A4 detected by Suricata only after SIDs 1000006/7 were added; A7 and A10 matched on port 4436 only; "
         "A10-Q and A11 required the QUIC fix and the internal sensor.\nSOAR: containment demonstrated on A10 (two automatic blocks); A7, A9, A10-Q and SSH trigger the same playbook but no block was recorded during those runs.\nBaseline SOC: Suricata 7 with 53,619 ET Open rules and Zeek with its default "
         "policy, replaying the same packet captures.")
ax.text(0.06, ky + 0.2, notes, ha="left", va="top", fontsize=FS - 1.6, color=INK, linespacing=1.35, fontstyle="italic")

base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Table_8_2_coverage" + ("_color" if COLOR else ""))
fig.savefig(base + ".png", dpi=300, facecolor="white")
fig.savefig(base + ".pdf", facecolor="white")
print("saved", base + ".png and .pdf")
