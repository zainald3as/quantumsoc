#!/usr/bin/env python3
"""Figure + table - Sensitivity of the Quantum Readiness Score (QSOC-E4) to its weights.

Each of the four criterion weights (key exchange 40, no downgrades 25, signature 20,
protocol 15) is varied independently by -25 %, 0 and +25 % (3^4 = 81 weightings).
Every weighting is renormalised to 0-100, the eight servers are re-scored and re-ranked.
Two alternative schemes are also tested: equal weights (25 each) and hybrid = pure ML-KEM.

Outputs: Fig_readiness_sensitivity[_color].png/.pdf and readiness_sensitivity.csv

  python docs\\figures\\fig_readiness_sensitivity.py          report (monochrome)
  python docs\\figures\\fig_readiness_sensitivity.py --color  slides
"""
import os, sys, csv, itertools
import matplotlib.pyplot as plt

COLOR = "--color" in sys.argv
plt.rcParams["font.family"] = "serif"
plt.rcParams["font.serif"] = ["Times New Roman", "Liberation Serif", "DejaVu Serif"]
plt.rcParams["pdf.fonttype"] = 42
HERE = os.path.dirname(os.path.abspath(__file__))

# Criterion achievement per server, as a fraction of that criterion's maximum (from QSOC-E4).
# kex: hybrid 1.0, pure ML-KEM 35/40, classical 0 | sig: ML-DSA 1.0, ECDSA/RSA-3072 8/20, RSA-2048 5/20
SERVERS = [
    ("4435", "Hybrid, ML-DSA-65",       1.0,     1, 1.0,  1, True),
    ("4434", "Pure ML-KEM, ML-DSA-65",  35/40,   1, 1.0,  1, True),
    ("4440", "nginx tuple list, ECDSA", 1.0,     1, 8/20, 1, False),
    ("4436", "Mixed, ML-DSA-65",        1.0,     0, 1.0,  1, True),
    ("4439", "nginx colon list, ECDSA", 1.0,     0, 8/20, 1, False),
    ("4437", "Classical, ECDSA P-256",  0.0,     0, 8/20, 1, False),
    ("4438", "Classical, RSA-3072",     0.0,     0, 8/20, 1, False),
    ("4433", "Classical, RSA-2048",     0.0,     0, 5/20, 1, False),
]
BASE_W = (40, 25, 20, 15)

def score(s, w, pure_kex=35/40):
    kex = pure_kex if s[0] == "4434" else s[2]
    return 100 * (w[0]*kex + w[1]*s[3] + w[2]*s[4] + w[3]*s[5]) / sum(w)

def grade(sc, mldsa):
    if sc >= 85 and mldsa: return "Quantum-ready"
    if sc >= 60: return "Transitioning"
    if sc >= 30: return "At risk"
    return "Quantum-vulnerable"

def ranks(scores):            # dense rank, ties share a rank (1 = best)
    order = sorted(set(scores), reverse=True)
    return [order.index(x) + 1 for x in scores]

base_scores = [score(s, BASE_W) for s in SERVERS]
base_rank = ranks([round(x, 6) for x in base_scores])
base_grade = [grade(x, s[6]) for x, s in zip(base_scores, SERVERS)]

runs = []
for f in itertools.product((0.75, 1.0, 1.25), repeat=4):
    w = tuple(b*k for b, k in zip(BASE_W, f))
    sc = [score(s, w) for s in SERVERS]
    runs.append((f, sc, ranks([round(x, 6) for x in sc]), [grade(x, s[6]) for x, s in zip(sc, SERVERS)]))

alt = {"Equal weights (25 each)": (25, 25, 25, 25)}
alt_rows = {k: [score(s, w) for s in SERVERS] for k, w in alt.items()}
alt_rows["Hybrid = pure ML-KEM (kex 40/40)"] = [score(s, BASE_W, pure_kex=1.0) for s in SERVERS]

def kendall(a, b):
    n = len(a); c = d = 0
    for i in range(n):
        for j in range(i+1, n):
            x = (a[i]-a[j])*(b[i]-b[j])
            c += x > 0; d += x < 0
    return (c - d) / (n*(n-1)/2)

# ---- table / csv
rows = []
for i, s in enumerate(SERVERS):
    col = [r[1][i] for r in runs]
    rk = [r[2][i] for r in runs]
    gr = [r[3][i] for r in runs]
    rows.append(dict(port=s[0], server=s[1], base_score=round(base_scores[i]), min_score=round(min(col), 1),
                     max_score=round(max(col), 1), base_rank=base_rank[i], rank_range=f"{min(rk)}-{max(rk)}",
                     grade_changes=sum(g != base_grade[i] for g in gr), base_grade=base_grade[i],
                     equal_weights=round(alt_rows["Equal weights (25 each)"][i], 1),
                     hybrid_eq_pure=round(alt_rows["Hybrid = pure ML-KEM (kex 40/40)"][i], 1)))
taus = [kendall(base_scores, r[1]) for r in runs]
top2 = sum(set(SERVERS[j][0] for j in sorted(range(8), key=lambda k: -r[1][k])[:2]) == {"4435", "4434"} for r in runs)
csvp = os.path.join(HERE, "readiness_sensitivity.csv")
with open(csvp, "w", newline="") as fh:
    wr = csv.DictWriter(fh, fieldnames=list(rows[0])); wr.writeheader(); wr.writerows(rows)

if not COLOR:
    print(f"{'port':5} {'base':>5} {'min':>6} {'max':>6} {'rank':>5} {'range':>6} {'grade chg':>9}  grade")
    for r in rows:
        print(f"{r['port']:5} {r['base_score']:5} {r['min_score']:6} {r['max_score']:6} {r['base_rank']:5} {r['rank_range']:>6} {r['grade_changes']:9}/81  {r['base_grade']}")
    same = sum(r[2] == base_rank for r in runs)
    print(f"Weightings with the identical rank order: {same}/81")
    print(f"Weightings where 4435 and 4434 are still the top two: {top2}/81")
    for k, v in alt_rows.items():
        print(k, [round(x, 1) for x in v], "tau", round(kendall(base_scores, v), 3))

# ---- figure: score range per server across 81 weightings
if COLOR:
    INK, BAR, DOT, ALT = "#162B45", "#9FB6D3", "#1F5C99", "#D99A16"
else:
    INK, BAR, DOT, ALT = "black", "#BDBDBD", "black", "black"
fig, ax = plt.subplots(figsize=(7.2, 3.9))
ys = list(range(len(SERVERS)))[::-1]
for y, s, r in zip(ys, SERVERS, rows):
    ax.plot([r["min_score"], r["max_score"]], [y, y], color=BAR, lw=7, solid_capstyle="butt", zorder=1)
    ax.plot(r["base_score"], y, "o", ms=6, color=DOT, zorder=3, clip_on=False)
    ax.plot(r["equal_weights"], y, marker="D", ms=4.5, mfc="white", mec=ALT, mew=1, ls="none", zorder=4, clip_on=False)
    ax.text(105, y, f"rank {r['base_rank']} ({r['rank_range']})", va="center", fontsize=8, color=INK)
ax.set_yticks(ys); ax.set_yticklabels([f"{s[0]}  {s[1]}" for s in SERVERS], fontsize=8.5, color=INK)
ax.set_xlim(0, 100); ax.set_xticks(range(0, 101, 20))
ax.set_xlabel("Readiness score (0–100)", fontsize=9, color=INK)
ax.tick_params(axis="x", labelsize=8.5, colors=INK); ax.tick_params(axis="y", length=0)
for x in (30, 60, 85):
    ax.axvline(x, color=INK, lw=0.5, ls=(0, (2, 2)), zorder=0)
for sp in ("top", "right", "left"):
    ax.spines[sp].set_visible(False)
ax.spines["bottom"].set_color(INK)
h = [plt.Line2D([], [], color=BAR, lw=7), plt.Line2D([], [], marker="o", color=DOT, ls="none", ms=6),
     plt.Line2D([], [], marker="D", mfc="white", mec=ALT, ls="none", ms=4.5)]
ax.legend(h, ["Range over 81 weightings (each weight ±25 %)", "Proposed weights (40/25/20/15)", "Equal weights (25 each)"],
          loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=3, frameon=False, fontsize=7.8)
fig.subplots_adjust(left=0.30, right=0.80, top=0.96, bottom=0.22)
base = os.path.join(HERE, "Fig_readiness_sensitivity" + ("_color" if COLOR else ""))
fig.savefig(base + ".png", dpi=300, facecolor="white"); fig.savefig(base + ".pdf", facecolor="white")
print("saved", base + ".png/.pdf")
