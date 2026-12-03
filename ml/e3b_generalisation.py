#!/usr/bin/env python3
"""QuantumSOC E3b: how well does the ML generalise? (answers review point C)

Re-uses the exact features and labels of e3_ml_vs_rules.py (Part A), then evaluates the
Random Forest under four protocols, each repeated over 10 random seeds:

  R  random split      - rows split at random (the original E3 protocol; near-duplicate rows
                         of the same attack burst can land in train and test = optimistic)
  G  grouped split     - whole attack episodes (one ground-truth run) and whole 10-minute
                         benign blocks go to either train or test, never both
  T  temporal split    - train on the first 70 % of the timeline, test on the last 30 %
  L  leave-one-attack-out - the attack type is absent from training (unseen-attack recall)

Also: RF without per-source behaviour features (shortcut check), bootstrap 95 % CIs,
class balance, and leave-one-subtype-out on CIC-PQC_OAV.
Usage: python3 e3b_generalisation.py <data_dir> <out_dir>
"""
import os, sys, json, warnings
import numpy as np, pandas as pd
warnings.filterwarnings("ignore")
HERE = os.path.dirname(os.path.abspath(__file__))
DATA, OUT = sys.argv[1], sys.argv[2]
os.makedirs(OUT, exist_ok=True)

# ---- 1. rebuild features/labels exactly as in E3 (run its Part A up to the model section)
src = open(os.path.join(HERE, "e3_ml_vs_rules.py")).read()
src = src.split("X = F.values.astype(float); y = z.y.values")[0]
g = {"__name__": "e3", "__file__": os.path.join(HERE, "e3_ml_vs_rules.py")}
_argv = sys.argv; sys.argv = [sys.argv[0], DATA, os.path.join(OUT, "_e3tmp")]
exec(compile(src, "e3_ml_vs_rules.py", "exec"), g)
sys.argv = _argv
z, F, gt, metrics = g["z"], g["F"], g["gt"], g["metrics"]
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score

X = F.values.astype(float); y = z.y.values
conn_cols = [i for i, c in enumerate(F.columns) if not c.startswith("src_")]

# episode id: one ground-truth run = one attack episode; benign = persona x 10-minute block
z["episode"] = ""
for k, r in enumerate(gt.itertuples()):
    m = (z.src == r.src_ip) & (z.ts >= r.s) & (z.ts <= r.e) & (z.technique == r.aid) & (z.episode == "")
    z.loc[m, "episode"] = f"{r.aid}#{k}"
ben = z.technique == "benign"
z.loc[ben, "episode"] = "ben:" + z.src[ben] + ":" + (z.ts[ben] // 600).astype(int).astype(str)
lab = z[z.technique != "attacker-other"].copy()           # unlabelled connectivity checks are left out
TECH = sorted(t for t in lab.technique.unique() if t != "benign")
CAP = 600                                                  # max training rows per technique (as in E3)
SEEDS = range(10)

def fit(idx, seed, cols=None):
    cols = cols if cols is not None else list(range(X.shape[1]))
    m = RandomForestClassifier(n_estimators=200, random_state=seed, n_jobs=-1, class_weight="balanced")
    return m.fit(X[np.ix_(idx, cols)], y[idx]), cols

def cap(idx, seed):
    d = lab.loc[idx]
    return d.sample(frac=1, random_state=seed).groupby("technique").head(CAP).index.values

def evaluate(m, cols, idx):
    s = m.predict_proba(X[np.ix_(idx, cols)])[:, 1]; f = (s >= 0.5).astype(int); yy = y[idx]
    out = metrics(yy, f, s if len(set(yy)) == 2 else None)
    per = {t: float(f[lab.loc[idx].technique.values == t].mean()) for t in TECH if (lab.loc[idx].technique.values == t).any()}
    return out, per

def split_random(seed):
    rng = np.random.default_rng(seed); ids = lab.index.values
    te = rng.random(len(ids)) < 0.3
    return ids[~te], ids[te]

def split_grouped(seed):
    rng = np.random.default_rng(seed); tr, te = [], []
    for t, d in lab.groupby("technique"):
        eps = d.episode.unique(); rng.shuffle(eps)
        n_te = max(1, int(round(len(eps) * 0.3))) if len(eps) > 1 else 0
        te_eps = set(eps[:n_te])
        te += list(d.index[d.episode.isin(te_eps)]); tr += list(d.index[~d.episode.isin(te_eps)])
    return np.array(tr), np.array(te)

def split_temporal(_seed):
    cut = lab.ts.quantile(0.7)
    return lab.index[lab.ts < cut].values, lab.index[lab.ts >= cut].values

rows, per_rows = [], []
for proto, splitter in [("R random", split_random), ("G grouped", split_grouped), ("T temporal", split_temporal)]:
    for seed in SEEDS:
        tr, te = splitter(seed)
        tr = cap(tr, seed)
        te_c = lab.loc[te].groupby("technique", group_keys=False).apply(lambda d: d.sample(min(len(d), CAP), random_state=seed)).index.values
        for variant, cols in [("all features", None), ("per-connection only", conn_cols)]:
            m, c = fit(tr, seed, cols)
            o, p = evaluate(m, c, te_c)
            rows.append(dict(protocol=proto, variant=variant, seed=seed, **o))
            for t, v in p.items():
                per_rows.append(dict(protocol=proto, variant=variant, seed=seed, technique=t, recall=v))
        if proto.startswith("T"):
            break                                         # temporal split is deterministic

# leave-one-attack-out
for seed in SEEDS:
    tr_all, te_all = split_grouped(seed)
    for t in TECH:
        tr = cap(np.array([i for i in tr_all if lab.technique[i] != t]), seed)
        te = lab.index[lab.technique == t].values
        te = np.random.default_rng(seed).choice(te, min(len(te), CAP), replace=False)
        ben_te = np.array([i for i in te_all if lab.technique[i] == "benign"])
        for variant, cols in [("all features", None), ("per-connection only", conn_cols)]:
            m, c = fit(tr, seed, cols)
            rec = float((m.predict_proba(X[np.ix_(te, c)])[:, 1] >= 0.5).mean())
            fpr = float((m.predict_proba(X[np.ix_(ben_te, c)])[:, 1] >= 0.5).mean()) if len(ben_te) else np.nan
            per_rows.append(dict(protocol="L leave-one-attack-out", variant=variant, seed=seed, technique=t, recall=rec, FPR=fpr))

R = pd.DataFrame(rows); P = pd.DataFrame(per_rows)
def ci(v):
    v = np.asarray(v, float); v = v[~np.isnan(v)]
    if len(v) < 2: return (float(v.mean()) if len(v) else np.nan, np.nan, np.nan)
    b = np.random.default_rng(0).choice(v, (2000, len(v))).mean(1)
    return float(v.mean()), float(np.percentile(b, 2.5)), float(np.percentile(b, 97.5))

summary = []
for (pr, va), d in R.groupby(["protocol", "variant"]):
    r = dict(protocol=pr, variant=va, runs=len(d))
    for k in ("recall", "FPR", "F1", "AUC"):
        mu, lo, hi = ci(d[k]); r[k] = round(mu, 4); r[k + "_95CI"] = f"{lo:.3f}-{hi:.3f}" if not np.isnan(lo) else "-"
    summary.append(r)
for va, d in P[P.protocol.str.startswith("L")].groupby("variant"):
    mu, lo, hi = ci(d.groupby("seed").recall.mean()); f, flo, fhi = ci(d.groupby("seed").FPR.mean())
    summary.append(dict(protocol="L leave-one-attack-out", variant=va, runs=len(d.seed.unique()),
                        recall=round(mu, 4), recall_95CI=f"{lo:.3f}-{hi:.3f}", FPR=round(f, 4), FPR_95CI=f"{flo:.3f}-{fhi:.3f}"))
S = pd.DataFrame(summary)

pt = []
for (pr, va, t), d in P.groupby(["protocol", "variant", "technique"]):
    mu, lo, hi = ci(d.recall); pt.append(dict(protocol=pr, variant=va, technique=t, recall=round(mu, 3), lo=round(lo, 3), hi=round(hi, 3), runs=len(d)))
PT = pd.DataFrame(pt)
rules = z[z.technique != "attacker-other"].groupby("technique").rule_flag.mean().round(3)

balance = lab.technique.value_counts().rename("rows").to_frame()
balance["episodes"] = lab.groupby("technique").episode.nunique()

S.to_csv(os.path.join(OUT, "e3b_summary.csv"), index=False)
PT.to_csv(os.path.join(OUT, "e3b_per_technique.csv"), index=False)
balance.to_csv(os.path.join(OUT, "e3b_class_balance.csv"))

# ---- CIC-PQC_OAV: leave-one-subtype-out on the dataset's own split
d = pd.read_csv(os.path.join(DATA, "ml_features_and_labels.csv"))
man = pd.read_csv(os.path.join(DATA, "scenario_manifest.csv")); man["key"] = man.ID.str.replace(r"\.pcap$", "", regex=True)
d = d.merge(man[["key", "subtype"]], left_on="ID", right_on="key", how="left")
feat = [c for c in d.columns if c not in ("label", "split", "taxonomy", "ID", "key", "subtype")]
Xc = d[feat].astype(float).fillna(-1).values; yc = d.label.values
trn = (d.split == "train").values; tst = (d.split == "test").values
cic = []
for st in sorted(d.loc[yc == 1, "subtype"].dropna().unique()):
    seen, unseen = [], []
    for seed in range(5):
        m = RandomForestClassifier(n_estimators=200, random_state=seed, n_jobs=-1, class_weight="balanced").fit(Xc[trn], yc[trn])
        idx = tst & (d.subtype == st).values
        seen.append(float((m.predict_proba(Xc[idx])[:, 1] >= 0.5).mean()))
        keep = trn & (d.subtype != st).values
        m2 = RandomForestClassifier(n_estimators=200, random_state=seed, n_jobs=-1, class_weight="balanced").fit(Xc[keep], yc[keep])
        unseen.append(float((m2.predict_proba(Xc[idx])[:, 1] >= 0.5).mean()))
    cic.append(dict(subtype=st, test_rows=int(idx.sum()), seen_recall=round(np.mean(seen), 3), unseen_recall=round(np.mean(unseen), 3)))
C = pd.DataFrame(cic); C.to_csv(os.path.join(OUT, "e3b_cic_leave_one_subtype_out.csv"), index=False)

json.dump(dict(summary=S.to_dict("records"), rules_per_technique=rules.to_dict(),
               class_balance=balance.reset_index().to_dict("records"), cic=C.to_dict("records")),
          open(os.path.join(OUT, "e3b_results.json"), "w"), indent=2)
pd.set_option("display.width", 200)
print(balance.to_string()); print(S.to_string(index=False))
print(PT[PT.variant == "all features"].pivot(index="technique", columns="protocol", values="recall").assign(rules=rules).to_string())
print(C.to_string(index=False))
