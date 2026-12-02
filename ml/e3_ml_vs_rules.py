#!/usr/bin/env python3
"""QuantumSOC E3: machine learning vs rule-based detection.

Part A - our lab data: Zeek conn+ssl records exported from Splunk (one row per uid),
         labelled with the attack ground-truth files (VM attacker container + Kali).
Part B - external validation on CIC-PQC_OAV v1 (UNB), using its own train/val/test split.

For each dataset: Isolation Forest (unsupervised, trained on benign only),
Random Forest (supervised) and our QSOC rules translated to per-connection logic.
Usage: python3 e3_ml_vs_rules.py <data_dir> <out_dir>
"""
import json, os, sys
from collections import defaultdict, deque
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import roc_auc_score, roc_curve
from sklearn.model_selection import train_test_split
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

DATA, OUT = sys.argv[1], sys.argv[2]
os.makedirs(OUT, exist_ok=True)
SEED = 42
ATTACKERS = {"192.168.56.101", "10.10.1.66"}
BENIGN = {"10.10.3.20", "10.10.3.21", "10.10.3.22"}   # three benign client personas
PQC_PORTS, PQC_STRICT = {4434, 4435, 4436, 4439, 4440}, {4434, 4435}   # from the asset lookup (qsoc_assets.csv)
FAIL_ALERTS = {"handshake_failure", "protocol_version", "illegal_parameter", "decode_error"}


def metrics(y, flag, score=None):
    y, flag = np.asarray(y).astype(int), np.asarray(flag).astype(int)
    tp = int(((flag == 1) & (y == 1)).sum()); fp = int(((flag == 1) & (y == 0)).sum())
    fn = int(((flag == 0) & (y == 1)).sum()); tn = int(((flag == 0) & (y == 0)).sum())
    rec = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    prec = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    auc = roc_auc_score(y, score) if score is not None and len(set(y)) == 2 else (rec + 1 - fpr) / 2
    return dict(TP=tp, FP=fp, FN=fn, TN=tn, recall=round(rec, 4), FPR=round(fpr, 4),
                precision=round(prec, 4), F1=round(f1, 4), AUC=round(float(auc), 4))


# ------------------------------------------------------------------ Part A: lab data
z = pd.read_csv(os.path.join(DATA, "qsoc_ml_zeek.csv"))
z = z[z.src.isin(ATTACKERS | BENIGN)].copy()
z["ts"] = z.ts.astype(float)
z = z[~z.dport.isin([2222, 2223])]          # SSH: kex fields are in ssh.log, not in this export
z = z.sort_values("ts").reset_index(drop=True)

gt_vm = pd.read_csv(os.path.join(DATA, "gt_vm.csv"))
gt_k = pd.read_csv(os.path.join(DATA, "gt_kali.csv"), header=None, names=gt_vm.columns)
gt = pd.concat([gt_vm, gt_k])
gt = gt[gt.src_ip.isin(ATTACKERS)].copy()
EPOCH = pd.Timestamp("1970-01-01", tz="UTC")
gt["s"] = (pd.to_datetime(gt.start_utc, utc=True) - EPOCH).dt.total_seconds() - 2
gt["e"] = (pd.to_datetime(gt.end_utc, utc=True) - EPOCH).dt.total_seconds() + 5
gt["aid"] = gt.attack_id.replace({"A3R2": "A3", "A3N": "A3", "A10c": "A10", "A10b": "A10"})


# label: benign client = benign; attacker rows inside a ground-truth window get that attack id;
# attacker rows outside any window (connectivity checks, quick tests) = "attacker-other"
z["technique"] = np.where(z.src.isin(BENIGN), "benign", "attacker-other")
for g in gt.itertuples():
    m = (z.src == g.src_ip) & (z.ts >= g.s) & (z.ts <= g.e) & (z.technique == "attacker-other")
    z.loc[m, "technique"] = g.aid
z["y"] = (z.technique != "benign").astype(int)

est = z.established.astype(str).map({"True": 1, "true": 1, "False": 0, "false": 0}).fillna(-1)
off = z.offered_pqc.astype(str).map({"True": 1, "true": 1, "False": 0, "false": 0}).fillna(-1)
curve = z.curve.fillna("")
F = pd.DataFrame({
    "has_tls": z.version.notna().astype(int),
    "established": est,
    "curve_pqc": curve.str.contains("MLKEM").astype(int),
    "curve_classical": (curve == "x25519").astype(int),
    "offered_pqc": off,
    "orig_bytes": np.log1p(z.orig_bytes.fillna(0)),
    "resp_bytes": np.log1p(z.resp_bytes.fillna(0)),
    "duration": np.log1p(z.duration.fillna(0)),
    "orig_pkts": z.orig_pkts.fillna(0), "resp_pkts": z.resp_pkts.fillna(0),
    "zero_client_bytes": (z.orig_bytes.fillna(0) == 0).astype(int),
    "hist_reset": z.history.fillna("").str.contains("R").astype(int),
})
for a in sorted(FAIL_ALERTS):
    F["alert_" + a] = (z.last_alert.fillna("") == a).astype(int)
for s in ["SF", "RSTO", "RSTR", "S1", "REJ", "OTH", "S2", "SH"]:
    F["state_" + s] = (z.conn_state.fillna("") == s).astype(int)

# per-source behaviour over the previous 60 s and 600 s (causal: past only)
# QSOC-07 counts the Suricata alerts it is built on: TLS failure alerts from 4434-4436 (SIDs 1000004-7)
# and HelloRetryRequests from 4433-4436 (SID 1000003; Zeek ssl_history contains "j")
fail_any = (est == 0) | ((F.has_tls == 0) & (F.zero_client_bytes == 1))
hrr = z.ssl_history.fillna("").str.contains("j")
failed = ((z.dport.isin({4434, 4435, 4436}) & fail_any) | (z.dport.isin({4433, 4434, 4435, 4436}) & hrr)).astype(int).values
for win in (60, 600):
    cnt, fails, ports = np.zeros(len(z)), np.zeros(len(z)), np.zeros(len(z))
    buf = defaultdict(deque); nfail = defaultdict(int); pc = defaultdict(lambda: defaultdict(int))
    for i, (src, ts, port) in enumerate(zip(z.src, z.ts, z.dport)):
        q = buf[src]; q.append((ts, port, failed[i])); nfail[src] += failed[i]
        if failed[i]:
            pc[src][port] += 1
        while q and q[0][0] < ts - win:
            _, p0, f0 = q.popleft(); nfail[src] -= f0
            if f0:
                pc[src][p0] -= 1
                if pc[src][p0] == 0:
                    del pc[src][p0]
        cnt[i] = len(q); fails[i] = nfail[src]; ports[i] = len(pc[src])
    F[f"src_conn_{win}s"], F[f"src_fail_{win}s"], F[f"src_failports_{win}s"] = cnt, fails, ports

# QSOC rules translated to per-connection logic
port = z.dport
rules = {
    "QSOC-01": port.isin(PQC_STRICT) & ((F.curve_classical == 1) | (est == 0)),
    "QSOC-05": (off == 1) & (F.curve_classical == 1) & port.isin(PQC_PORTS),
    "QSOC-06": port.isin(PQC_PORTS) & (est == 1) & (F.curve_classical == 1),
    "Suricata-1000004..7": port.isin(PQC_PORTS) & z.last_alert.isin(FAIL_ALERTS),
    "QSOC-07": (F.src_fail_600s >= 10) & (F.src_failports_600s >= 2),
    "QSOC-08": F.src_conn_600s >= 1000,
    "QSOC-09": port.isin(PQC_PORTS) & (z.resp_bytes.fillna(0) == 0) & z.history.fillna("").str.startswith("Sh"),
    "QSOC-10": (F.curve_classical == 1) & ((z.orig_bytes.fillna(0) + z.resp_bytes.fillna(0)) > 1e6),
}
rule_flag = np.zeros(len(z), dtype=bool)
for r in rules.values():
    rule_flag |= r.values
z["rule_flag"] = rule_flag.astype(int)

X = F.values.astype(float); y = z.y.values
# Isolation Forest: train on the first 60% (by time) of benign traffic only
ben_idx = np.where(y == 0)[0]
cut = ben_idx[int(len(ben_idx) * 0.6)]
train_if = (y == 0) & (np.arange(len(z)) < cut)
test_mask = ~train_if
iso = IsolationForest(n_estimators=300, random_state=SEED, n_jobs=-1).fit(X[train_if])
if_score = -iso.score_samples(X)
if_thr = np.percentile(if_score[train_if], 99)
z["if_flag"] = (if_score > if_thr).astype(int)

# Random Forest: cap each technique at 600 rows for training (stops the 45k-row flood dominating)
pool = z[test_mask & (z.technique != "attacker-other")].copy()   # unlabelled attacker rows are not used for training
sample = pool.sample(frac=1, random_state=SEED).groupby("technique").head(600)
counts = sample.technique.value_counts()
rare = sample.index[sample.technique.isin(counts[counts < 3].index)]          # e.g. A6 is a single session
rest = sample.drop(rare)
tr, te = train_test_split(rest.index, test_size=0.3, random_state=SEED, stratify=rest.technique)
te = np.concatenate([te, rare])                                              # rare attacks: test only
rf = RandomForestClassifier(n_estimators=300, random_state=SEED, n_jobs=-1, class_weight="balanced")
rf.fit(X[tr], y[tr])
rf_score = rf.predict_proba(X)[:, 1]
z["rf_flag"] = (rf_score >= 0.5).astype(int)
rf_eval = np.zeros(len(z), dtype=bool); rf_eval[te] = True
rf_eval |= test_mask & ~np.isin(np.arange(len(z)), sample.index)   # all unseen rows too

# ablation: same RF without the per-source behaviour features (pure per-connection view)
conn_cols = [i for i, c in enumerate(F.columns) if not c.startswith("src_")]
rf2 = RandomForestClassifier(n_estimators=300, random_state=SEED, n_jobs=-1, class_weight="balanced").fit(X[tr][:, conn_cols], y[tr])
rf2_score = rf2.predict_proba(X[:, conn_cols])[:, 1]
z["rf2_flag"] = (rf2_score >= 0.5).astype(int)

resA = {
    "rows": int(len(z)), "benign": int((y == 0).sum()), "attack": int((y == 1).sum()),
    "IsolationForest": metrics(y[test_mask], z.if_flag[test_mask], if_score[test_mask]),
    "RandomForest": metrics(y[rf_eval], z.rf_flag[rf_eval], rf_score[rf_eval]),
    "RandomForest_conn_only": metrics(y[rf_eval], z.rf2_flag[rf_eval], rf2_score[rf_eval]),
    "QSOC_rules": metrics(y[test_mask], z.rule_flag[test_mask]),
    "notes": "benign traffic = three internal client personas (scripted mixed client, office/browser-like, legacy classical-only); attacker-other rows (connectivity checks) are excluded from training but kept in testing",
}
per = []
for t, g in z[test_mask].groupby("technique"):
    gi = g.index
    per.append(dict(technique=t, rows=len(g),
                    IsolationForest=round(z.if_flag[gi].mean(), 4),
                    RandomForest=round(z.rf_flag[gi[np.isin(gi, np.where(rf_eval)[0])]].mean(), 4) if rf_eval[gi].any() else None,
                    RF_conn_only=round(z.rf2_flag[gi[np.isin(gi, np.where(rf_eval)[0])]].mean(), 4) if rf_eval[gi].any() else None,
                    QSOC_rules=round(z.rule_flag[gi].mean(), 4)))
per = pd.DataFrame(per)

# leave-one-attack-out: can the RF recognise an attack type it never saw in training?
loao = []
for t in sorted(set(sample.technique) - {"benign", "attacker-other"}):
    trn = [i for i in tr if z.technique[i] != t]
    idx = z.index[(z.technique == t) & test_mask]
    m = RandomForestClassifier(n_estimators=200, random_state=SEED, n_jobs=-1, class_weight="balanced").fit(X[trn], y[trn])
    m2 = RandomForestClassifier(n_estimators=200, random_state=SEED, n_jobs=-1, class_weight="balanced").fit(X[trn][:, conn_cols], y[trn])
    loao.append(dict(technique=t, unseen_recall=round(float((m.predict_proba(X[idx])[:, 1] >= 0.5).mean()), 4),
                     unseen_recall_conn_only=round(float((m2.predict_proba(X[idx][:, conn_cols])[:, 1] >= 0.5).mean()), 4)))
loao = pd.DataFrame(loao)
per = per.merge(loao, on="technique", how="left").rename(columns={"unseen_recall": "RF_unseen_type", "unseen_recall_conn_only": "RFconn_unseen_type"})
per.to_csv(os.path.join(OUT, "lab_per_technique.csv"), index=False)

# ------------------------------------------------------------------ Part B: CIC-PQC_OAV
d = pd.read_csv(os.path.join(DATA, "ml_features_and_labels.csv"))
man = pd.read_csv(os.path.join(DATA, "scenario_manifest.csv"))
man["key"] = man.ID.str.replace(r"\.pcap$", "", regex=True)
d = d.merge(man[["key", "subtype"]], left_on="ID", right_on="key", how="left")
feat = [c for c in d.columns if c not in ("label", "split", "taxonomy", "ID", "key", "subtype")]
Xc = d[feat].astype(float).fillna(-1).values; yc = d.label.values
trn_n = (d.split == "train") & (yc == 0); tst = (d.split == "test").values

iso_c = IsolationForest(n_estimators=300, random_state=SEED, n_jobs=-1).fit(Xc[trn_n.values])
sc_if = -iso_c.score_samples(Xc); thr_c = np.percentile(sc_if[trn_n.values], 99)
f_if = (sc_if > thr_c).astype(int)
rf_c = RandomForestClassifier(n_estimators=300, random_state=SEED, n_jobs=-1, class_weight="balanced")
rf_c.fit(Xc[(d.split == "train").values], yc[(d.split == "train").values])
sc_rf = rf_c.predict_proba(Xc)[:, 1]; f_rf = (sc_rf >= 0.5).astype(int)

nrm = d[trn_n]
def out3(col):
    mu, sd = nrm[col].mean(), nrm[col].std()
    return (d[col] - mu).abs() > 3 * sd
rule_c = ((d["e9_conn_outcome_Failure"] == 1) | (d["e9_conn_outcome_Incomplete"] == 1)          # QSOC-01/02
          | (d["e8_proto_context_TLSv1.2_or_older"] == 1)                                       # QSOC-03
          | out3("e2_client_record_len") | out3("e2c_total_bytes")).astype(int).values         # QSOC-04
resB = {
    "rows": int(len(d)), "test_rows": int(tst.sum()),
    "IsolationForest": metrics(yc[tst], f_if[tst], sc_if[tst]),
    "RandomForest": metrics(yc[tst], f_rf[tst], sc_rf[tst]),
    "QSOC_rules": metrics(yc[tst], rule_c[tst]),
}
perc = []
for st, g in d[tst].groupby("subtype"):
    gi = g.index.values
    perc.append(dict(subtype=st, rows=len(g), IsolationForest=round(f_if[gi].mean(), 4),
                     RandomForest=round(f_rf[gi].mean(), 4), QSOC_rules=round(rule_c[gi].mean(), 4)))
pd.DataFrame(perc).to_csv(os.path.join(OUT, "cic_per_subtype.csv"), index=False)
hyb = d[d["e1_alg_suite_Unknown(0x11ec)"] == 1]
resB["note_0x11ec"] = {"rows_with_X25519MLKEM768_codepoint": int(len(hyb)),
                       "share_labelled_anomaly": round(float(hyb.label.mean()), 4) if len(hyb) else None}

json.dump({"lab": resA, "cic": resB}, open(os.path.join(OUT, "results.json"), "w"), indent=2)

# ROC chart
fig, ax = plt.subplots(1, 2, figsize=(11, 4.6))
for a, (title, yy, s_if, s_rf, rl) in zip(ax, [
        ("QuantumSOC lab data", y[test_mask], if_score[test_mask], rf_score[test_mask], z.rule_flag[test_mask]),
        ("CIC-PQC_OAV (test split)", yc[tst], sc_if[tst], sc_rf[tst], rule_c[tst])]):
    for name, s, col in [("Isolation Forest", s_if, "#2a6fdb"), ("Random Forest", s_rf, "#1b9e77")]:
        fpr, tpr, _ = roc_curve(yy, s); a.plot(fpr, tpr, color=col, label=f"{name} (AUC {roc_auc_score(yy, s):.3f})")
    mm = metrics(yy, rl); a.scatter([mm["FPR"]], [mm["recall"]], color="#d95f02", zorder=5, label="QSOC rules")
    a.axvline(0.167, ls=":", color="grey"); a.text(0.175, 0.05, "Roy et al. FPR 16.7%", color="grey", fontsize=8)
    a.plot([0, 1], [0, 1], ls="--", color="#bbbbbb", lw=0.8)
    a.set_title(title); a.set_xlabel("False positive rate"); a.set_ylabel("True positive rate"); a.legend(loc="lower right", fontsize=8)
plt.tight_layout(); plt.savefig(os.path.join(OUT, "e3_roc.png"), dpi=160)
print(json.dumps({"lab": resA, "cic": resB}, indent=2))
print(per.to_string(index=False))
print(pd.DataFrame(perc).to_string(index=False))
