#!/usr/bin/env python3
"""Would SOAR-lite have blocked a legitimate user? (review point D)
Replays the three containment rules (QSOC-05, QSOC-09; QSOC-11 is SSH and not in this export)
plus the non-containing QSOC rules over every labelled connection in the E3 lab data, and
groups firing connections into 5-minute alert windows per source (the saved-search schedule),
which is what would reach the webhook. Usage: python3 containment_fp.py <data_dir> <out_dir>"""
import os, sys, json
import numpy as np, pandas as pd
HERE = os.path.dirname(os.path.abspath(__file__)); DATA, OUT = sys.argv[1], sys.argv[2]; os.makedirs(OUT, exist_ok=True)
src = open(os.path.join(HERE, "e3_ml_vs_rules.py")).read().split("X = F.values.astype(float); y = z.y.values")[0]
g = {"__name__": "e3"}; argv = sys.argv; sys.argv = [argv[0], DATA, os.path.join(OUT, "_tmp")]
exec(compile(src, "e3_ml_vs_rules.py", "exec"), g); sys.argv = argv
z, rules = g["z"], g["rules"]
PERSONA = {"10.10.3.20": "Scripted mixed client", "10.10.3.21": "Office / browser-like", "10.10.3.22": "Legacy classical-only"}
CONTAIN = ["QSOC-05", "QSOC-09"]
z["window"] = (z.ts // 300).astype(int)
rows = []
for name, r in rules.items():
    f = r.values
    for who, m in [("benign", z.technique == "benign"), ("attack (labelled)", ~z.technique.isin(["benign", "attacker-other"]))]:
        m = m.values
        rows.append(dict(rule=name, contains=name in CONTAIN, population=who, connections=int(m.sum()),
                         firing_connections=int((f & m).sum()),
                         alert_windows=int(z[f & m].groupby(["src", "window"]).ngroups),
                         sources=int(z[f & m].src.nunique())))
R = pd.DataFrame(rows)
ben = z[z.technique == "benign"]
anyc = np.zeros(len(z), bool)
for k in CONTAIN: anyc |= rules[k].values
per = []
for ip, d in ben.groupby("src"):
    idx = d.index.values
    per.append(dict(source=ip, persona=PERSONA.get(ip, "?"), connections=len(d),
                    hours=round((d.ts.max() - d.ts.min()) / 3600, 1),
                    would_be_blocked_windows=int(z.loc[idx][anyc[idx]].groupby("window").ngroups),
                    any_QSOC_alert_connections=int(np.any([rules[k].values[idx] for k in rules], axis=0).sum())))
P = pd.DataFrame(per)
att = z[~z.technique.isin(["benign", "attacker-other"])]
justified = int(z[anyc & ~z.technique.isin(["benign"]).values].groupby(["src", "window"]).ngroups)
wrongful = int(z[anyc & (z.technique == "benign").values].groupby(["src", "window"]).ngroups)
summary = dict(containment_alert_windows_on_attackers=justified, containment_alert_windows_on_benign=wrongful,
               benign_connections=int(len(ben)), benign_hours=round((ben.ts.max() - ben.ts.min()) / 3600, 1))
R.to_csv(os.path.join(OUT, "containment_fp_by_rule.csv"), index=False); P.to_csv(os.path.join(OUT, "containment_fp_by_persona.csv"), index=False)
json.dump(summary, open(os.path.join(OUT, "containment_fp_summary.json"), "w"), indent=2)
pd.set_option("display.width", 200); print(R.to_string(index=False)); print(P.to_string(index=False)); print(summary)
