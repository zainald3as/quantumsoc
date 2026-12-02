#!/usr/bin/env python3
"""A11 evidence: key exchange on both legs of the TLS-inspecting proxy, as seen by Zeek.
Leg 1 (client -> proxy) : internal egress sensor (~/qsoc-logs/zeek-internal/ssl.log)
Leg 2 (proxy -> server) : DMZ sensor            (~/qsoc-logs/zeek/ssl.log)
Usage: python3 a11_zeek_view.py <epoch_start>"""
import json, os, sys
from collections import Counter
cut = float(sys.argv[1]) if len(sys.argv) > 1 else 0
home = os.path.expanduser("~")
names = {"10.10.3.41": "client", "10.10.3.50": "squid-old", "10.10.3.51": "squid-new", "10.10.2.10": "server"}
def rows(path):
    if not os.path.exists(path): return
    for line in open(path, errors="replace"):
        try: r = json.loads(line)
        except ValueError: continue
        if r.get("ts", 0) >= cut and (r.get("id.orig_h") in names): yield r
for label, path in (("LEG 1  client -> proxy   (internal sensor)", f"{home}/qsoc-logs/zeek-internal/ssl.log"),
                    ("LEG 2  proxy  -> server  (DMZ sensor)", f"{home}/qsoc-logs/zeek/ssl.log")):
    c = Counter()
    for r in rows(path):
        c[(names.get(r["id.orig_h"]), names.get(r["id.resp_h"], r["id.resp_h"]), r["id.resp_p"], r.get("curve") or "none",
           r.get("established"), r.get("client_offered_pqc"))] += 1
    print(f"\n{label}")
    print(f"{'from':<10} {'to':<12} {'port':>5}  {'group':<16} {'estab':<6} {'offered_pqc':<11} count")
    for k, v in sorted(c.items(), key=lambda kv: (str(kv[0][0]), kv[0][2])):
        print(f"{k[0]:<10} {k[1][:12]:<12} {k[2]:>5}  {k[3]:<16} {str(k[4]):<6} {str(k[5]):<11} {v}")
