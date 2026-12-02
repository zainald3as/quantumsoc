#!/usr/bin/env python3
"""Summarise the stock-SOC baseline: which alerts/notices involve the lab attackers?"""
import glob, json, os, sys
from collections import Counter
B = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/qsoc-baseline")
ATT = {"192.168.56.101": "Kali", "10.10.1.66": "attacker"}

def jl(path):
    for line in open(path, errors="replace"):
        try: yield json.loads(line)
        except ValueError: pass

sig, sig_att = Counter(), Counter()
eve = os.path.join(B, "suri-out", "eve.json")
if os.path.exists(eve):
    for r in jl(eve):
        if r.get("event_type") != "alert": continue
        name = r["alert"]["signature"]
        sig[name] += 1
        if r.get("src_ip") in ATT or r.get("dest_ip") in ATT: sig_att[name] += 1
note, note_att, conns_att, ssl_att = Counter(), Counter(), 0, Counter()
for f in glob.glob(os.path.join(B, "zeek-out", "*", "notice.log")):
    for r in jl(f):
        note[r.get("note")] += 1
        if r.get("src") in ATT or r.get("dst") in ATT or r.get("id.orig_h") in ATT: note_att[r.get("note")] += 1
for f in glob.glob(os.path.join(B, "zeek-out", "*", "ssl.log")):
    for r in jl(f):
        if r.get("id.orig_h") in ATT:
            ssl_att[r.get("curve") or "none"] += 1

print("\n=== Stock Suricata + ET Open ===")
print(f"alerts total: {sum(sig.values())}, involving attackers: {sum(sig_att.values())}")
for k, v in sig_att.most_common(15): print(f"  {v:>7}  {k}")
print("\n=== Stock Zeek (default local policy) ===")
print(f"notices total: {sum(note.values())}, involving attackers: {sum(note_att.values())}")
for k, v in note_att.most_common(15): print(f"  {v:>7}  {k}")
print(f"attacker TLS sessions in ssl.log by negotiated group (logged, but no alert): "
      + ", ".join(f"{k} {v}" for k, v in ssl_att.most_common(6)))
