#!/usr/bin/env python3
"""QuantumSOC CBOM builder: CycloneDX 1.6 cryptographic bill of materials per server.

Combines two evidence sources:
  * observed  - what Zeek saw actually negotiated (ssl.log groups, ssh.log KEX + host key)
  * collected - the certificate chain from the active scanner (certs.log), because TLS 1.3
                encrypts certificates and a passive sensor cannot see them
Usage: python3 build_cbom.py [--assets qsoc_assets.csv] [--zeek ~/qsoc-logs/zeek]
                             [--certs ~/qsoc-logs/cbom/certs.log] [--host 10.10.2.10] [--out qsoc-cbom.cdx.json]
Standard library only.
"""
import argparse, csv, json, os, re, uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone

# name -> (primitive, nist quantum level, classical bits, pq-safe, parameter set / curve)
ALGS = {
    "x25519mlkem768":      ("kem", 3, 128, True,  "X25519+ML-KEM-768"),
    "secp256r1mlkem768":   ("kem", 3, 128, True,  "P-256+ML-KEM-768"),
    "secp384r1mlkem1024":  ("kem", 5, 192, True,  "P-384+ML-KEM-1024"),
    "mlkem512":            ("kem", 1, 128, True,  "ML-KEM-512"),
    "mlkem768":            ("kem", 3, 192, True,  "ML-KEM-768"),
    "mlkem1024":           ("kem", 5, 256, True,  "ML-KEM-1024"),
    "x25519":              ("key-agree", 0, 128, False, "x25519"),
    "x448":                ("key-agree", 0, 224, False, "x448"),
    "secp256r1":           ("key-agree", 0, 128, False, "P-256"),
    "secp384r1":           ("key-agree", 0, 192, False, "P-384"),
    "mlkem768x25519-sha256":   ("kem", 3, 128, True, "X25519+ML-KEM-768"),
    "sntrup761x25519-sha512":  ("kem", 0, 128, True, "X25519+sntrup761"),
    "sntrup761x25519-sha512@openssh.com": ("kem", 0, 128, True, "X25519+sntrup761"),
    "curve25519-sha256":   ("key-agree", 0, 128, False, "x25519"),
    "curve25519-sha256@libssh.org": ("key-agree", 0, 128, False, "x25519"),
    "ecdh-sha2-nistp256":  ("key-agree", 0, 128, False, "P-256"),
}
PQ_SIG = re.compile(r"ml-?dsa|slh-?dsa|falcon|dilithium|sphincs", re.I)

def sig_info(name, bits):
    n = (name or "unknown").lower()
    if PQ_SIG.search(n):
        lvl = 2 if "44" in n else 5 if "87" in n else 3
        return ("signature", lvl, {2: 128, 3: 192, 5: 256}[lvl], True, name)
    if "rsa" in n:
        cls = 128 if (bits or 0) >= 3072 else 112
        return ("signature", 0, cls, False, f"RSA-{bits}" if bits else name)
    if "ecdsa" in n or "ec" == n[:2]:
        return ("signature", 0, 128, False, name)
    if "ed25519" in n:
        return ("signature", 0, 128, False, "Ed25519")
    return ("signature", 0, None, False, name)

def read_jsonl(path):
    out = []
    if path and os.path.exists(path):
        with open(path, errors="replace") as f:
            for line in f:
                line = line.strip()
                if line.startswith("{"):
                    try: out.append(json.loads(line))
                    except ValueError: pass
    return out

def iso(openssl_date):
    try:
        return datetime.strptime(" ".join(openssl_date.split()), "%b %d %H:%M:%S %Y %Z") \
                       .replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, AttributeError):
        return None

def main():
    home = os.path.expanduser("~")
    ap = argparse.ArgumentParser()
    ap.add_argument("--assets", default="/vagrant/splunk/TA-qsoc/lookups/qsoc_assets.csv")
    ap.add_argument("--zeek", default=f"{home}/qsoc-logs/zeek")
    ap.add_argument("--certs", default=f"{home}/qsoc-logs/cbom/certs.log")
    ap.add_argument("--host", default="10.10.2.10")
    ap.add_argument("--out", default=f"{home}/qsoc-logs/cbom/qsoc-cbom.cdx.json")
    a = ap.parse_args()

    assets = {int(r["port"]): r for r in csv.DictReader(open(a.assets, encoding="utf-8-sig"))}

    # observed key exchange (Zeek). QUIC sessions never show established=true, so count any
    # session where the server's chosen group is known.
    kex, offered_pq, downgrades, legacy = defaultdict(Counter), Counter(), Counter(), Counter()
    tmin, tmax = None, None
    def classical(name):
        return not ALGS.get(name.lower(), ("", 0, 0, False, ""))[3]
    for r in read_jsonl(os.path.join(a.zeek, "ssl.log")):
        p = r.get("id.resp_p")
        if r.get("id.resp_h") == a.host and p in assets and r.get("curve"):
            kex[p][r["curve"]] += 1
            ts = r.get("ts")
            if isinstance(ts, (int, float)):
                tmin = ts if tmin is None else min(tmin, ts); tmax = ts if tmax is None else max(tmax, ts)
            if r.get("client_offered_pqc"): offered_pq[p] += 1
            if classical(r["curve"]):
                if r.get("client_offered_pqc") and assets[p].get("expected_pqc") == "yes": downgrades[p] += 1
                else: legacy[p] += 1
    hostkeys = defaultdict(Counter)
    for r in read_jsonl(os.path.join(a.zeek, "ssh.log")):
        p = r.get("id.resp_p")
        if r.get("id.resp_h") == a.host and p in assets and r.get("kex_alg"):
            kex[p][r["kex_alg"]] += 1
            if r.get("host_key_alg"): hostkeys[p][r["host_key_alg"]] += 1
            if classical(r["kex_alg"]):
                if r.get("client_offered_pqc") and assets[p].get("expected_pqc") == "yes": downgrades[p] += 1
                else: legacy[p] += 1

    # collected certificates: keep the newest scan per port
    certs, newest = defaultdict(list), {}
    for r in read_jsonl(a.certs):
        if r.get("status") != "ok": continue
        p = r["port"]
        if r["ts"] > newest.get(p, ""): newest[p], certs[p] = r["ts"], []
        if r["ts"] == newest[p]: certs[p].append(r)

    components, services, deps, refs, summary = [], [], [], {}, []

    def alg_ref(name, info):
        key = "alg:" + info[4]
        if key not in refs:
            prim, lvl, cls, pq, pset = info
            ap_ = {"primitive": prim, "parameterSetIdentifier": pset,
                   "nistQuantumSecurityLevel": lvl,
                   "cryptoFunctions": ["encapsulate", "decapsulate"] if prim == "kem"
                                      else ["sign", "verify"] if prim == "signature" else ["keygen"]}
            if cls: ap_["classicalSecurityLevel"] = cls
            components.append({"type": "cryptographic-asset", "bom-ref": key, "name": pset,
                               "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap_},
                               "properties": [{"name": "qsoc:quantum_safe", "value": str(pq).lower()}]})
            refs[key] = pq
        return key

    for port in sorted(assets):
        asset = assets[port]
        obs = kex.get(port, Counter())
        total = sum(obs.values())
        dep = []
        pq_sessions = 0
        for name, cnt in obs.items():
            info = ALGS.get(name.lower(), ("key-agree", 0, None, False, name))
            dep.append(alg_ref(name, info))
            if info[3]: pq_sessions += cnt
        share = (pq_sessions / total) if total else 0.0

        chain = sorted(certs.get(port, []), key=lambda c: c["depth"])
        auth_pq, sig_names = None, []
        for c in chain:
            sref = alg_ref(c["sig_alg"], sig_info(c["sig_alg"], c.get("key_bits")))
            cref = f"cert:{c['sha256'][:16]}"
            if cref not in refs:
                cp = {"subjectName": c["subject"], "issuerName": c["issuer"],
                      "signatureAlgorithmRef": sref, "certificateFormat": "X.509"}
                if iso(c["not_before"]): cp["notValidBefore"] = iso(c["not_before"])
                if iso(c["not_after"]): cp["notValidAfter"] = iso(c["not_after"])
                components.append({"type": "cryptographic-asset", "bom-ref": cref, "name": c["subject"] or cref,
                                   "cryptoProperties": {"assetType": "certificate", "certificateProperties": cp},
                                   "properties": [{"name": "qsoc:chain_depth", "value": str(c["depth"])},
                                                  {"name": "qsoc:key_algorithm", "value": c["key_alg"]},
                                                  {"name": "qsoc:key_bits", "value": str(c.get("key_bits"))},
                                                  {"name": "qsoc:self_signed", "value": str(c["self_signed"]).lower()},
                                                  {"name": "qsoc:sha256", "value": c["sha256"]}]})
                refs[cref] = c["pqc_sig"]
            dep.append(cref)
            sig_names.append(c["sig_alg"])
        if chain:
            auth_pq = all(c["pqc_sig"] for c in chain)
        for hk in hostkeys.get(port, {}):
            dep.append(alg_ref(hk, sig_info(hk, None)))
            auth_pq = False if auth_pq is None else auth_pq and bool(PQ_SIG.search(hk))
            sig_names.append(hk)

        kex_state = "none observed" if total == 0 else "PQ" if share >= 0.95 else "partial" if share > 0 else "classical"
        auth_txt = "" if auth_pq else "; authentication quantum-vulnerable"
        if total == 0:
            status = "no traffic observed"
        elif kex_state == "PQ":
            status = "quantum-safe (key exchange + authentication)" if auth_pq \
                     else "HNDL-protected, authentication quantum-vulnerable"
        elif downgrades[port] == 0 and share > 0:
            status = (f"PQC enforced for capable clients ({legacy[port]} legacy-client sessions classical)"
                      + auth_txt)
        elif kex_state == "partial":
            status = (f"DOWNGRADES: {downgrades[port]} PQC-capable clients got classical"
                      + (f", {legacy[port]} legacy" if legacy[port] else "") + auth_txt)
        else:
            status = "quantum-vulnerable" + ("" if asset.get("expected_pqc") == "yes" else " (classical by policy)")
        if asset.get("expected_pqc") == "yes" and downgrades[port] and total:
            status += "; below PQC policy"

        proto = "ssh" if asset["service"] == "ssh" else "tls"
        pref = f"svc:{port}"
        pcomp = {"type": "cryptographic-asset", "bom-ref": f"proto:{port}", "name": f"{proto.upper()} on {a.host}:{port}",
                 "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                     "type": proto, "version": "1.3" if proto == "tls" else "2.0", "cryptoRefArray": sorted(set(dep))}}}
        components.append(pcomp)
        services.append({"bom-ref": pref, "name": asset["role"],
                         "endpoints": [f"{'ssh' if proto == 'ssh' else 'https'}://{a.host}:{port}"],
                         "properties": [
                             {"name": "qsoc:policy", "value": asset.get("policy", "")},
                             {"name": "qsoc:expected_pqc", "value": asset.get("expected_pqc", "")},
                             {"name": "qsoc:observed_sessions", "value": str(total)},
                             {"name": "qsoc:pq_kex_share", "value": f"{share:.3f}"},
                             {"name": "qsoc:clients_offering_pq", "value": str(offered_pq.get(port, 0))},
                             {"name": "qsoc:kex_state", "value": kex_state},
                             {"name": "qsoc:downgraded_sessions", "value": str(downgrades[port])},
                             {"name": "qsoc:legacy_client_sessions", "value": str(legacy[port])},
                             {"name": "qsoc:authentication_pq", "value": str(auth_pq).lower()},
                             {"name": "qsoc:quantum_status", "value": status}]})
        deps.append({"ref": pref, "dependsOn": [f"proto:{port}"]})
        deps.append({"ref": f"proto:{port}", "dependsOn": sorted(set(dep))})
        top = ", ".join(f"{k} {v}" for k, v in obs.most_common(2)) or "-"
        pqc_exp = asset.get("expected_pqc") == "yes"
        summary.append((port, total, f"{share:.0%}" if total else "-", downgrades[port] if pqc_exp else "-",
                        legacy[port] if pqc_exp else "-",
                        "/".join(dict.fromkeys(sig_names)) or "-", status))

    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
           "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "tools": {"components": [{"type": "application", "name": "QuantumSOC build_cbom.py", "version": "1.1"}]},
                        "properties": [{"name": "qsoc:observation_window", "value": "OBSWIN"}],
                        "component": {"type": "application", "bom-ref": "qsoc-dmz", "name": "QuantumSOC DMZ services"}},
           "components": components, "services": services, "dependencies": deps}
    win_txt = "-" if not tmin else (datetime.fromtimestamp(tmin, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") + "/" +
                                    datetime.fromtimestamp(tmax, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    bom["metadata"]["properties"][0]["value"] = win_txt
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w") as f:
        json.dump(bom, f, indent=2)

    win = "-"
    if tmin:
        f = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M")
        win = f"{f(tmin)} to {f(tmax)} UTC"
    print(f"Observation window (Zeek ssl.log): {win}\n")
    print(f"{'port':<5} {'sess':>5} {'PQ%':>5} {'dgr':>4} {'leg':>4}  {'auth':<24} status")
    for s in summary:
        print(f"{s[0]:<5} {s[1]:>5} {s[2]:>5} {s[3]:>4} {s[4]:>4}  {s[5][:24]:<24} {s[6]}")
    print("dgr = client offered PQC but got classical (downgrade); leg = legacy client that never offered PQC;"
          " '-' = server is classical by policy")
    print(f"\nCBOM: {a.out}  ({len(components)} crypto components, {len(services)} services)")

if __name__ == "__main__":
    main()
