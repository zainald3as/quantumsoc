#!/usr/bin/env python3
"""QuantumSOC SOAR-lite: automatic containment for high-confidence PQC downgrade alerts.

Splunk alerts (QSOC-05, QSOC-09, QSOC-11) call this webhook. It reads the attacker IP from the
alert's first result, checks it against an allow-list of blockable networks, inserts a DROP rule
at the top of the DOCKER-USER chain (so the attacker can no longer reach any DMZ service), and
removes the rule again after BLOCK_SECONDS. Every action is written as one JSON line to
~/qsoc-logs/soar/actions.log, which the forwarder sends to Splunk (sourcetype qsoc:soar).

Case management (v2): every alert opens or updates a case in ~/qsoc-logs/soar/cases.log
(sourcetype qsoc:case). Repeats of the same alert for the same attacker within CASE_WINDOW join the
open case. Lifecycle: open -> contained (blocked) -> pending-review (auto-released), or
needs-analyst when the IP may not be blocked (protected host) or is an internal user (10.10.3.0/24:
analyst approval required, review point D). QSOC_DRYRUN=1 skips iptables (for testing).

Run on the VM:  sudo nohup python3 /vagrant/soar/qsoc_soar.py > /dev/null 2>&1 &
"""
import ipaddress, json, os, subprocess, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer

LISTEN = (os.environ.get("QSOC_SOAR_HOST", "10.10.4.1"), int(os.environ.get("QSOC_SOAR_PORT", "9999")))                      # SOC-segment gateway: reachable only from Splunk's network
BLOCK_SECONDS = int(os.environ.get("BLOCK_SECONDS", "300"))
LOG = os.environ.get("QSOC_SOAR_LOG", "/home/vagrant/qsoc-logs/soar/actions.log")
CASES = os.path.join(os.path.dirname(LOG), "cases.log")
CASE_WINDOW = int(os.environ.get("CASE_WINDOW", "3600"))
DRYRUN = os.environ.get("QSOC_DRYRUN") == "1"
PLAYBOOK = {   # alert prefix -> (severity, MITRE ATT&CK, what the analyst should check)
    "QSOC-05": ("high", "T1562.010", "Silent TLS downgrade on a PQC server: check server group config (':' vs '/'), middleboxes, client"),
    "QSOC-09": ("high", "T1562.010", "PQC fallback after silent aborts: look for a middlebox dropping large ClientHellos"),
    "QSOC-11": ("high", "T1562.010", "SSH downgrade: check sshd KexAlgorithms on the server and the client offer"),
}
TARGET_FIELDS = ("dst", "dest_ip", "id.resp_h")
PORT_FIELDS = ("p", "id.resp_p", "dport", "port", "dest_port")
DEFAULT_TARGET = os.environ.get("QSOC_DEFAULT_TARGET", "10.10.2.10")   # QSOC-09 results carry only the port
BLOCKABLE = [ipaddress.ip_network(n) for n in ("10.10.1.0/24", "192.168.56.0/24")]   # external attacker networks: automatic block
ANALYST_ONLY = [ipaddress.ip_network(n) for n in ("10.10.3.0/24",)]   # internal users: case opened, analyst approves any block
NEVER = {ipaddress.ip_address(a) for a in ("192.168.56.1", "192.168.56.10", "10.10.2.10", "10.10.3.1", "10.10.1.1")}
FIELDS = ("src", "attacker", "id.orig_h", "src_ip")
active, lock = {}, threading.Lock()
cases, case_seq = {}, [0]          # (ip, alert) -> case dict


def case_event(case, event, **kv):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z", "case_id": case["id"],
           "event": event, "status": case["status"], "alert": case["alert"], "severity": case["severity"],
           "mitre": case["mitre"], "attacker": case["attacker"], "target": case["target"],
           "alert_count": case["count"]}
    rec.update(kv)
    os.makedirs(os.path.dirname(CASES), exist_ok=True)
    with open(CASES, "a") as f:
        f.write(json.dumps(rec) + "\n")


def first(result, names):
    v = next((result[f] for f in names if result.get(f)), None)
    return v[0] if isinstance(v, list) else v


def open_or_update_case(ip, alert, result):
    """Return (case, is_new). Caller holds lock."""
    key, now = (ip, alert), time.time()
    c = cases.get(key)
    if c and now - c["last"] < CASE_WINDOW:
        c["count"] += 1; c["last"] = now
        case_event(c, "alert_repeat")
        return c, False
    case_seq[0] += 1
    sev, mitre, hint = next((v for k, v in PLAYBOOK.items() if alert.startswith(k)),
                            ("medium", "-", "Review the alert evidence"))
    tgt, port = first(result, TARGET_FIELDS), first(result, PORT_FIELDS)
    c = {"id": f"QSOC-{time.strftime('%Y%m%d', time.gmtime())}-{case_seq[0]:04d}", "alert": alert,
         "severity": sev, "mitre": mitre, "attacker": ip,
         "target": f"{tgt or DEFAULT_TARGET}:{port or '?'}", "count": 1, "last": now, "status": "open"}
    cases[key] = c
    evidence = {k: result.get(k) for k in ("role", "count", "message", "msg", "first_seen", "last_seen",
                                           "silent_aborts", "classical_ok") if result.get(k) is not None}
    case_event(c, "opened", analyst_hint=hint, evidence=evidence)
    return c, True


def log(**kv):
    kv["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    with open(LOG, "a") as f:
        f.write(json.dumps(kv) + "\n")


def iptables(action, ip):
    if DRYRUN:
        return True
    return subprocess.run(["iptables", action, "DOCKER-USER"] + (["1"] if action == "-I" else []) +
                          ["-s", ip, "-m", "comment", "--comment", "qsoc-soar", "-j", "DROP"],
                          capture_output=True, text=True).returncode == 0


def unblock(ip, alert):
    with lock:
        if active.pop(ip, None) is not None:
            ok = iptables("-D", ip)
            log(action="unblock", ip=ip, alert=alert, ok=ok)
            for c in cases.values():
                if c["attacker"] == ip and c["status"] == "contained":
                    c["status"] = "pending-review"
                    case_event(c, "released", note=f"auto-unblocked after {BLOCK_SECONDS}s; analyst review required")


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)) or 0)
        try:
            data = json.loads(body or b"{}")
        except ValueError:
            data = {}
        alert = str(data.get("search_name", "unknown"))[:80]
        result = data.get("result") or {}
        raw = next((result[f] for f in FIELDS if result.get(f)), None)
        if isinstance(raw, list):
            raw = raw[0]
        try:
            ip = ipaddress.ip_address(str(raw).strip())
        except ValueError:
            log(action="ignored", reason="no valid IP in alert result", alert=alert)
            return self.reply(400, "no valid IP")
        with lock:
            case, new = open_or_update_case(str(ip), alert, result)
        if any(ip in n for n in ANALYST_ONLY) and ip not in NEVER:
            log(action="held_for_analyst", ip=str(ip), alert=alert, reason="internal user network: no automatic block")
            with lock:
                if case["status"] == "open":
                    case["status"] = "needs-analyst"
                    case_event(case, "containment_held", reason="internal user network: analyst approval required before blocking")
            return self.reply(202, "held for analyst approval")
        if ip in NEVER or not any(ip in n for n in BLOCKABLE):
            log(action="refused", ip=str(ip), alert=alert, reason="outside blockable networks or protected host")
            with lock:
                if case["status"] == "open":
                    case["status"] = "needs-analyst"
                    case_event(case, "containment_refused", reason="protected host or outside blockable networks")
            return self.reply(403, "refused")
        with lock:
            already = str(ip) in active
            if not already:
                ok = iptables("-I", str(ip))
                active[str(ip)] = time.time()
            if not already and ok and case["status"] in ("open", "pending-review"):
                case["status"] = "contained"
                case_event(case, "contained", action=f"DOCKER-USER DROP for {BLOCK_SECONDS}s")
        if already:
            log(action="already_blocked", ip=str(ip), alert=alert)
            return self.reply(200, "already blocked")
        log(action="block", ip=str(ip), alert=alert, ok=ok, seconds=BLOCK_SECONDS)
        threading.Timer(BLOCK_SECONDS, unblock, args=(str(ip), alert)).start()
        self.reply(200, f"blocked {ip} for {BLOCK_SECONDS}s")

    def reply(self, code, msg):
        self.send_response(code); self.end_headers(); self.wfile.write(msg.encode())

    def log_message(self, *a):            # keep stdout quiet; actions go to the JSON log
        pass


if __name__ == "__main__":
    log(action="start", listen=f"{LISTEN[0]}:{LISTEN[1]}", block_seconds=BLOCK_SECONDS)
    HTTPServer(LISTEN, Handler).serve_forever()
