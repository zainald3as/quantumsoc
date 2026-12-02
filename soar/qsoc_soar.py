#!/usr/bin/env python3
"""QuantumSOC SOAR-lite: automatic containment for high-confidence PQC downgrade alerts.

Splunk alerts (QSOC-05, QSOC-09, QSOC-11) call this webhook. It reads the attacker IP from the
alert's first result, checks it against an allow-list of blockable networks, inserts a DROP rule
at the top of the DOCKER-USER chain (so the attacker can no longer reach any DMZ service), and
removes the rule again after BLOCK_SECONDS. Every action is written as one JSON line to
~/qsoc-logs/soar/actions.log, which the forwarder sends to Splunk (sourcetype qsoc:soar).

Run on the VM:  sudo nohup python3 /vagrant/soar/qsoc_soar.py > /dev/null 2>&1 &
"""
import ipaddress, json, os, subprocess, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer

LISTEN = ("10.10.4.1", 9999)                      # SOC-segment gateway: reachable only from Splunk's network
BLOCK_SECONDS = int(os.environ.get("BLOCK_SECONDS", "300"))
LOG = "/home/vagrant/qsoc-logs/soar/actions.log"
BLOCKABLE = [ipaddress.ip_network(n) for n in ("10.10.1.0/24", "10.10.3.0/24", "192.168.56.0/24")]
NEVER = {ipaddress.ip_address(a) for a in ("192.168.56.1", "192.168.56.10", "10.10.2.10", "10.10.3.1", "10.10.1.1")}
FIELDS = ("src", "attacker", "id.orig_h", "src_ip")
active, lock = {}, threading.Lock()


def log(**kv):
    kv["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    with open(LOG, "a") as f:
        f.write(json.dumps(kv) + "\n")


def iptables(action, ip):
    return subprocess.run(["iptables", action, "DOCKER-USER"] + (["1"] if action == "-I" else []) +
                          ["-s", ip, "-m", "comment", "--comment", "qsoc-soar", "-j", "DROP"],
                          capture_output=True, text=True).returncode == 0


def unblock(ip, alert):
    with lock:
        if active.pop(ip, None) is not None:
            ok = iptables("-D", ip)
            log(action="unblock", ip=ip, alert=alert, ok=ok)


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
        if ip in NEVER or not any(ip in n for n in BLOCKABLE):
            log(action="refused", ip=str(ip), alert=alert, reason="outside blockable networks or protected host")
            return self.reply(403, "refused")
        with lock:
            already = str(ip) in active
            if not already:
                ok = iptables("-I", str(ip))
                active[str(ip)] = time.time()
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
