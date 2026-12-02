#!/usr/bin/env python3
"""QuantumSOC attack A4: malformed hybrid (X25519MLKEM768) key shares.

Hand-builds TLS 1.3 ClientHellos whose X25519MLKEM768 key share is corrupted
in different ways, sends each to the target and records how the server reacts
(which TLS alert it returns). Our own fuzzer: Python standard library only.

Usage: python3 a4_malformed_keyshare.py <target_ip> <port> [repeats]
Ground truth -> ~/qsoc/gt/ground_truth_kali.csv (or $GT); source IP from $SRC.
MITRE ATT&CK: T1499 (Endpoint DoS) / input-validation probing of the PQC stack.
"""
import datetime, os, socket, struct, sys

T = sys.argv[1]
P = int(sys.argv[2])
N = int(sys.argv[3]) if len(sys.argv) > 3 else 3
GT = os.environ.get("GT", os.path.expanduser("~/qsoc/gt/ground_truth_kali.csv"))
SRC = os.environ.get("SRC", "192.168.56.101")

HYBRID = 0x11EC  # X25519MLKEM768: 1184-byte ML-KEM-768 encapsulation key + 32-byte X25519 share
GOOD_LEN = 1216
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
ALERTS = {10: "unexpected_message", 40: "handshake_failure", 47: "illegal_parameter",
          50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
          80: "internal_error", 109: "missing_extension", 110: "unsupported_extension"}


def ext(etype, data):
    return struct.pack("!HH", etype, len(data)) + data


def client_hello(share):
    entry = struct.pack("!HH", HYBRID, len(share)) + share
    exts = (ext(0x002B, b"\x02\x03\x04")                          # supported_versions: TLS 1.3
            + ext(0x000A, b"\x00\x04\x11\xec\x00\x1d")             # supported_groups: hybrid, x25519
            + ext(0x000D, b"\x00\x06\x09\x05\x04\x03\x08\x04")     # sig algs: ML-DSA-65, ECDSA, RSA-PSS
            + ext(0x0033, struct.pack("!H", len(entry)) + entry))  # key_share (the corrupted part)
    body = (b"\x03\x03" + os.urandom(32)                          # legacy_version + random
            + b"\x20" + os.urandom(32)                            # session id
            + b"\x00\x06\x13\x01\x13\x02\x13\x03"                 # TLS 1.3 cipher suites
            + b"\x01\x00"                                         # no compression
            + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def probe(pkt):
    try:
        s = socket.create_connection((T, P), timeout=5)
    except OSError as e:
        return f"connect-failed:{e.__class__.__name__}"
    s.sendall(pkt)
    data = b""
    try:
        while len(data) < 43:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    finally:
        s.close()
    if len(data) >= 7 and data[0] == 0x15:
        return "alert:" + ALERTS.get(data[6], str(data[6]))
    if len(data) >= 43 and data[0] == 0x16 and data[5] == 0x02:
        # HelloRetryRequest = ServerHello carrying a fixed "random" value (RFC 8446 4.1.3)
        if data[11:43] == HRR_RANDOM:
            return "hello-retry-request"
        return "server-hello(accepted)"
    return "no-response" if not data else "other"


CASES = {
    "random-1216":   lambda: os.urandom(GOOD_LEN),          # right length, invalid ML-KEM key (FIPS 203 modulus check)
    "truncated-1215": lambda: os.urandom(GOOD_LEN - 1),
    "oversized-1217": lambda: os.urandom(GOOD_LEN + 1),
    "x25519-size-32": lambda: os.urandom(32),               # classical-sized share labelled as hybrid
    "empty-0":       lambda: b"",
    "all-zero-1216": lambda: bytes(GOOD_LEN),               # zero ML-KEM key + low-order X25519 point
}

now = lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
os.makedirs(os.path.dirname(GT), exist_ok=True)
for name, make in CASES.items():
    start = now()
    results = [probe(client_hello(make())) for _ in range(N)]
    end = now()
    with open(GT, "a") as f:
        f.write(f"{start},{end},A4,malformed-keyshare-{name},{SRC},{T},{P},{N},attack\n")
    print(f"{name:15s} -> {', '.join(sorted(set(results)))}  ({N} attempts)")
