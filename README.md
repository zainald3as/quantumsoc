# QuantumSOC

**A quantum-ready SOC framework that checks whether post-quantum cryptography is actually *delivered* on the network — and alerts when it silently isn't.**

Capstone project (CSEC 490, RIT Dubai, 2026) by Zain Aldaas and Zahra Ibrahim.

---

## The problem

Organisations are enabling hybrid post-quantum key exchange (X25519MLKEM768, RFC 10024) to protect traffic against *harvest now, decrypt later*. But a server that **supports** PQC can still complete a handshake on **classical X25519** — no error, no log line, no warning on either side. Standard SOC tooling does not report which key-exchange group a connection really used, so these *silent downgrades* go unnoticed.

## Main finding

One character in the nginx configuration decides whether a PQC-capable client is silently downgraded (nginx + OpenSSL 3.5):

| Config | Client supports hybrid but sends an X25519 key share | Result |
|---|---|---|
| `ssl_ecdh_curve X25519MLKEM768:X25519;` (colon) | Server accepts the classical share | **10/10 silently classical** |
| `ssl_ecdh_curve X25519MLKEM768/X25519;` (tuple, OpenSSL 3.5+) | Server sends a HelloRetryRequest | **Hybrid every time** |

Reported to NGINX: [nginx/documentation#2522](https://github.com/nginx/documentation/issues/2522).

## Key results

- **Detection:** offered-vs-negotiated Zeek logic flagged **38/38** silent downgrades in the lab and **5/5** over QUIC/HTTP/3; the public `zeek-pqc` package flagged 0/38.
- **Machine learning:** Random Forest recall 95.3% on held-out attack episodes, but **71.6% on unseen attack types** — rules stay the primary detector.
- **Performance:** hybrid key exchange ≈ **1.3× ECDSA** server CPU per handshake (2.60 ms vs 2.01 ms).
- **Readiness Score:** server ranking identical under all **81** tested weightings (±25% per weight).
- **Containment:** SOAR-lite blocks external attackers automatically and holds internal users for analyst approval.

## Architecture

| Component | What it does | Where |
|---|---|---|
| **E2** PQC testbed | 8 TLS 1.3 profiles (classical, ML-KEM, hybrid, nginx colon/tuple) + 2 SSH servers in four Docker segments behind an edge firewall | `testbed/`, `Vagrantfile` |
| Network sensors | Zeek offered-vs-negotiated detection; Suricata signatures SID 1000001–1000007 | `testbed/zeek/`, `testbed/suricata/` |
| **E1** SIEM | Splunk parsing (TA-qsoc), asset lookup, 12 correlation alerts (QSOC-01…12), dashboard | `splunk/` |
| **E3** ML | Random Forest / Isolation Forest vs rules; generalisation tests (grouped, temporal, leave-one-attack-out) | `ml/` |
| **E4** Readiness Score | 0–100 per server: key exchange 40, no downgrades 25, signature 20, protocol 15; CycloneDX 1.6 CBOM | `testbed/cbom/`, `splunk/` |
| SOAR-lite | Webhook service: cases + time-limited firewall blocks | `soar/qsoc_soar.py` |
| Attacks | A1–A10, A10-Q (QUIC), A11 (TLS proxy), SSH downgrade — each writes ground truth | `testbed/attacks/`, `testbed/proxy/` |

Diagrams: `docs/figures/diagrams/` (architecture, deployment, sequence, activity — `.drawio` sources included).

## Repository layout

```
Vagrantfile, ansible/        Ubuntu 22.04 server VM (VirtualBox + Docker)
testbed/                     servers, firewall, attacks, clients, sensors, benchmarks, CBOM, egress scan
splunk/                      TA-qsoc (props/transforms/lookup) and dashboard
soar/                        SOAR-lite containment service
ml/                          E3 / E3b experiments and results
release/                     portable packages: Zeek (zkg), Suricata rules, Sigma rules
docs/                        command log, setup notes, figures and diagrams
```

## Use the detection in your own SOC

```bash
zkg install https://github.com/zainald3as/zeek-qsoc-pqc
```

Portable Suricata rules and Sigma rules are in `release/`. See `release/README.md`.

## Reproducing the lab

1. `vagrant up` (Ubuntu 22.04, 8 GB RAM) — provisions Docker.
2. Build the OpenSSL 3.3 + oqs-provider image from `testbed/Dockerfile`; start the servers with `testbed/handshake_logger.sh`.
3. Create the four Docker networks and containers, then apply `testbed/firewall.sh`.
4. Install TA-qsoc in Splunk and forward the Zeek, Suricata and SOAR logs.

Every command, error and fix is recorded step by step in `docs/QuantumSOC_Command_Log.docx`; `docs/testbed-setup.md` covers the base testbed.

## Responsible use

The attack scripts are for **isolated lab use only**, against systems you own or are authorised to test. Secrets, certificates, keys and packet captures are deliberately not included.

## License

BSD 3-Clause — see [LICENSE](LICENSE).
