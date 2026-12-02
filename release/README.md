# QuantumSOC detection content (v1.0.0)

Reusable detections for post-quantum (ML-KEM) TLS and SSH, from the QuantumSOC capstone lab.

| Folder | What | Use |
|---|---|---|
| `zeek-qsoc-pqc/` | Zeek package (offered-vs-negotiated downgrade detection) | `zkg install` or `zeek -r file.pcap ./zeek-qsoc-pqc/scripts` |
| `suricata/` | 7 signatures (SIDs 1000001–1000007) + variables | add `qsoc-vars.yaml` values to `suricata.yaml`, load `qsoc-pqc.rules` |
| `sigma/rules`, `sigma/correlations` | 10 Sigma rules (7 base rules + 3 correlations) for Zeek logs | `sigma convert -t <backend> rules correlations` |
| `sigma/splunk_converted.spl` | the same rules already converted for Splunk | paste into saved searches |

## Sigma mapping to the lab alerts

| Lab alert | Sigma |
|---|---|
| QSOC-03 legacy TLS on PQC endpoint | `qsoc_03_legacy_tls_on_pqc_endpoint` |
| QSOC-05 silent TLS downgrade | `qsoc_05_tls_pqc_downgrade` (needs the Zeek package) |
| QSOC-06 classical session on PQC endpoint | `qsoc_06_classical_session_on_pqc_endpoint` |
| QSOC-07 reconnaissance | correlation `qsoc_07_pqc_endpoint_recon` (value_count of ports ≥ 2) |
| QSOC-08 handshake flood | correlation `qsoc_08_pqc_handshake_flood` (≥ 1000 in 10 min) |
| QSOC-09 PQC fallback | correlation `qsoc_09_pqc_fallback` (temporal: silent abort + classical) |
| QSOC-11 SSH downgrade | `qsoc_11_ssh_pqc_downgrade` (needs the Zeek package) |
| QSOC-10 HNDL exposure | not expressible in Sigma (needs a conn.log + ssl.log join); see the Splunk SPL in the main repo |

Edit the port lists (4434, 4435, 4436, 4439, 4440 are the lab's PQC servers) to your own PQC-expected servers.

Validated with sigma-cli 4.1.0 (`sigma check`: 0 errors, 0 issues) and converted with pySigma-backend-splunk.
