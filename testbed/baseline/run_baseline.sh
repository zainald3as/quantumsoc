#!/usr/bin/env bash
# QuantumSOC #9: what does an off-the-shelf SOC see? Replays all recorded lab pcaps through
#   1. stock Suricata 7 + ET Open ruleset (no QSOC rules)
#   2. stock Zeek with the default "local" policy (no QSOC scripts)
# Output in ~/qsoc-baseline; summary by summarize.py. Usage: bash run_baseline.sh
set -e
B=$HOME/qsoc-baseline; P=$HOME/qsoc-logs/pcap
mkdir -p "$B/suri-lib" "$B/suri-out" "$B/zeek-out"
echo "pcaps: $(ls "$P" | wc -l) files, $(du -sh "$P" | cut -f1)"

echo "[1/3] downloading ET Open rules (suricata-update)"
docker run --rm -v "$B/suri-lib":/var/lib/suricata jasonish/suricata:7.0 suricata-update --no-test --no-reload -q
echo "      rules: $(sudo grep -c "^alert" "$B/suri-lib/rules/suricata.rules")"

echo "[2/3] stock Suricata over all pcaps"
rm -rf "$B/suri-out"/*
docker run --rm -v "$B/suri-lib":/var/lib/suricata -v "$P":/pcap:ro -v "$B/suri-out":/out jasonish/suricata:7.0 \
  suricata -r /pcap -k none -l /out --set outputs.1.eve-log.types.0=alert >/dev/null 2>&1 || true
echo "      eve.json: $(wc -l < "$B/suri-out/eve.json" 2>/dev/null || echo 0) lines"

echo "[3/3] stock Zeek (default local policy) over all pcaps"
rm -rf "$B/zeek-out"/*
docker run --rm -v "$P":/pcap:ro -v "$B/zeek-out":/out zeek/zeek:lts bash -c '
  for f in /pcap/*; do d=/out/$(basename "$f"); mkdir -p "$d"; (cd "$d" && zeek -C -r "$f" local LogAscii::use_json=T 2>/dev/null); done'
echo "      done: $(ls "$B/zeek-out" | wc -l) pcaps"
python3 "$(dirname "$0")/summarize.py" "$B"
