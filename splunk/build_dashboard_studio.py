#!/usr/bin/env python3
"""Builds the QuantumSOC Splunk Dashboard Studio definitions (dark + light).

Writes splunk/quantumsoc_studio_dark.json and splunk/quantumsoc_studio_light.json.
Paste one into Dashboard Studio > Edit > Source. Each version links to the other
(top-right), which acts as the dark/light toggle.
Usage: python splunk/build_dashboard_studio.py splunk
"""
import json, os, sys

OUT = sys.argv[1] if len(sys.argv) > 1 else "splunk"
APP = "/en-US/app/search/"

THEMES = {
    "dark": dict(bg="#0F1420", card="#171E2C", ink="#EFEFEF", ink2="#9C9C9C", line="#2A3344",
                 hybrid="#338CED", classical="#E76624", pure="#00A888", other="#6B7280",
                 g_downgrade="#338CED", g_abuse="#E76624", g_exposure="#00A888", g_hygiene="#D28E05",
                 bar="#338CED", other_id="quantumsoc_light", other_label="Light view"),
    "light": dict(bg="#F4F6FA", card="#FFFFFF", ink="#191919", ink2="#666666", line="#D9DEE7",
                  hybrid="#257DE0", classical="#F47230", pure="#00B894", other="#9C9C9C",
                  g_downgrade="#257DE0", g_abuse="#F47230", g_exposure="#00B894", g_hygiene="#F2A600",
                  bar="#257DE0", other_id="quantumsoc_dark", other_label="Dark view"),
}

T = {"earliest": "$global_time.earliest$", "latest": "$global_time.latest$"}

SEARCHES = {
    "ds_pqc_share": """index=qsoc sourcetype=zeek:ssl sensor=dmz curve=*
| eval p=if(match(curve,"MLKEM"),1,0) | stats avg(p) as share | eval share=round(share*100,1)""",
    "ds_downgrades": """index=qsoc sourcetype=zeek:notice sensor=dmz note IN ("QSOC::PQC_Downgrade","QSOC::SSH_PQC_Downgrade")
| lookup qsoc_assets port AS p OUTPUT expected_pqc | where expected_pqc="yes" | stats count""",
    "ds_alerts": """index=_internal sourcetype=scheduler savedsearch_name="QSOC-*" result_count>0 | stats count""",
    "ds_hndl": """index=qsoc sensor=dmz (sourcetype=zeek:conn OR sourcetype=zeek:ssl)
| stats values(kex_type) as kex sum(orig_bytes) as o sum(resp_bytes) as r by uid
| where kex="Classical" | stats sum(eval(o+r)) as b | eval MB=round(b/1000000,1) | fields MB""",
    "ds_readiness": """| savedsearch "QSOC-E4 Quantum Readiness Score"
| table port sig readiness grade downgrades""",
    "ds_readiness_bar": """| savedsearch "QSOC-E4 Quantum Readiness Score"
| eval server=port." (".sig.")" | table server readiness | sort - readiness""",
    "ds_kex_time": """index=qsoc sourcetype=zeek:ssl sensor=dmz
| eval kex=case(curve="X25519MLKEM768","Hybrid", match(curve,"^MLKEM"),"Pure ML-KEM", curve="x25519","Classical", true(),"Failed / none")
| timechart span=15m count by kex""",
    "ds_alert_time": """index=_internal sourcetype=scheduler savedsearch_name="QSOC-*" result_count>0
| eval id=substr(savedsearch_name,1,7)
| eval category=case(in(id,"QSOC-01","QSOC-05","QSOC-06","QSOC-09","QSOC-11"),"Downgrade", in(id,"QSOC-02","QSOC-07","QSOC-08"),"Recon / abuse", id="QSOC-10","HNDL exposure", true(),"TLS hygiene")
| timechart span=30m count by category""",
    "ds_server_kex": """index=qsoc sourcetype=zeek:ssl sensor=dmz id.resp_p=$sel_port$
| eval kex=case(curve="X25519MLKEM768","Hybrid", match(curve,"^MLKEM"),"Pure ML-KEM", curve="x25519","Classical", true(),"Failed / none")
| stats count by kex""",
    "ds_server_events": """index=qsoc ((sourcetype=zeek:notice sensor=dmz p=$sel_port$) OR (sourcetype=suricata:eve event_type=alert (src_port=$sel_port$ OR dest_port=$sel_port$)))
| eval attacker=if(sourcetype="suricata:eve", if(match(dest_ip,"^10\\.10\\.2\\."), src_ip, dest_ip), src)
| eval detection=coalesce(note, 'alert.signature')
| stats count as events latest(_time) as last_seen by attacker detection | convert ctime(last_seen) | sort - events""",
    "ds_attackers": """index=qsoc ((sourcetype=zeek:notice sensor=dmz) OR (sourcetype=suricata:eve event_type=alert))
| eval attacker=if(sourcetype="suricata:eve", if(match(dest_ip,"^10\\.10\\.2\\."), src_ip, dest_ip), src)
| eval detection=coalesce(note, 'alert.signature')
| stats count as events dc(detection) as detection_types by attacker | sort - events | head 8""",
    "ds_hndl_server": """index=qsoc sensor=dmz (sourcetype=zeek:conn OR sourcetype=zeek:ssl)
| stats values(kex_type) as kex sum(orig_bytes) as o sum(resp_bytes) as r values(id.resp_p) as port by uid
| where kex="Classical" | stats count as sessions sum(eval(o+r)) as bytes by port
| eval classical_MB=round(bytes/1000000,2) | fields port sessions classical_MB | sort - classical_MB""",
    "ds_open_cases": """index=qsoc sourcetype=qsoc:case earliest=-30d
| stats latest(status) as status by case_id | where status!="closed" | stats count""",
    "ds_cases": """index=qsoc sourcetype=qsoc:case earliest=-30d
| stats latest(status) as status max(alert_count) as alerts latest(_time) as updated by case_id alert severity attacker target
| convert ctime(updated) | sort - updated | head 8""",
    "ds_certs": """index=qsoc sourcetype=qsoc:cert status=ok depth=0 earliest=-30d
| stats latest(sig_alg) as signature latest(key_bits) as bits latest(pqc_sig) as pqc_sig by port
| lookup qsoc_assets port OUTPUT role expected_pqc
| eval status=case(pqc_sig="true","PQC signature (ML-DSA)", expected_pqc="yes","Classical on PQC server (QSOC-12)", true(),"Classical by policy")
| table port role signature bits status | sort port""",
    "ds_egress_share": """index=qsoc sourcetype=qsoc:egress scan_version=2 reachable=true earliest=-90d
| stats latest(pqc_hybrid) as pqc by site
| stats count as sites sum(eval(if(pqc="true",1,0))) as pqc_sites | eval share=round(100*pqc_sites/sites,1) | fields share""",
    "ds_egress_missing": """index=qsoc sourcetype=qsoc:egress scan_version=2 reachable=true earliest=-90d
| stats latest(pqc_hybrid) as pqc latest(tls_version) as tls latest(run) as last_scan by site
| where pqc="false" | eval reason=if(tls="TLSv1.2","TLS 1.2 only: no hybrid possible","TLS 1.3 but classical key exchange")
| table site tls reason last_scan | sort tls site""",
    "ds_outbound": """index=qsoc sourcetype=zeek:ssl sensor="internal-egress" isnotnull(server_name)
| stats count as sessions latest(curve) as key_exchange by server_name
| eval posture=if(match(key_exchange,"MLKEM"),"PQC hybrid","Classical") | sort posture server_name""",
}


def build(name, c):
    ds = {k: {"type": "ds.search", "name": k, "options": {"query": q, "queryParameters": T}} for k, q in SEARCHES.items()}
    kex_colors = {"Hybrid": c["hybrid"], "Pure ML-KEM": c["pure"], "Classical": c["classical"], "Failed / none": c["other"]}
    cat_colors = {"Downgrade": c["g_downgrade"], "Recon / abuse": c["g_abuse"],
                  "HNDL exposure": c["g_exposure"], "TLS hygiene": c["g_hygiene"]}
    card = {"backgroundColor": c["card"]}

    def single(src, title, under, unit=""):
        o = dict(card, majorColor=c["ink"], underLabel=under, trendDisplay="off", sparklineDisplay="off")
        if unit:
            o.update(unit=unit, unitPosition="after")
        return {"type": "splunk.singlevalue", "title": title, "dataSources": {"primary": src}, "options": o}

    def table(src, title, desc="", drill=False):
        v = {"type": "splunk.table", "title": title, "dataSources": {"primary": src},
             "options": dict(card, count=10, showInternalFields=False)}
        if desc:
            v["description"] = desc
        if drill:
            v["eventHandlers"] = [{"type": "drilldown.setToken",
                                   "options": {"tokens": [{"token": "sel_port", "key": "row.port.value"}]}}]
        return v

    viz = {
        "viz_header": {"type": "splunk.markdown", "options": {
            "markdown": "Live post-quantum posture, downgrade detection, response and quantum readiness  ·  Zeek + Suricata + QSOC-01…12 + SOAR-lite",
            "fontColor": c["ink2"], "fontSize": "default"}},
        "viz_pqc": single("ds_pqc_share", "PQC-protected sessions", "of DMZ TLS + QUIC sessions used ML-KEM", "%"),
        "viz_cases": single("ds_open_cases", "Open SOC cases", "SOAR-lite cases not yet closed (last 30 days)"),
        "viz_dg": single("ds_downgrades", "Silent downgrades on PQC servers", "client offered PQC, server chose classical (TLS + SSH)"),
        "viz_alerts": single("ds_alerts", "QSOC alert firings", "scheduled runs that returned results"),
        "viz_hndl": single("ds_hndl", "HNDL exposure", "carried over classical key exchange", "MB"),
        "viz_ready_bar": {"type": "splunk.bar", "title": "Quantum Readiness Score (E4)",
                          "description": "0–100 from observed traffic + certificate inventory",
                          "dataSources": {"primary": "ds_readiness_bar"},
                          "options": dict(card, seriesColors=[c["bar"]], legendDisplay="off",
                                          xAxisTitleVisibility="hide", yAxisTitleText="Readiness",
                                          yAxisMin=0, yAxisMax=100, dataValuesDisplay="all")},
        "viz_ready_tbl": table("ds_readiness", "Readiness details", "Click a server to inspect it below", drill=True),
        "viz_kex_time": {"type": "splunk.column", "title": "Key exchange negotiated over time (DMZ)",
                         "dataSources": {"primary": "ds_kex_time"},
                         "options": dict(card, stackMode="stacked", seriesColorsByField=kex_colors,
                                         xAxisTitleVisibility="hide", yAxisTitleText="TLS sessions", legendPlacement="top")},
        "viz_alert_time": {"type": "splunk.column", "title": "QSOC alert firings by category",
                           "dataSources": {"primary": "ds_alert_time"},
                           "options": dict(card, stackMode="stacked", seriesColorsByField=cat_colors,
                                           xAxisTitleVisibility="hide", yAxisTitleText="Alert firings", legendPlacement="top")},
        "viz_server_title": {"type": "splunk.markdown", "options": {
            "markdown": "### Server detail — port $sel_port$\nPick a server in the readiness table or the dropdown above.",
            "fontColor": c["ink"]}},
        "viz_server_kex": {"type": "splunk.pie", "title": "Key exchange on this server",
                           "dataSources": {"primary": "ds_server_kex"},
                           "options": dict(card, seriesColorsByField=kex_colors, showDonutHole=True, labelDisplay="valuesAndPercentage")},
        "viz_server_events": table("ds_server_events", "Detections on this server"),
        "viz_attackers": table("ds_attackers", "Top attacking sources"),
        "viz_hndl_srv": table("ds_hndl_server", "HNDL exposure by server", "Classical sessions and data volume"),
        "viz_outbound": table("ds_outbound", "Outbound posture — real websites", "Egress sensor, internal clients"),
        "viz_sec2": {"type": "splunk.markdown", "options": {
            "markdown": "### Response, certificate inventory and egress\nSOAR-lite cases, active certificate scan (TLS 1.3 hides certificates from sensors) and the weekly egress PQC scan.",
            "fontColor": c["ink"]}},
        "viz_case_tbl": table("ds_cases", "Case queue (SOAR-lite)", "opened → contained → pending-review / needs-analyst"),
        "viz_certs": table("ds_certs", "Server certificates (QSOC-12)", "Latest active scan, leaf certificate"),
        "viz_egress": single("ds_egress_share", "Popular sites delivering hybrid PQC", "reachable sites in the latest weekly egress scan", "%"),
        "viz_egress_tbl": table("ds_egress_missing", "Sites still classical", "From the internal network (weekly scan)"),
    }

    W = 1440
    pos = [
        ("viz_header", 20, 20, 1400, 50),
        ("viz_pqc", 20, 90, 264, 140), ("viz_dg", 304, 90, 264, 140), ("viz_alerts", 588, 90, 264, 140),
        ("viz_hndl", 872, 90, 264, 140), ("viz_cases", 1156, 90, 264, 140),
        ("viz_ready_bar", 20, 250, 640, 330), ("viz_ready_tbl", 680, 250, 740, 330),
        ("viz_kex_time", 20, 600, 700, 320), ("viz_alert_time", 740, 600, 680, 320),
        ("viz_server_title", 20, 940, 1400, 60),
        ("viz_server_kex", 20, 1005, 460, 320), ("viz_server_events", 500, 1005, 920, 320),
        ("viz_attackers", 20, 1345, 460, 320), ("viz_hndl_srv", 500, 1345, 440, 320), ("viz_outbound", 960, 1345, 460, 320),
        ("viz_sec2", 20, 1685, 1400, 60),
        ("viz_case_tbl", 20, 1750, 840, 320), ("viz_certs", 880, 1750, 540, 320),
        ("viz_egress", 20, 2090, 340, 320), ("viz_egress_tbl", 380, 2090, 1040, 320),
    ]
    structure = [{"item": k, "type": "block", "position": {"x": x, "y": y, "w": w, "h": h}} for k, x, y, w, h in pos]

    return {
        "title": "QuantumSOC — Post-Quantum Operations",
        "description": "QuantumSOC capstone SOC dashboard v2 (Zain Alda'as & Zahra Ibrahim): nginx, QUIC, cases, certificates, egress",
        "dataSources": ds,
        "visualizations": viz,
        "inputs": {
            "input_time": {"type": "input.timerange", "title": "Time range",
                           "options": {"token": "global_time", "defaultValue": "-24h@h,now"}},
            "input_server": {"type": "input.dropdown", "title": "Server",
                             "options": {"token": "sel_port", "defaultValue": "4436", "items": [
                                 {"label": f"{p} – {n}", "value": str(p)} for p, n in
                                 [(4435, "Hybrid"), (4434, "Pure ML-KEM"), (4436, "Mixed"), (4433, "RSA-2048"),
                                  (4437, "ECDSA P-256"), (4438, "RSA-3072"),
                                  (4439, "nginx colon list"), (4440, "nginx tuple list")]]}},
        },
        "defaults": {"dataSources": {"ds.search": {"options": {"queryParameters": T}}}},
        "layout": {"type": "absolute",
                   "options": {"width": W, "height": 2430, "display": "auto-scale", "backgroundColor": c["bg"]},
                   "structure": structure,
                   "globalInputs": ["input_time", "input_server"]},
    }


os.makedirs(OUT, exist_ok=True)
for name, c in THEMES.items():
    path = os.path.join(OUT, f"quantumsoc_studio_{name}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(build(name, c), f, indent=2, ensure_ascii=False)
    print("wrote", path)
