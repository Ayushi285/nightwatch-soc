#!/usr/bin/env python3
"""Build the dashboard data file (data.js) from Wazuh alerts.

    python3 export_alerts.py --sample              # labelled sample data, no lab needed
    python3 export_alerts.py --indexer https://localhost:9200 --user admin --password ... --hours 24

Real mode queries the Wazuh indexer (OpenSearch) for wazuh-alerts-* in the time window and keeps
only the fields the dashboard shows. Output is a JS file so index.html also opens from file://.
"""

from __future__ import annotations

import argparse
import base64
import json
import random
import ssl
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).parent

# (rule id, level, description, mitre id, tactic, src, playbook)
SCENARIO = [
    ("100120", 8, "Suricata: port scan from 172.30.0.66", "T1046", "Discovery", "suricata", "PB-04"),
    ("5760", 5, "sshd: authentication failed", "T1110.001", "Credential Access", "sshd", "PB-01"),
    ("100100", 10, "SSH brute force: 8+ failures from same source in 60s", "T1110.001", "Credential Access", "wazuh", "PB-01"),
    ("100101", 14, "Successful SSH login after brute force (deploy)", "T1078", "Initial Access", "wazuh", "PB-01"),
    ("31103", 6, "Web: SQL injection attempt", "T1190", "Initial Access", "apache", "PB-02"),
    ("100110", 12, "SQL injection returned HTTP 200", "T1190", "Initial Access", "wazuh", "PB-02"),
    ("100111", 12, "Path traversal: /etc/passwd requested", "T1190", "Initial Access", "wazuh", "PB-02"),
    ("100102", 12, "New local user created: svc-backup", "T1136.001", "Persistence", "wazuh", "PB-03"),
    ("100103", 13, "User added to sudo group: svc-backup", "T1098", "Privilege Escalation", "wazuh", "PB-03"),
    ("100104", 11, "FIM: /home/deploy/.ssh/authorized_keys modified", "T1098.004", "Persistence", "syscheck", "PB-03"),
    ("100105", 15, "Possible web shell: /var/www/html/.status.php", "T1505.003", "Persistence", "syscheck", "PB-03"),
    ("100121", 14, "Suricata: DNS lookup of known C2 domain malware-c2.example", "T1071.004", "Command and Control", "suricata", "PB-04"),
    ("100200", 10, "Listening ports changed: 0.0.0.0:31337 opened", "T1571", "Command and Control", "wazuh", "PB-04"),
    ("591", 9, "Log file size reduced: /var/log/auth.log", "T1070.002", "Defense Evasion", "wazuh", "PB-03"),
]


def sample() -> dict:
    rnd = random.Random(7)
    start = datetime(2026, 11, 28, 14, 2, tzinfo=timezone.utc)
    alerts, t = [], start
    for rid, lvl, desc, mitre, tactic, src, pb in SCENARIO:
        n = {"5760": 46, "31103": 23, "100120": 3}.get(rid, 1)
        for _ in range(n):
            t += timedelta(seconds=rnd.randint(1, 4) if n > 1 else rnd.randint(25, 140))
            alerts.append({"ts": t.isoformat(), "rule": rid, "level": lvl, "desc": desc, "mitre": mitre,
                           "tactic": tactic, "source": src, "agent": "web01", "srcip": "172.30.0.66", "playbook": pb})
    # background noise so the chart is not empty before the attack
    for i in range(90):
        nt = start - timedelta(seconds=rnd.randint(30, 3600))
        alerts.append({"ts": nt.isoformat(), "rule": rnd.choice(["5501", "5502", "530", "2902"]), "level": 3,
                       "desc": rnd.choice(["PAM: login session opened", "PAM: login session closed",
                                           "ossec: agent keepalive", "dpkg: package installed"]),
                       "mitre": "", "tactic": "", "source": "wazuh", "agent": rnd.choice(["web01", "wazuh.manager"]),
                       "srcip": "", "playbook": ""})
    return build(alerts, sample=True)


def build(alerts: list[dict], sample: bool) -> dict:
    alerts.sort(key=lambda a: a["ts"])
    sev = lambda l: "critical" if l >= 13 else "high" if l >= 10 else "medium" if l >= 6 else "low"
    for a in alerts:
        a["severity"] = sev(a["level"])
    incidents = []
    attack = [a for a in alerts if a["level"] >= 10]
    if attack:
        incidents.append({
            "id": "INC-2026-014", "title": "web01 compromised: brute force to persistence and C2",
            "severity": "critical", "status": "Escalated to L2", "host": "web01", "attacker": "172.30.0.66",
            "first": attack[0]["ts"], "last": attack[-1]["ts"], "alerts": len([a for a in alerts if a["srcip"]]),
            "techniques": sorted({a["mitre"] for a in alerts if a["mitre"]}),
            "chain": [a["desc"] for a in attack],
        })
    return {
        "sample": sample, "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "agents": [{"name": "web01", "ip": "172.30.0.10", "os": "Ubuntu 24.04", "status": "active"},
                   {"name": "wazuh.manager", "ip": "172.30.0.2", "os": "Amazon Linux 2023", "status": "active"}],
        "alerts": alerts, "incidents": incidents,
        "by_tactic": Counter(a["tactic"] for a in alerts if a["tactic"]),
        "by_rule": Counter(f'{a["rule"]} {a["desc"]}' for a in alerts if a["level"] >= 6).most_common(8),
    }


def from_indexer(url: str, user: str, pw: str, hours: int) -> dict:
    q = {"size": 5000, "sort": [{"timestamp": "asc"}],
         "query": {"range": {"timestamp": {"gte": f"now-{hours}h"}}}}
    req = urllib.request.Request(f"{url}/wazuh-alerts-*/_search", data=json.dumps(q).encode(), method="POST",
                                 headers={"Content-Type": "application/json",
                                          "Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()})
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE  # lab self-signed cert
    hits = json.load(urllib.request.urlopen(req, context=ctx))["hits"]["hits"]
    alerts = []
    for h in hits:
        s = h["_source"]; r = s.get("rule", {}); m = r.get("mitre", {})
        alerts.append({"ts": s["timestamp"], "rule": r.get("id", ""), "level": int(r.get("level", 0)),
                       "desc": r.get("description", ""), "mitre": (m.get("id") or [""])[0],
                       "tactic": (m.get("tactic") or [""])[0], "source": s.get("decoder", {}).get("name", ""),
                       "agent": s.get("agent", {}).get("name", ""), "srcip": s.get("data", {}).get("srcip", ""),
                       "playbook": ""})
    return build(alerts, sample=False)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", action="store_true")
    ap.add_argument("--indexer", default="https://localhost:9200")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default="")
    ap.add_argument("--hours", type=int, default=24)
    ap.add_argument("--out", type=Path, default=HERE / "data.js")
    a = ap.parse_args()
    data = sample() if a.sample else from_indexer(a.indexer, a.user, a.password, a.hours)
    a.out.write_text("window.SOC_DATA = " + json.dumps(data, indent=1) + ";\n")
    print(f"{a.out}: {len(data['alerts'])} alerts, {len(data['incidents'])} incidents, sample={data['sample']}")


if __name__ == "__main__":
    main()
