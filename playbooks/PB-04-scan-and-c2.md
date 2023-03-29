# PB-04 Network scan and command and control

| Field | Value |
|---|---|
| Triggers | Suricata 9000001 / Wazuh **100120** (scan), Suricata 9000006/9000007 / Wazuh **100121** (C2), **100200** new listener |
| ATT&CK | T1046, T1071.004, T1571 |
| Severity | External scan = Low (log only), internal scan = Medium, **C2 traffic = Critical** |

## 1. Triage
1. Scan: source internal or external? External scans are background noise: record and close unless followed by exploitation.
2. C2: which host made the DNS query or outbound connection? That host is the victim, not the attacker.
3. Look at `ss -tulpn` output (100200) for a new listener and the process that owns it.

## 2. Containment
- Block the domain at DNS and the destination IP and port at the firewall.
- Isolate the host. Do not power it off (memory evidence).

## 3. Investigation (L2)
- Find the process making the connection, its parent, its binary path and hash.
- Check other hosts for the same domain or IP in DNS and Suricata logs.
