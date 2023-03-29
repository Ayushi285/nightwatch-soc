# PB-02 Web application attack (SQLi, traversal, scanner)

| Field | Value |
|---|---|
| Triggers | Suricata 9000003/9000004/9000005, Wazuh 31103, 31104, **100110**, **100111** |
| ATT&CK | T1595.002 Vulnerability scanning, T1190 Exploit public facing application |
| Severity | Scanner = Low, injection attempt = Medium, **HTTP 200 on an injection payload = High** |

## 1. Triage
1. Get the request: `full_log` from the access log alert or `http.url` from the Suricata event.
2. Check the **response code**. 4xx/5xx usually means it failed; 200 with a payload means it may have worked.
3. Group by source IP: one IP with hundreds of different URLs is a scanner (Nikto, sqlmap user agents).
4. Check for follow up: the same IP later hitting a new `.php` file is a web shell sign (100105).

## 2. Containment
- Block the source IP at the WAF / firewall.
- If a 200 response returned data (e.g. `/etc/passwd` content, user table), escalate to L2 at once.

## 3. Investigation (L2)
- Confirm the vulnerable parameter and code path; check the DB for unexpected reads or writes.
- FIM on `/var/www/html` for dropped files (100104, 100105).

## 4. Recovery
- Patch the code (prepared statements, path allow list, output encoding), redeploy, rotate any exposed secrets.
