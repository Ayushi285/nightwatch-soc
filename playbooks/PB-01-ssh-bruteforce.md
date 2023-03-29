# PB-01 SSH brute force

| Field | Value |
|---|---|
| Triggers | Wazuh 5763 / **100100** (brute force), **100101** (login after brute force, level 14) |
| ATT&CK | T1110.001 Password guessing, T1078 Valid accounts |
| Severity | 100100 = Medium, 100101 = **Critical** |
| Escalate to L2 | Always for 100101. For 100100 only if the source is internal or the attempts continue after 15 min |

## 1. Triage (L1, first 10 minutes)
1. Open the alert in Wazuh: note `data.srcip`, `agent.name`, `data.dstuser`, first and last timestamp.
2. Count attempts: `rule.id:5760 AND data.srcip:<ip>` over the last hour.
3. Check if any login **succeeded** from the same IP: `rule.id:(5715 OR 100101) AND data.srcip:<ip>`.
4. Is the IP known? Check the asset list, VPN pool, and a reputation source (AbuseIPDB, VirusTotal).
5. Decide: **false positive** (known admin typo, scanner we own) or **true positive**.

## 2. Containment
- Failed attempts only: block the source at the firewall or with Wazuh active response (`firewall-drop`, 600 s).
- Successful login: disable the account (`usermod -L <user>`), kill its sessions (`pkill -KILL -u <user>`), escalate to L2.

## 3. Investigation (L2)
- Commands run by the account: `/var/log/auth.log` sudo lines, shell history if present.
- New users, sudo changes, new keys: Wazuh 100102, 100103, FIM on `~/.ssh/authorized_keys`.
- New listening ports or outbound connections: Wazuh 100200, Suricata alerts from the host.

## 4. Recovery
- Reset the password, remove unknown keys and users, re-enable the account.
- Enforce key-only SSH (`PasswordAuthentication no`) and fail2ban or rate limits.

## 5. Close
Fill `incidents/TEMPLATE.md`: timeline, IOCs (IP, usernames), actions, root cause (weak password), lessons.
