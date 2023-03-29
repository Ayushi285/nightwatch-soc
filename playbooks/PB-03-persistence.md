# PB-03 Persistence and privilege changes

| Field | Value |
|---|---|
| Triggers | Wazuh **100102** new user, **100103** added to sudo, **100104** FIM on critical files, **100105** web shell |
| ATT&CK | T1136.001, T1098, T1098.004, T1505.003 |
| Severity | High. Always escalate to L2 unless a change ticket matches |

## 1. Triage
1. Is there an approved change ticket for this host and time? If yes, attach it and close as benign.
2. Who made the change: the `sudo` line in `auth.log` gives the real user behind it.
3. What happened right before: look for 100101 (login after brute force) on the same host.

## 2. Containment
- Lock the new account, remove it from `sudo`, remove unknown keys, quarantine the dropped file (copy, hash, then delete).
- Isolate the host from the network if a web shell was found.

## 3. Investigation (L2)
- Hash the dropped file (SHA256) and search for it on other agents.
- Review every command from the compromised account; check cron, systemd units, `rc.local`.

## 4. Recovery
- Rebuild from a known good image if the root account was used. Rotate credentials.
