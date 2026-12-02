# NightWatch SOC: SIEM and IDS Security Monitoring

![Wazuh](https://img.shields.io/badge/SIEM-Wazuh%204.9-3b82f6) ![Suricata](https://img.shields.io/badge/IDS-Suricata%207-f97316) ![Kali](https://img.shields.io/badge/attacker-Kali-557c94) ![ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-ef4444) ![License](https://img.shields.io/badge/license-MIT-22c55e)

A small Security Operations Centre in Docker: a deliberately weak Ubuntu web server monitored by a **Wazuh** agent and a **Suricata** IDS, a **Kali** box that runs six scripted attack scenarios, custom detection rules mapped to **MITRE ATT&CK**, and L1 triage **playbooks** with an escalation path to L2.

![SOC console](docs/img/dashboard.png)

> The console above is shown with **sample data** (`export_alerts.py --sample`), modelled on the chain in `attacks/`. Point the exporter at the Wazuh indexer to load real alerts.

## Architecture

```mermaid
flowchart LR
  subgraph lab["soclab network 172.30.0.0/24"]
    K["Kali 172.30.0.66<br/>nmap, hydra, nikto, sqlmap"]
    subgraph V["web01 172.30.0.10"]
      W["Apache + PHP app"]
      S["sshd (weak password)"]
      A["Wazuh agent: logs, FIM, ss"]
      I["Suricata 7 (shares netns)"]
    end
  end
  M["Wazuh manager<br/>custom rules 100100+"] --> X["Wazuh indexer"] --> D["Wazuh dashboard"]
  X --> E["export_alerts.py"] --> C["SOC console (dashboard/)"]
  K --> W & S
  I -- eve.json --> A
  A -- 1514/tcp --> M
```

## Detections

| Rule | Detects | ATT&CK | Level |
|---|---|---|---|
| 100100 | SSH brute force, 8+ failures from one source in 60 s | T1110.001 | 10 |
| 100101 | Successful login from an IP that was brute forcing | T1078 | 14 |
| 100102 | New local user | T1136.001 | 12 |
| 100103 | User added to the sudo group | T1098 | 13 |
| 100104 | FIM change on passwd, shadow, sudoers, authorized_keys | T1098.004 | 11 |
| 100105 | New PHP file in the web root | T1505.003 | 15 |
| 100110 | SQL injection that returned HTTP 200 | T1190 | 12 |
| 100111 | Path traversal request | T1190 | 12 |
| 100120 | Suricata port scan | T1046 | 8 |
| 100121 | Suricata C2 domain or port 4444 | T1071.004 | 14 |
| 100200 | Listening ports changed (`ss -tulpn`) | T1571 | 10 |

Suricata local rules use SIDs 9000001 to 9000007 ([suricata/local.rules](suricata/local.rules)); Wazuh rules are in [wazuh/local_rules.xml](wazuh/local_rules.xml).

## Attack scenarios

| Script | Covers | Expected alerts | Playbook |
|---|---|---|---|
| `01_recon_scan.sh` | nmap SYN scan and version detection | 100120 | PB-04 |
| `02_ssh_bruteforce.sh` | hydra against SSH, then login as `deploy` | 5760, 100100, 100101 | PB-01 |
| `03_web_attacks.sh` | nikto, UNION SQLi, traversal, XSS | 31103, 100110, 100111 | PB-02 |
| `04_persistence.sh` | backdoor user, sudo, SSH key, web shell | 100102 to 100105 | PB-03 |
| `05_c2_beacon.sh` | C2 DNS lookup, connect to 4444, new listener | 100121, 100200 | PB-04 |
| `06_cleanup_tracks.sh` | clear history, truncate auth.log | 591 | PB-03 |

## Run it

Needs Docker with about 6 GB of RAM for the Wazuh indexer.

```bash
./scripts/setup.sh                 # clone wazuh-docker v4.9.2, make certs, mount custom rules
./scripts/up.sh                    # Wazuh stack + victim + Suricata + attacker
bash attacks/run_all.sh            # run all six scenarios
python3 dashboard/export_alerts.py --password '<indexer password>' --hours 2
open dashboard/index.html
./scripts/down.sh
```

Wazuh dashboard: https://localhost. To view the console without the lab: `python3 dashboard/export_alerts.py --sample`.

## Repository layout

```
victim/       Ubuntu 24.04 web server: Apache, PHP app, sshd, Wazuh agent, ossec.conf
attacker/     Kali image with the tools the scenarios use
suricata/     local.rules and HOME_NET override
wazuh/        custom detection rules (local_rules.xml)
attacks/      six scenario scripts and run_all.sh
playbooks/    PB-01 to PB-04: triage, containment, escalation, recovery
incidents/    incident report template
dashboard/    SOC console (index.html) and export_alerts.py
scripts/      setup, up, down
```

## Safety

The victim is weak by design. Keep the lab on its isolated Docker network, never expose it to a real network, and tear it down with `./scripts/down.sh` when finished. The attacker tools are standard Kali packages used here only against the lab's own victim.

## License

MIT, see [LICENSE](LICENSE).
