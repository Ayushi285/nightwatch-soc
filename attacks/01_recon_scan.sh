#!/usr/bin/env bash
# Scenario 1 - Reconnaissance: SYN scan and service detection. ATT&CK T1046
# Expected: Suricata 9000001 -> Wazuh 100120
. /attacks/lib.sh
banner "Nmap SYN scan of $TARGET"
nmap -sS -T4 -p1-1000 "$TARGET"
banner "Service and version detection"
nmap -sV -p22,80 "$TARGET"
