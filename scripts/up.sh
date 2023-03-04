#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
(cd wazuh-docker/single-node && docker compose up -d)
docker compose up -d --build
echo "Wazuh dashboard: https://localhost  (admin / SecretPassword, change it in wazuh-docker/single-node)"
echo "Attacker shell:  docker compose exec attacker bash"
