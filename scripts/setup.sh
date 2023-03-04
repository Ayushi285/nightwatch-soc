#!/usr/bin/env bash
# Fetch the official Wazuh single-node stack, generate its TLS certificates and install the
# lab's custom rules. Needs Docker with at least 6 GB RAM (Wazuh indexer is the heavy part).
set -euo pipefail
cd "$(dirname "$0")/.."
WAZUH_TAG=v4.9.2
[ -d wazuh-docker ] || git clone --depth 1 --branch "$WAZUH_TAG" https://github.com/wazuh/wazuh-docker.git
cd wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
# custom rules: mounted into the manager
python3 - <<'PY'
import re, pathlib
p = pathlib.Path("docker-compose.yml"); s = p.read_text()
line = "      - ../../wazuh/local_rules.xml:/var/ossec/etc/rules/local_rules.xml\n"
if "local_rules.xml" not in s:
    s = s.replace("      - wazuh_etc:/var/ossec/etc\n", "      - wazuh_etc:/var/ossec/etc\n" + line, 1)
    p.write_text(s)
PY
echo "Wazuh ready. Next: ./scripts/up.sh"
