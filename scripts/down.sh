#!/usr/bin/env bash
cd "$(dirname "$0")/.."
docker compose down
(cd wazuh-docker/single-node && docker compose down)
