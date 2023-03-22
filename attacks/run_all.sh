#!/usr/bin/env bash
# Run every scenario in order from the attacker container, with a pause so alerts are easy to separate.
cd "$(dirname "$0")/.." 2>/dev/null || true
for s in 01_recon_scan 02_ssh_bruteforce 03_web_attacks 04_persistence 05_c2_beacon 06_cleanup_tracks; do
  docker compose exec -T attacker bash "/attacks/$s.sh"
  sleep 20
done
