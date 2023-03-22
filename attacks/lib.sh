#!/usr/bin/env bash
# Shared settings for attack scenarios. Run inside the attacker container only.
TARGET=${TARGET:-172.30.0.10}
banner() { printf '\n\033[1;31m[%s] %s\033[0m\n' "$(date +%H:%M:%S)" "$*"; }
