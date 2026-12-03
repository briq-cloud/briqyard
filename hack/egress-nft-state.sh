#!/usr/bin/env bash
set -euo pipefail
exec sudo -n timeout --kill-after=2s 15s "${1:?pass the compiled egress-nft-state example}"
