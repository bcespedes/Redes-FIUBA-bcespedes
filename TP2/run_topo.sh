#!/usr/bin/env bash
# Limpia restos de Mininet y levanta la topología.
# Uso: ./run_topo.sh [opciones de topo.py]   (ver ./run_topo.sh --help)
#      ./run_topo.sh --hosts 5
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

sudo mn -c > /dev/null 2>&1 || true
exec sudo python3 "$REPO_DIR/topo.py" "$@"
