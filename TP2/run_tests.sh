#!/usr/bin/env bash
# Corre las pruebas del proyecto.
# Uso: ./run_tests.sh                    tests unitarios (no necesitan Mininet ni el controlador)
#      ./run_tests.sh integration [...]  pruebas sobre Mininet (necesita ./run_controller.sh corriendo);
#                                        acepta las opciones de topo.py y las de run_integration.py (--help)
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="${1:-unit}"

case "$MODE" in
    unit)
        cd "$REPO_DIR"
        PYTHONPATH="$REPO_DIR/pox:$REPO_DIR/pox/ext" exec python3 -m unittest discover -s tests
        ;;
    integration)
        shift
        sudo mn -c > /dev/null 2>&1 || true
        exec sudo python3 "$REPO_DIR/tests/run_integration.py" "$@"
        ;;
    *)
        echo "Uso: $0 [unit | integration [opciones]]" >&2
        exit 1
        ;;
esac
