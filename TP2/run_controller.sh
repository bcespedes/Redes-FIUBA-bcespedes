#!/usr/bin/env bash
# Levanta el controlador POX con el módulo protorouter de este repo.
# Uso:   ./run_controller.sh [opciones del controlador]
#        POX_DIR=/ruta/a/pox ./run_controller.sh
# Opciones (todas opcionales, ver pox/ext/nat_config.py): --public_ip --public_net --public_mac
#   --private_ip --private_net --private_mac --public_port (número o "auto")
#   --flow_idle_timeout --icmp_timeout --arp_ttl
# Ejemplo: ./run_controller.sh --public_ip=10.0.0.254 --public_net=10.0.0.0/24
#          (topo.py imprime las opciones que corresponden a los parámetros que se le pasaron)
# MODULE=otro_modulo ./run_controller.sh  cambia el módulo POX (por defecto protorouter)
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POX_DIR="${POX_DIR:-./pox}"
MODULE="${MODULE:-protorouter}"

if [ ! -f "$POX_DIR/pox.py" ]; then
    echo "No se encontró POX en $POX_DIR (definí POX_DIR=/ruta/a/pox)" >&2
    exit 1
fi

# ext/ del repo en el path de Python: no hace falta copiar nada a pox/ext
export PYTHONPATH="$REPO_DIR/ext:${PYTHONPATH:-}"

exec python3 "$POX_DIR/pox.py" log.level --DEBUG "$MODULE" "$@"
