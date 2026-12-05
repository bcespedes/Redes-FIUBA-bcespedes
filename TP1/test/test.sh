#!/bin/bash

GREEN="\033[0;32m"
RED="\033[0;31m"
YELLOW="\033[1;33m"
BLUE="\033[0;34m"
CYAN="\033[0;36m"
NC="\033[0m"

PROTOCOL=${1:-"ALL"}
LOSS=${2:-"ALL"}
DELAY=${3:-0}
FILE=${4:-"cat.jpg"}

log_header() { echo -e "\n${BLUE}=== $1 ===${NC}"; }
log_info()   { echo -e "${YELLOW}$1${NC}"; }
log_ok()     { echo -e "${GREEN}$1 ✔${NC}"; }
log_fail()   { echo -e "${RED}$1 ✖${NC}"; }
log_cyan()   { echo -e "${CYAN}$1${NC}"; }

log_header "Validating arguments"

if [[ "$PROTOCOL" != "ALL" && "$PROTOCOL" != "STOP_AND_WAIT" && "$PROTOCOL" != "GO_BACK_N" ]]; then
    log_fail "Invalid protocol '$PROTOCOL'. Must be: STOP_AND_WAIT | GO_BACK_N | ALL"
    exit 1
fi
log_ok "Protocol: $PROTOCOL"

if [[ "$LOSS" != "ALL" ]]; then
    if ! [[ "$LOSS" =~ ^[0-9]+$ ]] || [ "$LOSS" -lt 0 ] || [ "$LOSS" -gt 99 ]; then
        log_fail "Invalid loss '$LOSS'. Must be a number between 0 and 99, or ALL"
        exit 1
    fi
fi
log_ok "Loss: $LOSS"

if ! [[ "$DELAY" =~ ^[0-9]+$ ]] || [ "$DELAY" -lt 0 ]; then
    log_fail "Invalid delay '$DELAY'. Must be a number >= 0 (in ms)"
    exit 1
fi
log_ok "Delay: ${DELAY}ms"

if [ -z "$FILE" ]; then
    log_fail "Filename cannot be empty"
    exit 1
fi
if [ ! -f "test/testfiles/$FILE" ]; then
    log_fail "File '$FILE' not found in test/testfiles/"
    exit 1
fi
log_ok "File: $FILE"

log_header "Checking Mininet"
if python3 -c "import mininet" > /dev/null 2>&1; then
    log_ok "Mininet is already installed"
else
    log_info "Mininet not found. Installing..."
    sudo apt-get update -qq && sudo apt-get install -y mininet > /dev/null 2>&1
    if python3 -c "import mininet" > /dev/null 2>&1; then
        log_ok "Mininet installed successfully"
    else
        log_fail "Mininet installation failed. Please install it manually: sudo apt install mininet"
        exit 1
    fi
fi

if [ "$PROTOCOL" == "ALL" ]; then
    PROTOCOLS=("STOP_AND_WAIT" "GO_BACK_N")
else
    PROTOCOLS=("$PROTOCOL")
fi

if [ "$LOSS" == "ALL" ]; then
    LOSSES=(0 10)
else
    LOSSES=("$LOSS")
fi

log_header "Test Configuration"
log_cyan " File     : $FILE"
if [ "$PROTOCOL" == "ALL" ]; then
    log_cyan " Protocol : STOP_AND_WAIT and GO_BACK_N"
else
    log_cyan " Protocol : $PROTOCOL"
fi
if [ "$LOSS" == "ALL" ]; then
    log_cyan " Loss     : 0% and 10%"
else
    log_cyan " Loss     : ${LOSS}%"
fi
log_cyan " Delay    : ${DELAY}ms"

run_scenario() {
    local protocol=$1
    local loss=$2
    local delay=$3
    local LOG_DIR="test/logs_${protocol}_loss${loss}_delay${delay}"
    mkdir -p "$LOG_DIR"

    log_header "Protocol: $protocol | Loss: ${loss}% | Delay: ${delay}ms"

    log_info "Cleaning temp files..."
    rm -rf storage/* download/*

    log_info "Starting Mininet topology..."

    RESULT=$(sudo python3 - <<EOF
from mininet.net import Mininet
from mininet.topo import Topo
from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.node import OVSBridge
import time

setLogLevel('warning')

class PairTopo(Topo):
    def build(self):
        h1 = self.addHost('h1')
        h2 = self.addHost('h2')
        s1 = self.addSwitch('s1', cls=OVSBridge)
        self.addLink(h1, s1, cls=TCLink, loss=$loss, delay='${delay}ms')
        self.addLink(s1, h2, cls=TCLink)

net = Mininet(topo=PairTopo(), controller=None)
net.start()

h1, h2 = net.get('h1'), net.get('h2')

server = h1.popen(
    ['python3', 'src/start-server.py', '-H', h1.IP(), '-p', '62420', '-s', 'storage'],
    stdout=open('$LOG_DIR/out_server.log', 'w'),
    stderr=open('$LOG_DIR/err_server.log', 'w')
)
time.sleep(1)

upload_start = time.time()
h2.popen(
    ['python3', 'src/upload.py', '-H', h1.IP(), '-p', '62420',
     '-s', 'test/testfiles', '-n', '$FILE', '-r', '$protocol'],
    stdout=open('$LOG_DIR/out_upload.log', 'w'),
    stderr=open('$LOG_DIR/err_upload.log', 'w')
).wait()
upload_time = time.time() - upload_start

download_start = time.time()
h2.popen(
    ['python3', 'src/download.py', '-H', h1.IP(), '-p', '62420',
     '-d', 'download', '-n', '$FILE', '-r', '$protocol'],
    stdout=open('$LOG_DIR/out_download.log', 'w'),
    stderr=open('$LOG_DIR/err_download.log', 'w')
).wait()
download_time = time.time() - download_start

server.terminate()
server.wait()
net.stop()

print(f"UPLOAD_TIME={upload_time:.2f}")
print(f"DOWNLOAD_TIME={download_time:.2f}")
EOF
    )

    UPLOAD_TIME=$(echo "$RESULT" | grep UPLOAD_TIME | cut -d= -f2)
    DOWNLOAD_TIME=$(echo "$RESULT" | grep DOWNLOAD_TIME | cut -d= -f2)

    log_cyan "----------------------------------------"
    log_cyan " Protocol : $protocol"
    log_cyan " Loss     : ${loss}%"
    log_cyan " Delay    : ${delay}ms"
    log_cyan " File     : $FILE"
    log_cyan " Upload   : ${UPLOAD_TIME}s"
    log_cyan " Download : ${DOWNLOAD_TIME}s"
    log_cyan "----------------------------------------"

    log_header "Verifying upload"
    if diff "test/testfiles/$FILE" "storage/$FILE" > /dev/null 2>&1; then
        log_ok "Upload OK ($FILE)"
    else
        log_fail "Upload FAIL ($FILE)"
    fi

    log_header "Verifying download"
    if diff "test/testfiles/$FILE" "download/$FILE" > /dev/null 2>&1; then
        log_ok "Download OK ($FILE)"
    else
        log_fail "Download FAIL ($FILE)"
    fi

    log_header "Checking error logs"
    for label in server upload download; do
        err_file="$LOG_DIR/err_${label}.log"
        log_info "Checking $label errors..."
        if [ ! -s "$err_file" ]; then
            log_ok "No errors ($label)"
        else
            log_fail "Errors found ($label):"
            cat "$err_file"
        fi
    done

    log_header "Scenario done: $protocol | Loss: ${loss}% | Delay: ${delay}ms"
}

for proto in "${PROTOCOLS[@]}"; do
    for loss in "${LOSSES[@]}"; do
        run_scenario "$proto" "$loss" "$DELAY"
    done
done

log_header "All tests completed"
