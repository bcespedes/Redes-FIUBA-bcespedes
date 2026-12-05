"""Análisis de las salidas de las pruebas de integración (sin Mininet ni POX).

Todo lo que se puede decidir mirando texto (tcpdump, ovs-ofctl, ping, iperf) vive acá,
para poder probarlo con tests unitarios (tests/test_nat_checks.py). El runner
(tests/run_integration.py) solo arma la red, ejecuta comandos y llama a estas funciones.
"""

import ipaddress
import re
from collections import namedtuple

# ------------------------------------------------------------------ tcpdump
# Formato esperado:  tcpdump -n -e -tt -l
Packet = namedtuple("Packet", "ts src_mac dst_mac proto src_ip src_port dst_ip dst_port flags icmp_type icmp_id")

_LINE = re.compile(
    r"^(?P<ts>\d+(?:\.\d+)?) (?P<smac>[0-9a-f:]{17}) > (?P<dmac>[0-9a-f:]{17}), "
    r"ethertype IPv4 \(0x0800\), length \d+: "
    r"(?P<sip>\d+\.\d+\.\d+\.\d+)(?:\.(?P<sport>\d+))? > "
    r"(?P<dip>\d+\.\d+\.\d+\.\d+)(?:\.(?P<dport>\d+))?: (?P<rest>.*)$")
_TCP_FLAGS = re.compile(r"^Flags \[([^\]]*)\]")
_ICMP_ECHO = re.compile(r"^ICMP echo (request|reply), id (\d+)")


def parse_tcpdump(text):
    """Lista de Packet con los paquetes IPv4 TCP/UDP/ICMP echo del texto (lo demás se ignora)."""
    packets = []
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        rest = m.group("rest")
        proto, flags, icmp_type, icmp_id = "other", None, None, None
        t = _TCP_FLAGS.match(rest)
        e = _ICMP_ECHO.match(rest)
        if t:
            proto, flags = "tcp", t.group(1)
        elif rest.startswith("UDP"):
            proto = "udp"
        elif e:
            proto, icmp_type, icmp_id = "icmp", e.group(1), int(e.group(2))
        if proto == "other":
            continue
        sport, dport = m.group("sport"), m.group("dport")
        packets.append(Packet(float(m.group("ts")), m.group("smac"), m.group("dmac"), proto,
                              m.group("sip"), int(sport) if sport else None,
                              m.group("dip"), int(dport) if dport else None,
                              flags, icmp_type, icmp_id))
    return packets


def in_net(ip, net):
    return ipaddress.ip_address(ip) in ipaddress.ip_network(net, strict=False)


def private_leaks(packets, private_net):
    """Paquetes que muestran una IP privada (en la red pública no debería verse ninguna)."""
    return [p for p in packets if in_net(p.src_ip, private_net) or in_net(p.dst_ip, private_net)]


def syns(packets, dst_port):
    """Primer SYN (sin ACK) de cada conexión hacia `dst_port`, en orden, sin retransmisiones."""
    seen, out = set(), []
    for p in sorted(packets, key=lambda p: p.ts):
        if p.proto == "tcp" and p.flags == "S" and p.dst_port == dst_port:
            key = (p.src_ip, p.src_port)
            if key not in seen:
                seen.add(key)
                out.append(p)
    return out


def udp_from(packets, dst_port):
    """Datagramas UDP hacia `dst_port`, uno por (IP, puerto) de origen, en orden."""
    seen, out = set(), []
    for p in sorted(packets, key=lambda p: p.ts):
        if p.proto == "udp" and p.dst_port == dst_port and (p.src_ip, p.src_port) not in seen:
            seen.add((p.src_ip, p.src_port))
            out.append(p)
    return out


def icmp_request_ids(packets):
    return [p.icmp_id for p in packets if p.proto == "icmp" and p.icmp_type == "request"]


# ---------------------------------------------------------------- ovs-ofctl
Flow = namedtuple("Flow", "proto match actions")


def parse_flows(text):
    """Flujos de `ovs-ofctl -O OpenFlow10 dump-flows`: proto, match (dict de strings) y acciones (lista)."""
    flows = []
    for line in text.splitlines():
        if "actions=" not in line:
            continue
        head, actions = line.split("actions=", 1)
        match, proto = {}, None
        for field in head.split(","):
            field = field.strip()
            if "=" in field:
                k, v = field.split("=", 1)
                match[k.strip()] = v.strip()
            elif field in ("tcp", "udp", "icmp", "ip", "arp"):
                proto = field
        flows.append(Flow(proto, match, [a.strip() for a in actions.split(",") if a.strip()]))
    return flows


def action(flow, name):
    """Valor de la acción `name:valor` (por ejemplo mod_nw_src), o None."""
    prefix = name + ":"
    for a in flow.actions:
        if a.startswith(prefix):
            return a[len(prefix):]
    return None


def _int(value):
    return int(value) if value is not None else None


def outbound_flows(flows, public_ip, remote_port=None):
    """Flujos salientes NAT: reescriben el origen a `public_ip`. Un dict por flujo."""
    out = []
    for f in flows:
        if f.proto not in ("tcp", "udp") or action(f, "mod_nw_src") != public_ip:
            continue
        d = dict(proto=f.proto, private_ip=f.match.get("nw_src"), private_port=_int(f.match.get("tp_src")),
                 remote_ip=f.match.get("nw_dst"), remote_port=_int(f.match.get("tp_dst")),
                 public_port=_int(action(f, "mod_tp_src") or f.match.get("tp_src")),
                 n_packets=_int(f.match.get("n_packets")) or 0,
                 idle_timeout=_int(f.match.get("idle_timeout")))
        if remote_port is None or d["remote_port"] == remote_port:
            out.append(d)
    return out


def inbound_flows(flows, public_ip, remote_port=None):
    """Flujos entrantes NAT: matchean el tráfico hacia `public_ip` y reescriben el destino."""
    out = []
    for f in flows:
        if f.proto not in ("tcp", "udp") or f.match.get("nw_dst") != public_ip or action(f, "mod_nw_dst") is None:
            continue
        d = dict(proto=f.proto, remote_ip=f.match.get("nw_src"), remote_port=_int(f.match.get("tp_src")),
                 public_port=_int(f.match.get("tp_dst")),
                 private_ip=action(f, "mod_nw_dst"), private_port=_int(action(f, "mod_tp_dst")),
                 n_packets=_int(f.match.get("n_packets")) or 0)
        if remote_port is None or d["remote_port"] == remote_port:
            out.append(d)
    return out


def check_nat_table(flows, public_ip, remote_port, expected_sockets):
    """Problemas de coherencia de las traducciones que se ven en los flujos (lista vacía = todo bien).

    Cada conexión hacia `remote_port` debe tener su flujo saliente y su entrante, con el mismo
    puerto público; dos sockets privados distintos no pueden compartir (proto, puerto público).
    """
    problems = []
    out = outbound_flows(flows, public_ip, remote_port)
    inn = inbound_flows(flows, public_ip, remote_port)

    sockets = {(o["proto"], o["private_ip"], o["private_port"]) for o in out}
    if len(sockets) != expected_sockets:
        problems.append(f"se esperaban {expected_sockets} sockets traducidos y hay {len(sockets)}: {sorted(sockets)}")

    inbound_index = {(i["proto"], i["remote_ip"], i["remote_port"], i["public_port"]): i for i in inn}
    for o in out:
        i = inbound_index.get((o["proto"], o["remote_ip"], o["remote_port"], o["public_port"]))
        if i is None:
            problems.append(f"{o['private_ip']}:{o['private_port']} → {o['remote_ip']}:{o['remote_port']} "
                            f"(puerto público {o['public_port']}) no tiene flujo entrante")
        elif (i["private_ip"], i["private_port"]) != (o["private_ip"], o["private_port"]):
            problems.append(f"el flujo entrante del puerto público {o['public_port']} vuelve a "
                            f"{i['private_ip']}:{i['private_port']} y el saliente sale de "
                            f"{o['private_ip']}:{o['private_port']}")

    owner = {}
    for o in out:
        key = (o["proto"], o["public_port"])
        sock = (o["private_ip"], o["private_port"])
        if owner.setdefault(key, sock) != sock:
            problems.append(f"colisión: {owner[key]} y {sock} comparten el puerto público {o['public_port']}")
    return problems


# --------------------------------------------------------- ping / curl / iperf
def ping_loss(text):
    """Porcentaje de pérdida de la salida de ping, o None si no se pudo leer."""
    m = re.search(r"(\d+(?:\.\d+)?)% packet loss", text)
    return float(m.group(1)) if m else None


def curl_code(text):
    """Código HTTP impreso por `curl -w %{http_code}` (última línea numérica), o None."""
    for line in reversed(text.strip().splitlines()):
        if re.fullmatch(r"\d{3}", line.strip()):
            return int(line.strip())
    return None


_UNITS = {"": 1.0, "K": 1e3, "M": 1e6, "G": 1e9}


def iperf_bps(text):
    """Ancho de banda (bits/s) del último resumen de una salida de iperf (v2), o None."""
    found = re.findall(r"([\d.]+)\s+([KMG]?)bits/sec", text)
    if not found:
        return None
    value, unit = found[-1]
    return float(value) * _UNITS[unit]


def iperf_udp_loss(text):
    """(perdidos, total, porcentaje) del último reporte UDP del servidor, o None."""
    found = re.findall(r"(\d+)\s*/\s*(\d+)\s+\(([\d.eE+-]+)%\)", text)
    if not found:
        return None
    lost, total, pct = found[-1]
    return int(lost), int(total), float(pct)
