"""Helpers de logging y de construcción/envío de paquetes.

No depende de pox.core, así que se puede importar fuera de un controlador
en ejecución (por ejemplo desde los tests unitarios).
"""

import logging
from collections import namedtuple

import pox.openflow.libopenflow_01 as of
from pox.lib.addresses import EthAddr
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.arp import arp
from pox.lib.packet.ipv4 import ipv4
from pox.lib.packet.icmp import icmp, echo, TYPE_ECHO_REQUEST, TYPE_ECHO_REPLY
from pox.lib.packet.tcp import tcp
from pox.lib.packet.udp import udp

import nat_config as cfg
from nat_table import PROTO_TCP, PROTO_UDP

# --- Logging ---------------------------------------------------------------
log = logging.getLogger("protorouter")

RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
RESET = "\033[0m"


def log_color(color, msg):
    log.info(f"{color}{msg}{RESET}")


# --- Envío -----------------------------------------------------------------
def send_packet(connection, packet, out_port, in_port=of.OFPP_NONE):
    """Envía `packet` (objeto POX ya armado) con un packet_out.

    `out_port` puede ser un puerto o una lista de puertos.
    """
    if isinstance(out_port, (list, tuple, set)):
        out_ports = list(out_port)
    else:
        out_ports = [out_port]

    msg = of.ofp_packet_out()
    msg.data = packet.pack()
    msg.in_port = in_port
    for port in out_ports:
        msg.actions.append(of.ofp_action_output(port=port))
    connection.send(msg)


# --- ARP -------------------------------------------------------------------
ETHER_BROADCAST = EthAddr("ff:ff:ff:ff:ff:ff")
ETHER_ZERO = EthAddr("00:00:00:00:00:00")


def build_arp_request(hwsrc, ipsrc, ipdst):
    """ARP Request (broadcast) de `ipsrc`/`hwsrc` preguntando quién tiene `ipdst`."""
    req = arp()
    req.opcode = arp.REQUEST
    req.hwsrc = hwsrc
    req.hwdst = ETHER_ZERO
    req.protosrc = ipsrc
    req.protodst = ipdst

    eth = ethernet()
    eth.type = ethernet.ARP_TYPE
    eth.src = hwsrc
    eth.dst = ETHER_BROADCAST
    eth.payload = req
    return eth


def build_arp_reply(request, hwsrc):
    """ARP Reply a `request` (un paquete arp ya parseado), contestando con `hwsrc`
    como la MAC de la IP consultada (request.protodst)."""
    rep = arp()
    rep.opcode = arp.REPLY
    rep.hwsrc = hwsrc
    rep.hwdst = request.hwsrc
    rep.protosrc = request.protodst
    rep.protodst = request.protosrc

    eth = ethernet()
    eth.type = ethernet.ARP_TYPE
    eth.src = hwsrc
    eth.dst = request.hwsrc
    eth.payload = rep
    return eth


def build_router_arp_reply(request, in_port, public_port):
    """Decide si el router debe responder `request` (paquete arp ya parseado).

    Devuelve (respuesta, None) con la trama ethernet lista para enviar, o
    (None, motivo) si no corresponde responder. Cada interfaz del router solo
    responde por su propia IP y solo si la request entra por su lado.
    `public_port` es el puerto público del switch (None si todavía no se detectó:
    ninguna request entra por "el lado público").
    """
    if request.opcode != arp.REQUEST:
        return None, "no es una request"

    if request.protodst == cfg.PRIVATE_IP:
        if in_port == public_port:
            return None, f"{cfg.PRIVATE_IP} es una IP privada y la request entró por el puerto público"
        return build_arp_reply(request, cfg.PRIVATE_MAC), None

    if request.protodst == cfg.PUBLIC_IP:
        if in_port != public_port:
            return None, f"{cfg.PUBLIC_IP} es una IP pública y la request entró por el puerto {in_port}"
        return build_arp_reply(request, cfg.PUBLIC_MAC), None

    return None, f"{request.protodst} no es una IP del router"


SIDE_PRIVATE = "private"
SIDE_PUBLIC = "public"


def build_resolution_request(target_ip):
    """Arma la ARP request con la que el router resuelve la MAC de `target_ip`.

    Elige la interfaz del router (IP y MAC de origen) según la red a la que
    pertenece `target_ip`. Devuelve (trama, lado) con lado SIDE_PRIVATE o
    SIDE_PUBLIC, o (None, motivo) si no corresponde preguntar.
    """
    if target_ip in (cfg.PRIVATE_IP, cfg.PUBLIC_IP):
        return None, f"{target_ip} es una IP propia del router"

    if target_ip.inNetwork(cfg.PRIVATE_SUBNET, cfg.PRIVATE_MASK):
        return build_arp_request(cfg.PRIVATE_MAC, cfg.PRIVATE_IP, target_ip), SIDE_PRIVATE

    if target_ip.inNetwork(cfg.PUBLIC_SUBNET, cfg.PUBLIC_MASK):
        return build_arp_request(cfg.PUBLIC_MAC, cfg.PUBLIC_IP, target_ip), SIDE_PUBLIC

    return None, f"{target_ip} no pertenece a ninguna de las redes del router"


# --- Capa de transporte (TCP/UDP) -------------------------------------------
L4Ports = namedtuple("L4Ports", ["proto", "src_port", "dst_port"])

_L4_CLASSES = {PROTO_TCP: tcp, PROTO_UDP: udp}


def extract_l4(ip_pkt):
    """Extrae (protocolo, puerto origen, puerto destino) de un paquete IPv4 TCP/UDP.

    `ip_pkt` es el paquete ipv4 ya parseado por POX. Devuelve (L4Ports, None), o
    (None, motivo) si no se puede identificar la conexión:
      * el paquete IP no se pudo decodificar,
      * es un fragmento: solo el primero lleva el encabezado de transporte, y los
        demás no tienen puertos, así que no hay forma de traducirlos de a uno,
      * el protocolo no tiene puertos (ICMP y otros),
      * el encabezado TCP/UDP está truncado.
    """
    if not isinstance(ip_pkt, ipv4) or not ip_pkt.parsed:
        return None, "paquete IPv4 no decodificable"

    if ip_pkt.frag != 0 or (ip_pkt.flags & ipv4.MF_FLAG):
        return None, "fragmento IP: no se traduce por puertos"

    l4_class = _L4_CLASSES.get(ip_pkt.protocol)
    if l4_class is None:
        return None, f"el protocolo IP {ip_pkt.protocol} no tiene puertos TCP/UDP"

    segment = ip_pkt.payload
    if not isinstance(segment, l4_class) or not segment.parsed:
        return None, "encabezado de transporte truncado"

    return L4Ports(ip_pkt.protocol, segment.srcport, segment.dstport), None


# --- ICMP echo (ping) -------------------------------------------------------
IcmpEcho = namedtuple("IcmpEcho", ["type", "ident"])


def extract_icmp_echo(ip_pkt):
    """Extrae (tipo, identificador) de un ICMP echo request/reply.

    El identificador del echo hace de "puerto" en la tabla NAT. Devuelve
    (IcmpEcho, None), o (None, motivo) si no es un echo request/reply bien formado
    (otros tipos ICMP, como destination unreachable, no se traducen).
    """
    if not isinstance(ip_pkt, ipv4) or not ip_pkt.parsed:
        return None, "paquete IPv4 no decodificable"

    if ip_pkt.protocol != ipv4.ICMP_PROTOCOL:
        return None, f"el protocolo IP {ip_pkt.protocol} no es ICMP"

    if ip_pkt.frag != 0 or (ip_pkt.flags & ipv4.MF_FLAG):
        return None, "fragmento IP: no se traduce"

    msg = ip_pkt.payload
    if not isinstance(msg, icmp) or not msg.parsed:
        return None, "encabezado ICMP truncado"

    if msg.type not in (TYPE_ECHO_REQUEST, TYPE_ECHO_REPLY):
        return None, f"ICMP tipo {msg.type} no es un echo request/reply"

    if not isinstance(msg.payload, echo):
        return None, "ICMP echo truncado"

    return IcmpEcho(msg.type, msg.payload.id), None
