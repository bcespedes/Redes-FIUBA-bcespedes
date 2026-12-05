"""Tests unitarios de extract_l4 (sin Mininet ni POX corriendo).

Ejecutar desde la raíz del repo:
    PYTHONPATH=pox:pox/ext python3 tests/test_l4.py
"""

import unittest

from pox.lib.addresses import EthAddr, IPAddr
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.icmp import icmp, echo
from pox.lib.packet.ipv4 import ipv4
from pox.lib.packet.tcp import tcp
from pox.lib.packet.udp import udp

from nat_table import PROTO_TCP, PROTO_UDP
from nat_utils import extract_l4, L4Ports
import nat_config as cfg

cfg.PUBLIC_PORT = 1    # los tests fijan el puerto público (la detección automática: test_config.py)
from protorouter import ProtoRouter
from test_pending_queue import FakeConnection, FakeEvent

SRC = IPAddr("192.168.1.2")
DST = IPAddr("200.0.0.1")
ETH_HDR = 14
IP_HDR = 20


def frame(l4, protocol):
    ip = ipv4(srcip=SRC, dstip=DST, protocol=protocol)
    ip.payload = l4
    eth = ethernet(type=ethernet.IP_TYPE, src=EthAddr("00:00:00:00:00:02"),
                   dst=EthAddr("00:00:00:bb:bb:bb"))
    eth.payload = ip
    return eth.pack()


def tcp_frame(sport, dport):
    seg = tcp()
    seg.srcport, seg.dstport = sport, dport
    seg.seq, seg.ack, seg.off, seg.SYN, seg.win = 1, 0, 5, True, 1000
    seg.payload = b""
    return frame(seg, ipv4.TCP_PROTOCOL)


def udp_frame(sport, dport):
    dgram = udp()
    dgram.srcport, dgram.dstport = sport, dport
    dgram.payload = b"hola"
    return frame(dgram, ipv4.UDP_PROTOCOL)


def icmp_frame():
    return frame(icmp(type=8, payload=echo(id=7, seq=1)), ipv4.ICMP_PROTOCOL)


def ip_of(raw):
    """El paquete ipv4 tal como lo entregaría POX."""
    return ethernet(raw=raw).payload


class TestExtractL4(unittest.TestCase):
    def test_tcp(self):
        l4, motivo = extract_l4(ip_of(tcp_frame(5000, 80)))
        self.assertIsNone(motivo)
        self.assertEqual(l4, L4Ports(PROTO_TCP, 5000, 80))

    def test_udp(self):
        l4, motivo = extract_l4(ip_of(udp_frame(5000, 53)))
        self.assertIsNone(motivo)
        self.assertEqual(l4, L4Ports(PROTO_UDP, 5000, 53))

    def test_campos_con_nombre(self):
        l4, _ = extract_l4(ip_of(tcp_frame(40000, 443)))
        self.assertEqual((l4.proto, l4.src_port, l4.dst_port), (PROTO_TCP, 40000, 443))

    def test_puertos_extremos(self):
        l4, _ = extract_l4(ip_of(udp_frame(1, 65535)))
        self.assertEqual((l4.src_port, l4.dst_port), (1, 65535))

    def test_icmp_no_tiene_puertos(self):
        l4, motivo = extract_l4(ip_of(icmp_frame()))
        self.assertIsNone(l4)
        self.assertIn("no tiene puertos", motivo)

    def test_fragmento_con_offset(self):
        raw = bytearray(udp_frame(5000, 53))
        raw[ETH_HDR + 7] = 0x0A                         # fragment offset = 10
        l4, motivo = extract_l4(ip_of(bytes(raw)))
        self.assertIsNone(l4)
        self.assertIn("fragmento", motivo)

    def test_primer_fragmento_mf_se_rechaza(self):
        raw = bytearray(tcp_frame(5000, 80))
        raw[ETH_HDR + 6] = 0x20                         # flag MF, offset 0
        ip_pkt = ip_of(bytes(raw))
        self.assertEqual(ip_pkt.payload.srcport, 5000)  # POX sí lo parsea...
        l4, motivo = extract_l4(ip_pkt)
        self.assertIsNone(l4)                           # ...pero no se traduce
        self.assertIn("fragmento", motivo)

    def test_df_no_es_fragmentacion(self):
        raw = bytearray(tcp_frame(5000, 80))
        raw[ETH_HDR + 6] = 0x40                         # flag DF
        l4, motivo = extract_l4(ip_of(bytes(raw)))
        self.assertEqual(l4, L4Ports(PROTO_TCP, 5000, 80))

    def test_tcp_truncado(self):
        raw = tcp_frame(5000, 80)[:ETH_HDR + IP_HDR + 6]
        l4, motivo = extract_l4(ip_of(raw))
        self.assertIsNone(l4)
        self.assertIn("truncado", motivo)

    def test_udp_truncado(self):
        raw = udp_frame(5000, 53)[:ETH_HDR + IP_HDR + 3]
        l4, motivo = extract_l4(ip_of(raw))
        self.assertIsNone(l4)
        self.assertIn("truncado", motivo)

    def test_ip_truncado(self):
        raw = tcp_frame(5000, 80)[:ETH_HDR + 10]
        l4, motivo = extract_l4(ip_of(raw))
        self.assertIsNone(l4)
        self.assertIn("no decodificable", motivo)

    def test_no_es_ipv4(self):
        l4, motivo = extract_l4(b"basura")
        self.assertIsNone(l4)
        self.assertIn("no decodificable", motivo)

    def test_otro_protocolo_ip(self):
        raw = bytearray(udp_frame(5000, 53))
        raw[ETH_HDR + 9] = 47                           # GRE
        l4, motivo = extract_l4(ip_of(bytes(raw)))
        self.assertIsNone(l4)
        self.assertIn("47", motivo)


class TestLogL4EnRouter(unittest.TestCase):
    """El controlador anuncia la conexión L4 de los paquetes privados (sin cambiar el reenvío)."""

    def setUp(self):
        self.router = ProtoRouter(FakeConnection())

    def procesar(self, raw):
        with self.assertLogs("protorouter", level="INFO") as cm:
            self.router.handle_ip(FakeEvent(ethernet(raw=raw), 2))
        return "\n".join(cm.output)

    def test_tcp_loguea_proto_ips_y_puertos(self):
        self.assertIn("L4: TCP 192.168.1.2:5000 → 200.0.0.1:80", self.procesar(tcp_frame(5000, 80)))

    def test_udp_loguea_proto_ips_y_puertos(self):
        self.assertIn("L4: UDP 192.168.1.2:5000 → 200.0.0.1:53", self.procesar(udp_frame(5000, 53)))

    def test_icmp_no_loguea_l4(self):
        self.assertNotIn("L4:", self.procesar(icmp_frame()))

    def test_fragmento_avisa_el_motivo(self):
        raw = bytearray(udp_frame(5000, 53))
        raw[ETH_HDR + 7] = 0x0A
        self.assertIn("L4: fragmento IP", self.procesar(bytes(raw)))

    def test_el_log_no_altera_el_encolado(self):
        self.procesar(tcp_frame(5000, 80))
        self.assertEqual(self.router.pending.count(DST), 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
