"""Tests del reenvío del primer paquete (packet_out ya traducido) en ProtoRouter.

Ejecutar desde la raíz del repo:
    PYTHONPATH=pox:pox/ext python3 tests/test_first_packet.py
"""

import struct
import unittest

from pox.lib.addresses import EthAddr, IPAddr
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.ipv4 import ipv4
import pox.openflow.libopenflow_01 as of

import nat_config as cfg

cfg.PUBLIC_PORT = 1    # los tests fijan el puerto público (la detección automática: test_config.py)
from nat_table import NatTable, PROTO_TCP, PROTO_UDP
from protorouter import ProtoRouter
from test_pending_queue import FakeConnection, arp_reply_event
from test_outbound_flow import H1, H1_MAC, H2, H3, MAC, PORT, l4_event


def suma16(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def checksums_validos(eth):
    """True si el checksum IP y el L4 del ethernet parseado son correctos."""
    ip = eth.payload
    raw_ip = ip.pack()
    hdr = raw_ip[:(raw_ip[0] & 0x0F) * 4]
    seg = raw_ip[len(hdr):]
    pseudo = ip.srcip.raw + ip.dstip.raw + struct.pack("!BBH", 0, ip.protocol, len(seg))
    return suma16(hdr) == 0xFFFF and suma16(pseudo + seg) == 0xFFFF


class Base(unittest.TestCase):
    def setUp(self):
        self.conn = FakeConnection()
        self.router = ProtoRouter(self.conn)
        self.router.arp_table.learn(H1, H1_MAC, cfg.PUBLIC_PORT)

    def enviar(self, proto, src, sport, dst=H1, dport=80):
        self.router.handle_ip(l4_event(proto, src, sport, dst, dport))

    def salida(self, i=-1):
        out = self.conn.packet_outs()[i]
        return ethernet(raw=out.data), [a.port for a in out.actions]


class TestPrimerPaquete(Base):
    def test_tcp_sale_traducido_por_el_puerto_publico(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.assertEqual(len(self.conn.packet_outs()), 1)
        eth, puertos = self.salida()
        ip, seg = eth.payload, eth.payload.payload
        self.assertEqual(puertos, [cfg.PUBLIC_PORT])
        self.assertEqual((eth.src, eth.dst), (cfg.PUBLIC_MAC, H1_MAC))
        self.assertEqual((ip.srcip, ip.dstip), (cfg.PUBLIC_IP, H1))
        self.assertEqual((seg.srcport, seg.dstport), (5000, 80))
        self.assertTrue(seg.SYN)                                # sigue siendo el SYN original

    def test_udp_conserva_el_payload(self):
        self.enviar(PROTO_UDP, H2, 5000, dport=9999)         # (el 53 lo parsea POX como DNS)
        eth, puertos = self.salida()
        self.assertEqual(puertos, [cfg.PUBLIC_PORT])
        self.assertEqual(eth.payload.srcip, cfg.PUBLIC_IP)
        self.assertEqual(eth.payload.payload.payload, b"hola")

    def test_usa_el_puerto_publico_asignado_si_el_privado_esta_ocupado(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.enviar(PROTO_TCP, H3, 5000)
        self.assertEqual(self.salida(0)[0].payload.payload.srcport, 5000)
        self.assertEqual(self.salida(1)[0].payload.payload.srcport, 1024)

    def test_checksums_ip_y_l4_validos_tras_la_traduccion(self):
        for proto, dport in ((PROTO_TCP, 80), (PROTO_UDP, 53)):
            with self.subTest(proto=proto):
                self.conn.sent.clear()
                self.enviar(proto, H2, 5000 + proto, dport=dport)
                self.assertTrue(checksums_validos(self.salida()[0]))

    def test_el_primer_paquete_coincide_con_lo_que_haria_el_flujo(self):
        """Mismas reescrituras que el flow_mod saliente."""
        self.enviar(PROTO_TCP, H2, 5000)
        fm = [f for f in self.conn.flow_mods() if f.match.in_port != cfg.PUBLIC_PORT][0]
        eth, _ = self.salida()
        a = {x.type: x for x in fm.actions}
        self.assertEqual(eth.src, a[of.OFPAT_SET_DL_SRC].dl_addr)
        self.assertEqual(eth.dst, a[of.OFPAT_SET_DL_DST].dl_addr)
        self.assertEqual(eth.payload.srcip, a[of.OFPAT_SET_NW_SRC].nw_addr)
        self.assertEqual(eth.payload.payload.srcport, a[of.OFPAT_SET_TP_SRC].tp_port)

    def test_los_flujos_se_instalan_antes_que_el_packet_out(self):
        self.enviar(PROTO_TCP, H2, 5000)
        tipos = [type(m) for m in self.conn.sent]
        self.assertEqual(tipos, [of.ofp_flow_mod, of.ofp_flow_mod, of.ofp_packet_out])

    def test_segundo_paquete_de_la_misma_conexion_tambien_se_reenvia_si_llega_al_controlador(self):
        # (lo normal es que ya lo haga el switch; si llega igual, no se pierde)
        self.enviar(PROTO_TCP, H2, 5000)
        self.enviar(PROTO_TCP, H2, 5000)
        self.assertEqual(len(self.conn.packet_outs()), 2)
        self.assertEqual(len(self.router.nat_table), 1)

    def test_pool_agotado_no_reenvia(self):
        self.router.nat_table = NatTable(port_min=1024, port_max=1024)
        self.enviar(PROTO_TCP, H2, 80)
        self.enviar(PROTO_TCP, H3, 80)
        self.assertEqual(len(self.conn.packet_outs()), 1)

    def test_la_ip_publica_sale_de_la_entrada_nat(self):
        self.router.nat_table = NatTable(public_ip=IPAddr("10.9.9.9"))
        self.enviar(PROTO_TCP, H2, 5000)
        self.assertEqual(self.salida()[0].payload.srcip, IPAddr("10.9.9.9"))


class TestPrimerPaqueteTrasArp(Base):
    def test_sin_mac_el_paquete_sale_recien_al_llegar_el_reply(self):
        otro, mac = IPAddr("200.0.0.7"), EthAddr("00:00:00:00:00:77")
        self.enviar(PROTO_UDP, H2, 5000, dst=otro, dport=53)
        self.assertEqual(self.conn.flow_mods(), [])
        n = len(self.conn.packet_outs())                        # solo la ARP request
        self.router.handle_arp(arp_reply_event(otro, mac, cfg.PUBLIC_PORT))
        self.assertEqual(len(self.conn.packet_outs()), n + 1)
        eth, puertos = self.salida()
        self.assertEqual((eth.dst, eth.payload.dstip, puertos), (mac, otro, [cfg.PUBLIC_PORT]))
        self.assertEqual(eth.payload.srcip, cfg.PUBLIC_IP)
        self.assertTrue(checksums_validos(eth))

    def test_varios_pendientes_salen_en_orden_y_cada_uno_con_su_puerto(self):
        otro, mac = IPAddr("200.0.0.7"), EthAddr("00:00:00:00:00:77")
        self.enviar(PROTO_UDP, H2, 5000, dst=otro, dport=53)
        self.enviar(PROTO_UDP, H3, 5000, dst=otro, dport=53)
        n = len(self.conn.packet_outs())
        self.router.handle_arp(arp_reply_event(otro, mac, cfg.PUBLIC_PORT))
        puertos = [self.salida(i)[0].payload.payload.srcport for i in (n, n + 1)]
        self.assertEqual(puertos, [5000, 1024])


if __name__ == '__main__':
    unittest.main(verbosity=2)
