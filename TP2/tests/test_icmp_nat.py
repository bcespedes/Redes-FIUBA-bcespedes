"""Tests del NAT de ICMP echo (por controlador, sin flujos) en ProtoRouter.

Ejecutar desde la raíz del repo:
    PYTHONPATH=pox:pox/ext python3 tests/test_icmp_nat.py
"""

import unittest

from pox.lib.addresses import EthAddr, IPAddr
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.ipv4 import ipv4
from pox.lib.packet.icmp import icmp, echo
import pox.openflow.libopenflow_01 as of

import nat_config as cfg

cfg.PUBLIC_PORT = 1    # los tests fijan el puerto público (la detección automática: test_config.py)
from nat_table import NatTable, PROTO_ICMP
from nat_utils import extract_icmp_echo
from protorouter import ProtoRouter
from test_pending_queue import FakeConnection, FakeEvent, arp_reply_event

H1 = IPAddr("200.0.0.1")
H1_MAC = EthAddr("00:00:00:00:00:99")           # distinta de la de la topología
H2 = IPAddr("192.168.1.2")
H3 = IPAddr("192.168.1.3")
MAC = {H2: EthAddr("00:00:00:00:00:02"), H3: EthAddr("00:00:00:00:00:03")}
PORT = {H2: 2, H3: 3}


def icmp_packet(tipo, src, dst, src_mac, dst_mac, ident=5000, seq=1):
    msg = icmp(type=tipo, payload=echo(id=ident, seq=seq))
    ip = ipv4(srcip=src, dstip=dst, protocol=ipv4.ICMP_PROTOCOL, payload=msg)
    eth = ethernet(type=ethernet.IP_TYPE, src=src_mac, dst=dst_mac, payload=ip)
    return ethernet(raw=eth.pack())             # tal como lo parsearía POX


def request(src, ident=5000, dst=H1, seq=1):
    return FakeEvent(icmp_packet(8, src, dst, MAC[src], cfg.PRIVATE_MAC, ident, seq), PORT[src])


def reply(dst_public_ip, ident, src=H1, port=cfg.PUBLIC_PORT):
    return FakeEvent(icmp_packet(0, src, dst_public_ip, H1_MAC, cfg.PUBLIC_MAC, ident), port)


def salida(out):
    """(ethernet parseado, puertos de salida) de un packet_out."""
    return ethernet(raw=out.data), [a.port for a in out.actions]


class Base(unittest.TestCase):
    def setUp(self):
        self.conn = FakeConnection()
        self.router = ProtoRouter(self.conn)
        self.router.arp_table.learn(H1, H1_MAC, cfg.PUBLIC_PORT)

    def ping(self, src=H2, ident=5000, dst=H1, seq=1):
        self.router.handle_ip(request(src, ident, dst, seq))

    def pong(self, ident, ip=cfg.PUBLIC_IP, **kw):
        self.router.handle_ip(reply(ip, ident, **kw))


class TestEchoRequestSaliente(Base):
    def test_reescribe_ip_id_y_macs_y_sale_por_el_puerto_publico(self):
        self.ping(H2, ident=5000)
        (out,) = self.conn.packet_outs()
        pkt, puertos = salida(out)
        ip = pkt.payload
        self.assertEqual(puertos, [cfg.PUBLIC_PORT])
        self.assertEqual((pkt.src, pkt.dst), (cfg.PUBLIC_MAC, H1_MAC))
        self.assertEqual((ip.srcip, ip.dstip), (cfg.PUBLIC_IP, H1))
        self.assertEqual(ip.payload.payload.id, 5000)           # id libre y >= 1024: se mantiene

    def test_id_privilegiado_recibe_uno_del_pool(self):
        self.ping(H2, ident=7)
        pkt, _ = salida(self.conn.packet_outs()[0])
        self.assertEqual(pkt.payload.payload.payload.id, 1024)

    def test_no_instala_flujos(self):
        self.ping()
        self.assertEqual(self.conn.flow_mods(), [])

    def test_crea_una_entrada_icmp_por_id(self):
        self.ping(H2, ident=5000)
        self.ping(H2, ident=5000, seq=2)
        self.assertEqual(len(self.router.nat_table), 1)
        e = self.router.nat_table.lookup_outbound(PROTO_ICMP, H2, 5000)
        self.assertEqual((e.public_ip, e.public_port), (cfg.PUBLIC_IP, 5000))
        self.assertEqual(len(self.conn.packet_outs()), 2)       # cada echo pasa por el controlador

    def test_dos_hosts_con_el_mismo_id_reciben_ids_publicos_distintos(self):
        self.ping(H2, ident=5000)
        self.ping(H3, ident=5000)
        ids = [salida(o)[0].payload.payload.payload.id for o in self.conn.packet_outs()]
        self.assertEqual(ids, [5000, 1024])

    def test_el_checksum_se_recalcula(self):
        self.ping(H2, ident=5000)
        pkt, _ = salida(self.conn.packet_outs()[0])
        ip = pkt.payload
        self.assertEqual(ipv4(raw=ip.pack()).csum, ip.csum)
        sin = icmp(type=0, payload=echo(id=0, seq=0))           # distinto id -> distinto checksum
        self.assertNotEqual(sin.hdr(sin.payload.pack()), ip.payload.hdr(ip.payload.payload.pack()))

    def test_sin_mac_del_destino_encola_y_el_reply_arp_lo_drena_traducido(self):
        otro, mac = IPAddr("200.0.0.7"), EthAddr("00:00:00:00:00:77")
        self.ping(H2, dst=otro)
        self.assertEqual(len(self.router.nat_table), 0)
        n = len(self.conn.packet_outs())                        # la ARP request
        self.router.handle_arp(arp_reply_event(otro, mac, cfg.PUBLIC_PORT))
        pkt, puertos = salida(self.conn.packet_outs()[n])
        self.assertEqual((pkt.dst, pkt.payload.srcip, puertos), (mac, cfg.PUBLIC_IP, [cfg.PUBLIC_PORT]))

    def test_pool_agotado_descarta(self):
        self.router.nat_table = NatTable(port_min=1024, port_max=1024)
        self.ping(H2, ident=5000)
        self.ping(H3, ident=6000)
        self.assertEqual(len(self.conn.packet_outs()), 1)

    def test_otros_tipos_icmp_se_descartan(self):
        msg = icmp(type=13)
        msg.payload = b"\x00" * 32
        ip = ipv4(srcip=H2, dstip=H1, protocol=ipv4.ICMP_PROTOCOL, payload=msg)
        eth = ethernet(type=ethernet.IP_TYPE, src=MAC[H2], dst=cfg.PRIVATE_MAC, payload=ip)
        self.router.handle_ip(FakeEvent(ethernet(raw=eth.pack()), PORT[H2]))
        self.assertEqual(self.conn.packet_outs(), [])
        self.assertEqual(len(self.router.nat_table), 0)


class TestEchoReplyEntrante(Base):
    def setUp(self):
        super().setUp()
        self.ping(H2, ident=5000)
        self.conn.sent.clear()

    def test_vuelve_al_host_con_ip_id_y_macs_privados(self):
        self.pong(5000)
        (out,) = self.conn.packet_outs()
        pkt, puertos = salida(out)
        ip = pkt.payload
        self.assertEqual(puertos, [PORT[H2]])
        self.assertEqual((pkt.src, pkt.dst), (cfg.PRIVATE_MAC, MAC[H2]))
        self.assertEqual((ip.srcip, ip.dstip), (H1, H2))
        self.assertEqual(ip.payload.type, 0)
        self.assertEqual(ip.payload.payload.id, 5000)

    def test_no_instala_flujos(self):
        self.pong(5000)
        self.assertEqual(self.conn.flow_mods(), [])

    def test_cada_reply_se_enruta_a_su_host(self):
        self.ping(H3, ident=5000)                                 # id público 1024
        self.conn.sent.clear()
        self.pong(1024)
        pkt, puertos = salida(self.conn.packet_outs()[0])
        self.assertEqual((pkt.dst, pkt.payload.dstip, puertos), (MAC[H3], H3, [PORT[H3]]))
        self.assertEqual(pkt.payload.payload.payload.id, 5000)  # el id original del host

    def test_id_sin_traduccion_se_descarta(self):
        self.pong(999)
        self.assertEqual(self.conn.packet_outs(), [])

    def test_reply_por_un_puerto_privado_no_se_traduce(self):
        self.router.handle_ip(reply(cfg.PUBLIC_IP, 5000, port=PORT[H3]))
        self.assertEqual(self.conn.packet_outs(), [])

    def test_echo_request_desde_afuera_no_se_traduce_se_responde_el_router(self):
        pkt = icmp_packet(8, H1, cfg.PUBLIC_IP, H1_MAC, cfg.PUBLIC_MAC, 5000)
        self.router.handle_ip(FakeEvent(pkt, cfg.PUBLIC_PORT))
        (out,) = self.conn.packet_outs()
        eth, puertos = salida(out)
        self.assertEqual(puertos, [cfg.PUBLIC_PORT])             # vuelve a h1, nunca a un host privado
        self.assertEqual(eth.payload.payload.type, 0)

    def test_host_desconocido_descarta(self):
        self.router.arp_table.remove(H2)
        self.pong(5000)
        self.assertEqual(self.conn.packet_outs(), [])

    def test_la_ip_publica_sale_de_la_configuracion(self):
        self.router.nat_table = NatTable(public_ip=IPAddr("10.9.9.9"))
        self.ping(H2, ident=88)
        pkt, _ = salida(self.conn.packet_outs()[-1])
        self.assertEqual(pkt.payload.srcip, IPAddr("10.9.9.9"))


class TestExtractIcmpEcho(unittest.TestCase):
    def ip(self, tipo):
        return icmp_packet(tipo, H2, H1, MAC[H2], cfg.PRIVATE_MAC, ident=42).payload

    def test_request_y_reply(self):
        self.assertEqual(tuple(extract_icmp_echo(self.ip(8))[0]), (8, 42))
        self.assertEqual(tuple(extract_icmp_echo(self.ip(0))[0]), (0, 42))

    def test_otro_tipo_se_rechaza(self):
        info, motivo = extract_icmp_echo(self.ip(13))
        self.assertIsNone(info)
        self.assertIn("13", motivo)

    def test_tcp_no_es_icmp(self):
        ip = ipv4(srcip=H2, dstip=H1, protocol=6)
        ip.payload = b""
        self.assertIsNone(extract_icmp_echo(ipv4(raw=ip.pack()))[0])


if __name__ == '__main__':
    unittest.main(verbosity=2)
