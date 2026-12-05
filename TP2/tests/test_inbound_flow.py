"""Tests del flujo entrante NAT en ProtoRouter (sin Mininet ni POX corriendo).

Ejecutar desde la raíz del repo:
    PYTHONPATH=pox:pox/ext python3 tests/test_inbound_flow.py
"""

import unittest

from pox.lib.addresses import EthAddr, IPAddr
import pox.openflow.libopenflow_01 as of

import nat_config as cfg

cfg.PUBLIC_PORT = 1    # los tests fijan el puerto público (la detección automática: test_config.py)
from nat_table import NatTable, PROTO_TCP, PROTO_UDP
from protorouter import ProtoRouter
from test_pending_queue import FakeConnection, arp_reply_event
from test_outbound_flow import (H1, H1_MAC, H2, H3, MAC, PORT, l4_event, acciones)


class Base(unittest.TestCase):
    def setUp(self):
        self.conn = FakeConnection()
        self.router = ProtoRouter(self.conn)
        self.router.arp_table.learn(H1, H1_MAC, cfg.PUBLIC_PORT)

    def enviar(self, proto, src, sport, dst=H1, dport=80):
        self.router.handle_ip(l4_event(proto, src, sport, dst, dport))

    def entrantes(self):
        return [f for f in self.conn.flow_mods() if f.match.in_port == cfg.PUBLIC_PORT]

    def salientes(self):
        return [f for f in self.conn.flow_mods() if f.match.in_port != cfg.PUBLIC_PORT]


class TestFlujoEntrante(Base):
    def test_cada_conexion_instala_un_flujo_por_sentido(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.assertEqual((len(self.salientes()), len(self.entrantes())), (1, 1))

    def test_match_es_la_respuesta_del_servidor_hacia_la_ip_y_puerto_publicos(self):
        self.enviar(PROTO_TCP, H2, 5000, dport=80)
        m = self.entrantes()[0].match
        self.assertEqual((m.in_port, m.dl_type, m.nw_proto), (cfg.PUBLIC_PORT, 0x800, PROTO_TCP))
        self.assertEqual((m.nw_src, m.tp_src), (H1, 80))
        self.assertEqual((m.nw_dst, m.tp_dst), (cfg.PUBLIC_IP, 5000))

    def test_reescribe_macs_ip_y_puerto_destino_y_sale_por_el_puerto_del_host(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.assertEqual(acciones(self.entrantes()[0]), [
            (of.OFPAT_SET_DL_SRC, cfg.PRIVATE_MAC),
            (of.OFPAT_SET_DL_DST, MAC[H2]),               # la del host, sacada del paquete
            (of.OFPAT_SET_NW_DST, H2),
            (of.OFPAT_SET_TP_DST, 5000),
            (of.OFPAT_OUTPUT, PORT[H2]),
        ])

    def test_udp(self):
        self.enviar(PROTO_UDP, H2, 5000, dport=53)
        fm = self.entrantes()[0]
        self.assertEqual(fm.match.nw_proto, PROTO_UDP)
        self.assertEqual(fm.match.tp_src, 53)
        self.assertEqual(acciones(fm)[2:4], [(of.OFPAT_SET_NW_DST, H2), (of.OFPAT_SET_TP_DST, 5000)])

    def test_expira_por_inactividad(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.assertEqual(self.entrantes()[0].idle_timeout, cfg.FLOW_IDLE_TIMEOUT)

    def test_dos_hosts_mismo_puerto_privado_se_distinguen_por_puerto_publico(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.enviar(PROTO_TCP, H3, 5000)         # recibe el puerto público 1024
        a, b = self.entrantes()
        self.assertEqual(a.match.tp_dst, 5000)
        self.assertEqual(b.match.tp_dst, 1024)
        # y cada uno vuelve a su host, con el puerto privado original
        self.assertEqual(acciones(a)[2:], [(of.OFPAT_SET_NW_DST, H2), (of.OFPAT_SET_TP_DST, 5000),
                                            (of.OFPAT_OUTPUT, PORT[H2])])
        self.assertEqual(acciones(b)[2:], [(of.OFPAT_SET_NW_DST, H3), (of.OFPAT_SET_TP_DST, 5000),
                                            (of.OFPAT_OUTPUT, PORT[H3])])

    def test_mismo_socket_a_dos_servidores_instala_un_entrante_por_servidor(self):
        otro = IPAddr("200.0.0.7")
        self.router.arp_table.learn(otro, EthAddr("00:00:00:00:00:77"), cfg.PUBLIC_PORT)
        self.enviar(PROTO_TCP, H2, 5000, dst=H1)
        self.enviar(PROTO_TCP, H2, 5000, dst=otro)
        a, b = self.entrantes()
        self.assertEqual((a.match.nw_src, b.match.nw_src), (H1, otro))
        self.assertEqual(a.match.tp_dst, b.match.tp_dst)        # misma traducción

    def test_la_ip_publica_del_match_sale_de_la_entrada_nat(self):
        self.router.nat_table = NatTable(public_ip=IPAddr("10.9.9.9"))
        self.enviar(PROTO_TCP, H2, 5000)
        self.assertEqual(self.entrantes()[0].match.nw_dst, IPAddr("10.9.9.9"))

    def test_pool_agotado_no_instala_ninguno_de_los_dos(self):
        self.router.nat_table = NatTable(port_min=1024, port_max=1024)
        self.enviar(PROTO_TCP, H2, 80)
        self.enviar(PROTO_TCP, H3, 80)
        self.assertEqual((len(self.salientes()), len(self.entrantes())), (1, 1))

    def test_sin_mac_del_destino_no_instala_nada_hasta_el_reply(self):
        otro, mac = IPAddr("200.0.0.7"), EthAddr("00:00:00:00:00:77")
        self.enviar(PROTO_UDP, H2, 5000, dst=otro, dport=53)
        self.assertEqual(self.conn.flow_mods(), [])
        self.router.handle_arp(arp_reply_event(otro, mac, cfg.PUBLIC_PORT))
        self.assertEqual((len(self.salientes()), len(self.entrantes())), (1, 1))
        self.assertEqual(self.entrantes()[0].match.nw_src, otro)

if __name__ == '__main__':
    unittest.main(verbosity=2)
