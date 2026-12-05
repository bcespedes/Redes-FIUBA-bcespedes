"""Tests del flujo saliente NAT en ProtoRouter (sin Mininet ni POX corriendo).

Ejecutar desde la raíz del repo:
    PYTHONPATH=pox:pox/ext python3 tests/test_outbound_flow.py
"""

import unittest

from pox.lib.addresses import EthAddr, IPAddr
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.ipv4 import ipv4
from pox.lib.packet.tcp import tcp
from pox.lib.packet.udp import udp
import pox.openflow.libopenflow_01 as of

import nat_config as cfg

cfg.PUBLIC_PORT = 1    # los tests fijan el puerto público (la detección automática: test_config.py)
from nat_table import NatTable, PROTO_TCP, PROTO_UDP
from protorouter import ProtoRouter
from test_pending_queue import FakeConnection, FakeEvent, arp_reply_event, echo_request

H1 = IPAddr("200.0.0.1")
H1_MAC = EthAddr("00:00:00:00:00:99")           # distinta de la de la topología
H2 = IPAddr("192.168.1.2")
H3 = IPAddr("192.168.1.3")
MAC = {H2: EthAddr("00:00:00:00:00:02"), H3: EthAddr("00:00:00:00:00:03")}
PORT = {H2: 2, H3: 3}


def l4_event(proto, src, sport, dst, dport):
    if proto == PROTO_TCP:
        seg = tcp()
        seg.seq, seg.ack, seg.off, seg.SYN, seg.win, seg.payload = 1, 0, 5, True, 1000, b""
    else:
        seg = udp()
        seg.payload = b"hola"
    seg.srcport, seg.dstport = sport, dport
    ip = ipv4(srcip=src, dstip=dst, protocol=proto)
    ip.payload = seg
    eth = ethernet(type=ethernet.IP_TYPE, src=MAC[src], dst=cfg.PRIVATE_MAC)
    eth.payload = ip
    return FakeEvent(ethernet(raw=eth.pack()), PORT[src])


def acciones(fm):
    """Acciones del flow_mod como [(tipo, valor)]."""
    out = []
    for a in fm.actions:
        if a.type in (of.OFPAT_SET_DL_SRC, of.OFPAT_SET_DL_DST):
            out.append((a.type, a.dl_addr))
        elif a.type in (of.OFPAT_SET_NW_SRC, of.OFPAT_SET_NW_DST):
            out.append((a.type, a.nw_addr))
        elif a.type in (of.OFPAT_SET_TP_SRC, of.OFPAT_SET_TP_DST):
            out.append((a.type, a.tp_port))
        elif a.type == of.OFPAT_OUTPUT:
            out.append((a.type, a.port))
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self.conn = FakeConnection()
        self.router = ProtoRouter(self.conn)
        self.router.arp_table.learn(H1, H1_MAC, cfg.PUBLIC_PORT)

    def enviar(self, proto, src, sport, dst=H1, dport=80):
        self.router.handle_ip(l4_event(proto, src, sport, dst, dport))

    def flujos(self):
        return self.conn.flow_mods()

    def salientes(self):
        """Solo los flujos que matchean tráfico del lado privado (el entrante es del commit 20)."""
        return [f for f in self.flujos() if f.match.in_port != cfg.PUBLIC_PORT]


class TestFlujoSaliente(Base):
    def test_tcp_instala_un_flujo_con_el_match_de_la_5_tupla(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.assertEqual(len(self.salientes()), 1)
        m = self.salientes()[0].match
        self.assertEqual((m.in_port, m.dl_type, m.nw_proto), (PORT[H2], 0x800, PROTO_TCP))
        self.assertEqual((m.nw_src, m.tp_src, m.nw_dst, m.tp_dst), (H2, 5000, H1, 80))

    def test_tcp_reescribe_macs_ip_y_puerto_origen(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.assertEqual(acciones(self.salientes()[0]), [
            (of.OFPAT_SET_DL_SRC, cfg.PUBLIC_MAC),
            (of.OFPAT_SET_DL_DST, H1_MAC),                  # la aprendida por ARP
            (of.OFPAT_SET_NW_SRC, cfg.PUBLIC_IP),
            (of.OFPAT_SET_TP_SRC, 5000),                    # se reutiliza el puerto privado
            (of.OFPAT_OUTPUT, cfg.PUBLIC_PORT),
        ])

    def test_udp(self):
        self.enviar(PROTO_UDP, H2, 5000, dport=53)
        fm = self.salientes()[0]
        self.assertEqual(fm.match.nw_proto, PROTO_UDP)
        self.assertEqual(fm.match.tp_dst, 53)
        self.assertEqual(acciones(fm)[2:4], [(of.OFPAT_SET_NW_SRC, cfg.PUBLIC_IP),
                                              (of.OFPAT_SET_TP_SRC, 5000)])

    def test_el_flujo_expira_por_inactividad(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.assertEqual(self.salientes()[0].idle_timeout, cfg.FLOW_IDLE_TIMEOUT)

    def test_crea_la_entrada_nat(self):
        self.enviar(PROTO_TCP, H2, 5000)
        e = self.router.nat_table.lookup_outbound(PROTO_TCP, H2, 5000)
        self.assertEqual((e.public_ip, e.public_port), (cfg.PUBLIC_IP, 5000))

    def test_misma_conexion_dos_veces_no_duplica_la_entrada(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.enviar(PROTO_TCP, H2, 5000)
        self.assertEqual(len(self.router.nat_table), 1)
        self.assertEqual(acciones(self.salientes()[0]), acciones(self.salientes()[1]))

    def test_dos_hosts_con_el_mismo_puerto_privado(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.enviar(PROTO_TCP, H3, 5000)
        a, b = self.salientes()
        self.assertEqual(acciones(a)[3], (of.OFPAT_SET_TP_SRC, 5000))
        self.assertEqual(acciones(b)[3], (of.OFPAT_SET_TP_SRC, 1024))     # 5000 ya tomado
        self.assertEqual(b.match.nw_src, H3)
        self.assertEqual(len(self.router.nat_table), 2)

    def test_mismo_socket_hacia_dos_destinos_comparte_el_puerto_publico(self):
        otro = IPAddr("200.0.0.7")
        self.router.arp_table.learn(otro, EthAddr("00:00:00:00:00:77"), cfg.PUBLIC_PORT)
        self.enviar(PROTO_TCP, H2, 5000, dst=H1)
        self.enviar(PROTO_TCP, H2, 5000, dst=otro)
        a, b = self.salientes()
        self.assertEqual(len(self.router.nat_table), 1)
        self.assertEqual(acciones(a)[3], acciones(b)[3])                   # mismo puerto público
        self.assertNotEqual(acciones(a)[1], acciones(b)[1])                # cada uno con su MAC

    def test_tcp_y_udp_son_traducciones_distintas(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.enviar(PROTO_UDP, H2, 5000)
        self.assertEqual(len(self.router.nat_table), 2)

    def test_la_ip_publica_sale_de_la_configuracion(self):
        self.router.nat_table = NatTable(public_ip=IPAddr("10.9.9.9"))
        self.enviar(PROTO_TCP, H2, 5000)
        self.assertEqual(acciones(self.salientes()[0])[2], (of.OFPAT_SET_NW_SRC, IPAddr("10.9.9.9")))

    def test_pool_agotado_descarta_sin_flujo(self):
        self.router.nat_table = NatTable(port_min=1024, port_max=1024)
        self.enviar(PROTO_TCP, H2, 80)          # toma el 1024 (80 está fuera del pool)
        self.enviar(PROTO_TCP, H3, 80)          # no queda ninguno
        self.assertEqual(len(self.salientes()), 1)
        self.assertEqual(len(self.router.nat_table), 1)


class TestSinMacYTrafico(Base):
    def test_sin_mac_del_destino_encola_y_no_traduce(self):
        otro = IPAddr("200.0.0.7")
        self.enviar(PROTO_TCP, H2, 5000, dst=otro)
        self.assertEqual(self.flujos(), [])
        self.assertEqual(len(self.router.nat_table), 0)
        self.assertEqual(self.router.pending.count(otro), 1)

    def test_el_reply_drena_y_recien_ahi_se_instala_el_flujo(self):
        otro, mac = IPAddr("200.0.0.7"), EthAddr("00:00:00:00:00:77")
        self.enviar(PROTO_UDP, H2, 5000, dst=otro, dport=53)
        self.router.handle_arp(arp_reply_event(otro, mac, cfg.PUBLIC_PORT))
        fm = self.flujos()[0]
        self.assertEqual(acciones(fm)[1], (of.OFPAT_SET_DL_DST, mac))
        self.assertEqual(fm.match.nw_dst, otro)
        self.assertNotIn(otro, self.router.pending)

    def test_trafico_sin_puertos_que_no_es_icmp_se_descarta(self):
        ip = ipv4(srcip=H2, dstip=H1, protocol=99)              # sin puertos L4
        ip.payload = b"datos"
        eth = ethernet(type=ethernet.IP_TYPE, src=MAC[H2], dst=cfg.PRIVATE_MAC)
        eth.payload = ip
        self.router.handle_ip(FakeEvent(ethernet(raw=eth.pack()), PORT[H2]))
        self.assertEqual(self.flujos(), [])
        self.assertEqual(self.conn.packet_outs(), [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
