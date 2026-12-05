"""Tests del tráfico dirigido al router, privado->privado y entrante sin traducción.

Ejecutar desde la raíz del repo:
    PYTHONPATH=pox:pox/ext python3 tests/test_router_traffic.py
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
from nat_table import PROTO_TCP, PROTO_UDP
from protorouter import ProtoRouter
from test_pending_queue import FakeConnection, FakeClock, FakeEvent, arp_reply_event
from test_outbound_flow import H1, H1_MAC, H2, H3, MAC, PORT, l4_event, acciones
from test_icmp_nat import icmp_packet
from test_flow_expiry import FakeFlowRemoved

H4 = IPAddr("192.168.1.4")
MAC[H4] = EthAddr("00:00:00:00:00:04")
PORT[H4] = 4


def public_l4(proto, src, sport, dst, dport, src_mac=H1_MAC, dst_mac=cfg.PUBLIC_MAC):
    if proto == PROTO_TCP:
        seg = tcp()
        seg.seq, seg.ack, seg.off, seg.SYN, seg.ACK, seg.win, seg.payload = 1, 1, 5, True, True, 1000, b""
    else:
        seg = udp()
        seg.payload = b"ecos"          # largo par: el checksum UDP de POX falla con payload impar en Python 3
    seg.srcport, seg.dstport = sport, dport
    ip = ipv4(srcip=src, dstip=dst, protocol=proto)
    ip.payload = seg
    eth = ethernet(type=ethernet.IP_TYPE, src=src_mac, dst=dst_mac)
    eth.payload = ip
    return FakeEvent(ethernet(raw=eth.pack()), cfg.PUBLIC_PORT)


def salida(out):
    return ethernet(raw=out.data), [a.port for a in out.actions]


class Base(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.conn = FakeConnection()
        self.router = ProtoRouter(self.conn, clock=self.clock)
        self.router.arp_table.learn(H1, H1_MAC, cfg.PUBLIC_PORT)

    def ping_router(self, src, dst, ident=9, seq=3, tipo=8, port=None, src_mac=None, dst_mac=None):
        if port is None:
            port = PORT[src]
        pkt = icmp_packet(tipo, src, dst, src_mac or MAC[src], dst_mac or cfg.PRIVATE_MAC, ident, seq)
        self.router.handle_ip(FakeEvent(pkt, port))

    def privado(self, proto, src, sport, dst, dport):
        ev = l4_event(proto, src, sport, H1, dport)               # armo el paquete y le cambio el destino
        pkt = ev.parsed
        pkt.payload.dstip = dst
        self.router.handle_ip(FakeEvent(ethernet(raw=pkt.pack()), PORT[src]))

    def flujos(self):
        return self.conn.flow_mods()

    def salidas(self):
        return [salida(o) for o in self.conn.packet_outs()]


class TestPingAlRouter(Base):
    def test_responde_el_echo_a_la_ip_privada_del_router(self):
        self.ping_router(H2, cfg.PRIVATE_IP)
        (eth, puertos), = self.salidas()
        ip, msg = eth.payload, eth.payload.payload
        self.assertEqual(puertos, [PORT[H2]])
        self.assertEqual((eth.src, eth.dst), (cfg.PRIVATE_MAC, MAC[H2]))
        self.assertEqual((ip.srcip, ip.dstip), (cfg.PRIVATE_IP, H2))
        self.assertEqual((msg.type, msg.payload.id, msg.payload.seq), (0, 9, 3))

    def test_la_ip_publica_tambien_responde_desde_la_red_privada(self):
        self.ping_router(H2, cfg.PUBLIC_IP)
        (eth, puertos), = self.salidas()
        self.assertEqual((eth.payload.srcip, eth.payload.dstip, puertos), (cfg.PUBLIC_IP, H2, [PORT[H2]]))
        self.assertEqual(eth.src, cfg.PRIVATE_MAC)               # la interfaz por la que entró

    def test_desde_la_red_publica_responde_con_la_mac_publica(self):
        self.ping_router(H1, cfg.PUBLIC_IP, port=cfg.PUBLIC_PORT, src_mac=H1_MAC, dst_mac=cfg.PUBLIC_MAC)
        (eth, puertos), = self.salidas()
        self.assertEqual((eth.src, eth.dst, puertos), (cfg.PUBLIC_MAC, H1_MAC, [cfg.PUBLIC_PORT]))
        self.assertEqual((eth.payload.srcip, eth.payload.dstip), (cfg.PUBLIC_IP, H1))

    def test_la_ip_privada_del_router_no_es_alcanzable_desde_afuera(self):
        self.ping_router(H1, cfg.PRIVATE_IP, port=cfg.PUBLIC_PORT, src_mac=H1_MAC, dst_mac=cfg.PUBLIC_MAC)
        self.assertEqual(self.conn.packet_outs(), [])

    def test_no_crea_traduccion_ni_flujos_ni_pide_arp(self):
        self.ping_router(H2, cfg.PRIVATE_IP)
        self.assertEqual((len(self.router.nat_table), self.flujos()), (0, []))
        self.assertEqual(len(self.conn.packet_outs()), 1)        # solo la respuesta

    def test_el_checksum_de_la_respuesta_es_valido(self):
        self.ping_router(H2, cfg.PRIVATE_IP)
        eth, _ = self.salidas()[0]
        self.assertEqual(ipv4(raw=eth.payload.pack()).csum, eth.payload.csum)

    def test_otros_tipos_icmp_dirigidos_al_router_se_descartan(self):
        self.ping_router(H2, cfg.PRIVATE_IP, tipo=0)
        self.assertEqual(self.conn.packet_outs(), [])

    def test_tcp_y_udp_dirigidos_al_router_se_descartan(self):
        for proto in (PROTO_TCP, PROTO_UDP):
            for dst in (cfg.PRIVATE_IP, cfg.PUBLIC_IP):
                self.privado(proto, H2, 5000, dst, 80)
        self.assertEqual((self.conn.sent, len(self.router.nat_table)), ([], 0))


class TestPrivadoAPrivado(Base):
    def setUp(self):
        super().setUp()
        self.router.arp_table.learn(H3, MAC[H3], PORT[H3])

    def test_se_rutea_sin_nat_por_el_puerto_del_destino(self):
        self.privado(PROTO_TCP, H2, 5000, H3, 80)
        (eth, puertos), = self.salidas()
        ip, seg = eth.payload, eth.payload.payload
        self.assertEqual(puertos, [PORT[H3]])
        self.assertEqual((eth.src, eth.dst), (cfg.PRIVATE_MAC, MAC[H3]))
        self.assertEqual((ip.srcip, ip.dstip), (H2, H3))         # IP y puerto sin tocar
        self.assertEqual((seg.srcport, seg.dstport), (5000, 80))

    def test_no_crea_entradas_nat(self):
        self.privado(PROTO_TCP, H2, 5000, H3, 80)
        self.privado(PROTO_UDP, H2, 5001, H3, 53)
        self.assertEqual(len(self.router.nat_table), 0)

    def test_instala_un_flujo_por_ip_con_las_macs_y_el_puerto(self):
        self.privado(PROTO_UDP, H2, 5000, H3, 9999)
        (fm,) = self.flujos()
        m = fm.match
        self.assertEqual((m.in_port, m.dl_type, m.nw_src, m.nw_dst), (PORT[H2], 0x800, H2, H3))
        self.assertEqual(acciones(fm), [(of.OFPAT_SET_DL_SRC, cfg.PRIVATE_MAC),
                                        (of.OFPAT_SET_DL_DST, MAC[H3]),
                                        (of.OFPAT_OUTPUT, PORT[H3])])
        self.assertEqual(fm.idle_timeout, cfg.FLOW_IDLE_TIMEOUT)

    def test_el_flujo_privado_no_pide_flow_removed(self):
        self.privado(PROTO_UDP, H2, 5000, H3, 9999)
        self.assertFalse(self.flujos()[0].flags & of.OFPFF_SEND_FLOW_REM)

    def test_icmp_entre_hosts_privados_tambien_se_rutea(self):
        self.ping_router(H2, H3)
        (eth, puertos), = self.salidas()
        self.assertEqual((eth.payload.srcip, eth.payload.dstip, puertos), (H2, H3, [PORT[H3]]))
        self.assertEqual(eth.payload.payload.type, 8)

    def test_sin_mac_del_destino_encola_y_el_arp_reply_lo_drena(self):
        self.privado(PROTO_UDP, H2, 5000, H4, 9999)
        self.assertEqual(self.flujos(), [])
        self.assertEqual(self.router.pending.count(H4), 1)
        n = len(self.conn.packet_outs())                         # la ARP request
        rep = arp_reply_event(H4, MAC[H4], PORT[H4])
        rep.parsed.payload.protodst = cfg.PRIVATE_IP
        rep.parsed.payload.hwdst = cfg.PRIVATE_MAC
        self.router.handle_arp(rep)
        eth, puertos = salida(self.conn.packet_outs()[n])
        self.assertEqual((eth.dst, eth.payload.srcip, puertos), (MAC[H4], H2, [PORT[H4]]))
        self.assertEqual(len(self.flujos()), 1)

    def test_a_si_mismo_se_descarta(self):
        self.privado(PROTO_UDP, H2, 5000, H2, 9999)
        self.assertEqual(self.conn.sent, [])

    def test_destino_en_el_mismo_puerto_se_descarta(self):
        self.router.arp_table.learn(H4, MAC[H4], PORT[H2])       # H4 "detrás" del puerto de H2
        self.privado(PROTO_UDP, H2, 5000, H4, 9999)
        self.assertEqual(self.conn.sent, [])

    def test_aprende_al_host_de_origen_con_su_trafico_ip(self):
        self.privado(PROTO_UDP, H2, 5000, H3, 9999)
        self.assertEqual((self.router.arp_table.get_mac(H2), self.router.arp_table.get_port(H2)),
                         (MAC[H2], PORT[H2]))


class TestEntranteSinTraduccion(Base):
    def test_tcp_y_udp_sin_traduccion_se_descartan_sin_flujos(self):
        for proto in (PROTO_TCP, PROTO_UDP):
            self.router.handle_ip(public_l4(proto, H1, 80, cfg.PUBLIC_IP, 5000))
        self.assertEqual(self.conn.sent, [])

    def test_icmp_reply_sin_traduccion_se_descarta(self):
        pkt = icmp_packet(0, H1, cfg.PUBLIC_IP, H1_MAC, cfg.PUBLIC_MAC, 4242)
        self.router.handle_ip(FakeEvent(pkt, cfg.PUBLIC_PORT))
        self.assertEqual(self.conn.sent, [])

    def test_origen_privado_por_el_puerto_publico_se_descarta(self):
        self.router.handle_ip(public_l4(PROTO_UDP, H2, 5000, cfg.PUBLIC_IP, 5000))
        self.router.handle_ip(public_l4(PROTO_UDP, H2, 5000, IPAddr("200.0.0.7"), 5000))
        self.assertEqual(self.conn.sent, [])

    def test_destino_que_no_es_el_router_se_descarta(self):
        self.router.handle_ip(public_l4(PROTO_UDP, H1, 80, IPAddr("200.0.0.7"), 5000))
        self.assertEqual(self.conn.sent, [])

    def test_con_traduccion_viva_la_respuesta_de_un_tercero_tambien_se_descarta(self):
        self.privado(PROTO_UDP, H2, 5000, H1, 9999)
        self.conn.sent.clear()
        otro = IPAddr("200.0.0.7")
        self.router.arp_table.learn(otro, EthAddr("00:00:00:00:00:77"), cfg.PUBLIC_PORT)
        self.router.handle_ip(public_l4(PROTO_UDP, otro, 9999, cfg.PUBLIC_IP, 5000))
        self.assertEqual(self.conn.sent, [])


class TestRespuestaConFlujoEntranteExpirado(Base):
    """UDP en un solo sentido: el saliente sigue vivo, el entrante expiró y llega la respuesta."""

    def setUp(self):
        super().setUp()
        self.privado(PROTO_UDP, H2, 5000, H1, 9999)
        self.salientes = [f for f in self.flujos() if f.match.in_port != cfg.PUBLIC_PORT]
        self.entrantes = [f for f in self.flujos() if f.match.in_port == cfg.PUBLIC_PORT]
        self.router._handle_FlowRemoved(FakeFlowRemoved(self.entrantes[0]))
        self.conn.sent.clear()

    def test_la_traduccion_sobrevive_con_el_saliente_vivo(self):
        self.assertEqual(len(self.router.nat_table), 1)

    def test_la_respuesta_se_reenvia_traducida_y_se_reinstala_el_flujo(self):
        self.router.handle_ip(public_l4(PROTO_UDP, H1, 9999, cfg.PUBLIC_IP, 5000))
        (eth, puertos), = self.salidas()
        ip, seg = eth.payload, eth.payload.payload
        self.assertEqual(puertos, [PORT[H2]])
        self.assertEqual((eth.src, eth.dst), (cfg.PRIVATE_MAC, MAC[H2]))
        self.assertEqual((ip.srcip, ip.dstip, seg.srcport, seg.dstport), (H1, H2, 9999, 5000))
        (fm,) = self.flujos()
        self.assertEqual((fm.match.in_port, fm.match.tp_dst), (cfg.PUBLIC_PORT, 5000))

    def test_con_el_flujo_reinstalado_la_traduccion_se_libera_al_expirar_todo(self):
        self.router.handle_ip(public_l4(PROTO_UDP, H1, 9999, cfg.PUBLIC_IP, 5000))
        self.router._handle_FlowRemoved(FakeFlowRemoved(self.salientes[0]))
        self.assertEqual(len(self.router.nat_table), 1)          # el entrante reinstalado sigue vivo
        self.router._handle_FlowRemoved(FakeFlowRemoved(self.flujos()[0]))
        self.assertEqual(len(self.router.nat_table), 0)

    def test_si_el_host_privado_es_desconocido_se_descarta(self):
        self.router.arp_table.remove(H2)
        self.router.handle_ip(public_l4(PROTO_UDP, H1, 9999, cfg.PUBLIC_IP, 5000))
        self.assertEqual(self.conn.sent, [])

    def test_tras_liberarse_todo_ya_no_hay_traduccion(self):
        self.router._handle_FlowRemoved(FakeFlowRemoved(self.salientes[0]))
        self.assertEqual(len(self.router.nat_table), 0)
        self.router.handle_ip(public_l4(PROTO_UDP, H1, 9999, cfg.PUBLIC_IP, 5000))
        self.assertEqual(self.conn.sent, [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
