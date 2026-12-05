"""Tests de expiración de flujos y liberación de traducciones en ProtoRouter.

Ejecutar desde la raíz del repo:
    PYTHONPATH=pox:pox/ext python3 tests/test_flow_expiry.py
"""

import unittest

from pox.lib.addresses import EthAddr, IPAddr
import pox.openflow.libopenflow_01 as of

import nat_config as cfg

cfg.PUBLIC_PORT = 1    # los tests fijan el puerto público (la detección automática: test_config.py)
from nat_table import PROTO_ICMP, PROTO_TCP, PROTO_UDP
from protorouter import ProtoRouter
from test_pending_queue import FakeClock, FakeConnection
from test_outbound_flow import H1, H1_MAC, H2, H3, l4_event
from test_icmp_nat import request, reply


class FakeFlowRemoved(object):
    def __init__(self, fm, reason=of.OFPRR_IDLE_TIMEOUT):
        self.ofp = of.ofp_flow_removed()
        self.ofp.match = fm.match
        self.ofp.reason = reason


class Base(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.conn = FakeConnection()
        self.router = ProtoRouter(self.conn, clock=self.clock)
        self.router.arp_table.learn(H1, H1_MAC, cfg.PUBLIC_PORT)

    def enviar(self, proto, src, sport, dst=H1, dport=80):
        self.router.handle_ip(l4_event(proto, src, sport, dst, dport))

    def flujos(self):
        return self.conn.flow_mods()

    def saliente(self, i=0):
        return [f for f in self.flujos() if f.match.in_port != cfg.PUBLIC_PORT][i]

    def entrante(self, i=0):
        return [f for f in self.flujos() if f.match.in_port == cfg.PUBLIC_PORT][i]

    def expira(self, fm, reason=of.OFPRR_IDLE_TIMEOUT):
        self.router._handle_FlowRemoved(FakeFlowRemoved(fm, reason))

    def entradas(self):
        return len(self.router.nat_table)


class TestFlujosAvisanAlExpirar(Base):
    def test_ambos_flujos_piden_flow_removed(self):
        self.enviar(PROTO_TCP, H2, 5000)
        for fm in self.flujos():
            self.assertTrue(fm.flags & of.OFPFF_SEND_FLOW_REM)


class TestLiberacionTcpUdp(Base):
    def test_con_un_solo_flujo_expirado_la_entrada_sigue(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.expira(self.saliente())
        self.assertEqual(self.entradas(), 1)
        self.assertIsNotNone(self.router.nat_table.lookup_inbound(PROTO_TCP, 5000))

    def test_expirados_ambos_se_libera_en_cualquier_orden(self):
        for primero in ("saliente", "entrante"):
            with self.subTest(primero=primero):
                self.setUp()
                self.enviar(PROTO_TCP, H2, 5000)
                a, b = (self.saliente(), self.entrante()) if primero == "saliente" else (self.entrante(), self.saliente())
                self.expira(a)
                self.assertEqual(self.entradas(), 1)
                self.expira(b)
                self.assertEqual(self.entradas(), 0)

    def test_el_puerto_liberado_se_puede_reasignar(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.enviar(PROTO_TCP, H3, 5000)                         # recibe 1024
        self.expira(self.saliente(0))
        self.expira(self.entrante(0))
        self.enviar(PROTO_TCP, H3, 6000)
        self.enviar(PROTO_TCP, H2, 7000)
        # el 5000 público quedó libre: lo toma el próximo host que lo pida
        self.assertIsNone(self.router.nat_table.lookup_inbound(PROTO_TCP, 5000))
        self.enviar(PROTO_UDP, H3, 5000)
        self.assertEqual(self.router.nat_table.lookup_inbound(PROTO_UDP, 5000).private_ip, H3)

    def test_mismo_socket_a_dos_servidores_se_libera_con_el_ultimo_flujo(self):
        otro = IPAddr("200.0.0.7")
        self.router.arp_table.learn(otro, EthAddr("00:00:00:00:00:77"), cfg.PUBLIC_PORT)
        self.enviar(PROTO_TCP, H2, 5000, dst=H1)
        self.enviar(PROTO_TCP, H2, 5000, dst=otro)
        self.assertEqual(self.entradas(), 1)
        for fm in (self.saliente(0), self.entrante(0), self.saliente(1)):
            self.expira(fm)
            self.assertEqual(self.entradas(), 1)
        self.expira(self.entrante(1))
        self.assertEqual(self.entradas(), 0)

    def test_el_flujo_expirado_se_reinstala_y_la_entrada_se_conserva(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.expira(self.saliente())                             # el cliente se quedó callado
        self.enviar(PROTO_TCP, H2, 5000)                         # vuelve a hablar
        self.assertEqual(self.entradas(), 1)
        self.expira(self.saliente(1))
        self.assertEqual(self.entradas(), 1)                     # el entrante (re)instalado sigue vivo
        self.expira(self.entrante(1))
        self.assertEqual(self.entradas(), 0)

    def test_tcp_y_udp_con_el_mismo_numero_son_independientes(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.enviar(PROTO_UDP, H2, 5000)
        self.expira(self.saliente(0))
        self.expira(self.entrante(0))
        self.assertEqual(self.entradas(), 1)
        self.assertIsNotNone(self.router.nat_table.lookup_inbound(PROTO_UDP, 5000))

    def test_cualquier_motivo_libera(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.expira(self.saliente(), of.OFPRR_HARD_TIMEOUT)
        self.expira(self.entrante(), of.OFPRR_DELETE)
        self.assertEqual(self.entradas(), 0)

    def test_un_aviso_repetido_o_de_un_flujo_desconocido_se_ignora(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.enviar(PROTO_TCP, H3, 5000)
        fm = self.saliente(0)
        self.expira(fm)
        self.expira(fm)                                          # repetido: no debe liberar el entrante pendiente
        self.assertEqual(self.entradas(), 2)
        self.expira(self.saliente(1))
        self.expira(self.entrante(1))
        self.assertEqual(self.entradas(), 1)                     # solo H3 liberado; H2 intacto

    def test_la_respuesta_posterior_a_la_liberacion_no_tiene_traduccion(self):
        self.enviar(PROTO_UDP, H2, 5000)
        self.expira(self.saliente())
        self.expira(self.entrante())
        self.assertIsNone(self.router.nat_table.lookup_inbound(PROTO_UDP, 5000))
        self.assertIsNone(self.router.nat_table.lookup_outbound(PROTO_UDP, H2, 5000))

    def test_no_queda_estado_residual_de_flujos(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.expira(self.saliente())
        self.expira(self.entrante())
        self.assertEqual(self.router._live_flows, {})


class TestVencimientoIcmp(Base):
    def ping(self, src=H2, ident=5000):
        self.router.handle_ip(request(src, ident))

    def test_se_libera_tras_el_timeout_sin_echos(self):
        self.ping()
        self.clock.advance(cfg.NAT_ICMP_TIMEOUT - 1)
        self.router.expire_icmp()
        self.assertEqual(self.entradas(), 1)
        self.clock.advance(1)
        self.router.expire_icmp()
        self.assertEqual(self.entradas(), 0)

    def test_cada_request_renueva_el_plazo(self):
        self.ping()
        for _ in range(5):
            self.clock.advance(cfg.NAT_ICMP_TIMEOUT - 1)
            self.ping()
            self.router.expire_icmp()
        self.assertEqual(self.entradas(), 1)

    def test_el_reply_tambien_renueva(self):
        self.ping()
        self.clock.advance(cfg.NAT_ICMP_TIMEOUT - 1)
        self.router.handle_ip(reply(cfg.PUBLIC_IP, 5000))
        self.clock.advance(cfg.NAT_ICMP_TIMEOUT - 1)
        self.router.expire_icmp()
        self.assertEqual(self.entradas(), 1)

    def test_solo_vence_la_entrada_inactiva(self):
        self.ping(H2, 5000)
        self.clock.advance(cfg.NAT_ICMP_TIMEOUT - 1)
        self.ping(H3, 6000)
        self.clock.advance(1)
        self.router.expire_icmp()
        self.assertIsNone(self.router.nat_table.lookup_outbound(PROTO_ICMP, H2, 5000))
        self.assertIsNotNone(self.router.nat_table.lookup_outbound(PROTO_ICMP, H3, 6000))

    def test_el_id_liberado_se_reasigna(self):
        self.ping(H2, 5000)
        self.clock.advance(cfg.NAT_ICMP_TIMEOUT)
        self.router.expire_icmp()
        self.ping(H3, 5000)
        self.assertEqual(self.router.nat_table.lookup_inbound(PROTO_ICMP, 5000).private_ip, H3)

    def test_no_toca_las_entradas_tcp(self):
        self.enviar(PROTO_TCP, H2, 5000)
        self.ping()
        self.clock.advance(cfg.NAT_ICMP_TIMEOUT)
        self.router.expire_icmp()
        self.assertEqual(self.entradas(), 1)
        self.assertIsNotNone(self.router.nat_table.lookup_inbound(PROTO_TCP, 5000))

    def test_el_tick_del_timer_vence_icmp_y_reintenta_arp(self):
        self.ping()
        self.clock.advance(cfg.NAT_ICMP_TIMEOUT)
        self.router._tick()
        self.assertEqual(self.entradas(), 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
