"""Tests unitarios de NatTable (sin Mininet ni POX corriendo).

Ejecutar desde la raíz del repo:
    PYTHONPATH=pox:pox/ext python3 tests/test_nat_table.py
"""

import unittest

from pox.lib.addresses import IPAddr

import nat_config as cfg

cfg.PUBLIC_PORT = 1    # los tests fijan el puerto público (la detección automática: test_config.py)
from nat_table import (NatTable, NatEntry, PROTO_ICMP, PROTO_TCP, PROTO_UDP,
                       proto_name)
from protorouter import ProtoRouter

H2 = IPAddr("192.168.1.2")
H3 = IPAddr("192.168.1.3")


class TestNatTable(unittest.TestCase):
    def setUp(self):
        self.t = NatTable()

    def test_tabla_vacia(self):
        self.assertEqual(len(self.t), 0)
        self.assertIsNone(self.t.lookup_outbound(PROTO_TCP, H2, 5000))
        self.assertIsNone(self.t.lookup_inbound(PROTO_TCP, 1024))
        self.assertEqual(self.t.snapshot(), [])

    def test_add_y_lookup_en_ambos_sentidos(self):
        e = self.t.add(PROTO_TCP, H2, 5000, 1024)
        self.assertIs(self.t.lookup_outbound(PROTO_TCP, H2, 5000), e)
        self.assertIs(self.t.lookup_inbound(PROTO_TCP, 1024), e)
        self.assertEqual((e.proto, e.private_ip, e.private_port, e.public_port),
                         (PROTO_TCP, H2, 5000, 1024))
        self.assertIn(e, self.t)
        self.assertEqual(len(self.t), 1)

    def test_la_ip_publica_es_la_configurada(self):
        self.assertEqual(self.t.add(PROTO_UDP, H2, 5000, 1024).public_ip, cfg.PUBLIC_IP)

    def test_ip_publica_inyectable(self):
        t = NatTable(public_ip=IPAddr("10.9.9.9"))
        self.assertEqual(t.add(PROTO_UDP, H2, 5000, 1024).public_ip, IPAddr("10.9.9.9"))

    def test_mismo_puerto_privado_en_hosts_distintos(self):
        a = self.t.add(PROTO_TCP, H2, 5000, 1024)
        b = self.t.add(PROTO_TCP, H3, 5000, 1025)
        self.assertIs(self.t.lookup_outbound(PROTO_TCP, H2, 5000), a)
        self.assertIs(self.t.lookup_outbound(PROTO_TCP, H3, 5000), b)
        self.assertIs(self.t.lookup_inbound(PROTO_TCP, 1025), b)

    def test_el_protocolo_forma_parte_de_las_claves(self):
        tcp = self.t.add(PROTO_TCP, H2, 5000, 1024)
        udp = self.t.add(PROTO_UDP, H2, 5000, 1024)     # mismo socket y mismo puerto público
        self.assertIsNot(tcp, udp)
        self.assertIs(self.t.lookup_inbound(PROTO_TCP, 1024), tcp)
        self.assertIs(self.t.lookup_inbound(PROTO_UDP, 1024), udp)
        self.assertEqual(len(self.t), 2)

    def test_icmp_usa_el_id_como_puerto(self):
        e = self.t.add(PROTO_ICMP, H2, 4242, 4242)
        self.assertIs(self.t.lookup_inbound(PROTO_ICMP, 4242), e)

    # -------------------------------------------------------------- colisiones
    def test_socket_privado_duplicado_se_rechaza(self):
        self.t.add(PROTO_TCP, H2, 5000, 1024)
        with self.assertRaises(ValueError):
            self.t.add(PROTO_TCP, H2, 5000, 1025)
        self.assertEqual(len(self.t), 1)
        self.assertIsNone(self.t.lookup_inbound(PROTO_TCP, 1025))

    def test_puerto_publico_duplicado_se_rechaza_sin_ensuciar_el_otro_indice(self):
        self.t.add(PROTO_TCP, H2, 5000, 1024)
        with self.assertRaises(ValueError):
            self.t.add(PROTO_TCP, H3, 6000, 1024)
        self.assertEqual(len(self.t), 1)
        self.assertIsNone(self.t.lookup_outbound(PROTO_TCP, H3, 6000))

    def test_public_port_in_use(self):
        self.t.add(PROTO_TCP, H2, 5000, 1024)
        self.assertTrue(self.t.public_port_in_use(PROTO_TCP, 1024))
        self.assertFalse(self.t.public_port_in_use(PROTO_UDP, 1024))
        self.assertFalse(self.t.public_port_in_use(PROTO_TCP, 1025))

    # -------------------------------------------------------------- validación
    def test_datos_invalidos(self):
        casos = [
            (99, H2, 5000, 1024),               # protocolo
            (PROTO_TCP, "192.168.1.2", 5000, 1024),   # ip como str
            (PROTO_TCP, H2, -1, 1024),
            (PROTO_TCP, H2, 70000, 1024),
            (PROTO_TCP, H2, 5000, 0),
            (PROTO_TCP, H2, 5000, 65536),
        ]
        for caso in casos:
            with self.subTest(caso=caso):
                with self.assertRaises(ValueError):
                    self.t.add(*caso)
        self.assertEqual(len(self.t), 0)

    # ----------------------------------------------------------------- borrado
    def test_remove_limpia_ambos_indices_y_libera_el_puerto(self):
        e = self.t.add(PROTO_TCP, H2, 5000, 1024)
        self.assertTrue(self.t.remove(e))
        self.assertIsNone(self.t.lookup_outbound(PROTO_TCP, H2, 5000))
        self.assertIsNone(self.t.lookup_inbound(PROTO_TCP, 1024))
        self.assertEqual(len(self.t), 0)
        self.assertNotIn(e, self.t)
        self.t.add(PROTO_TCP, H3, 6000, 1024)           # el puerto se puede reasignar

    def test_remove_dos_veces(self):
        e = self.t.add(PROTO_TCP, H2, 5000, 1024)
        self.assertTrue(self.t.remove(e))
        self.assertFalse(self.t.remove(e))

    def test_remove_de_entrada_vieja_no_toca_la_nueva(self):
        vieja = self.t.add(PROTO_TCP, H2, 5000, 1024)
        self.t.remove(vieja)
        nueva = self.t.add(PROTO_TCP, H3, 6000, 1024)
        self.assertFalse(self.t.remove(vieja))
        self.assertIs(self.t.lookup_inbound(PROTO_TCP, 1024), nueva)
        self.assertEqual(len(self.t), 1)

    def test_remove_inbound(self):
        e = self.t.add(PROTO_UDP, H2, 5000, 1024)
        self.assertIs(self.t.remove_inbound(PROTO_UDP, 1024), e)
        self.assertIsNone(self.t.lookup_outbound(PROTO_UDP, H2, 5000))
        self.assertIsNone(self.t.remove_inbound(PROTO_UDP, 1024))

    def test_los_indices_siempre_tienen_el_mismo_tamano(self):
        entradas = [self.t.add(PROTO_TCP, H2, 5000 + i, 1024 + i) for i in range(5)]
        for e in entradas[::2]:
            self.t.remove(e)
        self.assertEqual(len(self.t._outbound), len(self.t._inbound))
        self.assertEqual(len(self.t), 2)

    # ----------------------------------------------------------------- logging
    def test_snapshot_ordenado_por_proto_y_puerto_publico(self):
        self.t.add(PROTO_UDP, H2, 1, 1030)
        self.t.add(PROTO_TCP, H2, 2, 1025)
        self.t.add(PROTO_TCP, H3, 3, 1024)
        self.assertEqual([(e.proto, e.public_port) for e in self.t.snapshot()],
                         [(PROTO_TCP, 1024), (PROTO_TCP, 1025), (PROTO_UDP, 1030)])

    def test_repr_legible(self):
        e = self.t.add(PROTO_TCP, H2, 5000, 1024)
        self.assertEqual(repr(e), "NatEntry(TCP 192.168.1.2:5000 <-> 200.0.0.254:1024)")
        self.assertEqual(proto_name(99), "99")


class _Conn(object):
    features = type("F", (), {"ports": []})()

    def addListeners(self, _):
        pass


class TestRouterTieneTabla(unittest.TestCase):
    def test_el_router_arranca_con_la_tabla_nat_vacia(self):
        router = ProtoRouter(_Conn())
        self.assertIsInstance(router.nat_table, NatTable)
        self.assertEqual(len(router.nat_table), 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
