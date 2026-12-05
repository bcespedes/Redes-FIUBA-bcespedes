"""Tests unitarios de PortPool y de NatTable.get_or_create (sin Mininet ni POX corriendo).

Ejecutar desde la raíz del repo:
    PYTHONPATH=pox:pox/ext python3 tests/test_port_pool.py
"""

import unittest

from pox.lib.addresses import IPAddr

import nat_config as cfg

cfg.PUBLIC_PORT = 1    # los tests fijan el puerto público (la detección automática: test_config.py)
from nat_table import NatTable, PROTO_TCP, PROTO_UDP, PROTO_ICMP
from port_pool import PortPool

H2 = IPAddr("192.168.1.2")
H3 = IPAddr("192.168.1.3")
H4 = IPAddr("192.168.1.4")


class TestPortPool(unittest.TestCase):
    def setUp(self):
        self.usados = set()             # {(proto, puerto)}
        self.pool = PortPool(lambda proto, port: (proto, port) in self.usados, 1024, 1027)

    def toma(self, proto=PROTO_TCP):
        """Asigna y registra, como haría la tabla."""
        port = self.pool.allocate(proto)
        if port is not None:
            self.usados.add((proto, port))
        return port

    def test_el_rango_por_defecto_es_el_configurado(self):
        pool = PortPool(lambda proto, port: False)
        self.assertEqual((pool.low, pool.high), (cfg.NAT_PORT_MIN, cfg.NAT_PORT_MAX))
        self.assertEqual((pool.low, pool.high), (1024, 65535))
        self.assertEqual(pool.allocate(PROTO_TCP), 1024)

    def test_asigna_en_orden_desde_el_minimo(self):
        self.assertEqual([self.toma() for _ in range(4)], [1024, 1025, 1026, 1027])

    def test_agotado_devuelve_none(self):
        for _ in range(4):
            self.toma()
        self.assertIsNone(self.pool.allocate(PROTO_TCP))

    def test_saltea_puertos_ocupados(self):
        self.usados.update({(PROTO_TCP, 1024), (PROTO_TCP, 1025)})
        self.assertEqual(self.toma(), 1026)

    def test_un_puerto_liberado_no_se_reutiliza_enseguida(self):
        self.assertEqual(self.toma(), 1024)
        self.usados.discard((PROTO_TCP, 1024))          # liberado
        self.assertEqual(self.toma(), 1025)             # sigue de largo

    def test_da_la_vuelta_y_encuentra_el_liberado(self):
        for _ in range(4):
            self.toma()
        self.usados.discard((PROTO_TCP, 1025))
        self.assertEqual(self.toma(), 1025)             # el único libre, tras dar la vuelta

    def test_protocolos_independientes(self):
        self.assertEqual(self.toma(PROTO_TCP), 1024)
        self.assertEqual(self.toma(PROTO_UDP), 1024)
        self.assertEqual(self.toma(PROTO_ICMP), 1024)
        self.assertEqual(self.toma(PROTO_TCP), 1025)

    def test_allocate_no_reserva(self):
        self.assertEqual(self.pool.allocate(PROTO_TCP), 1024)
        self.assertNotIn((PROTO_TCP, 1024), self.usados)

    def test_is_free(self):
        self.usados.add((PROTO_TCP, 1025))
        self.assertTrue(self.pool.is_free(PROTO_TCP, 1024))
        self.assertFalse(self.pool.is_free(PROTO_TCP, 1025))    # ocupado
        self.assertTrue(self.pool.is_free(PROTO_UDP, 1025))     # otro protocolo
        self.assertFalse(self.pool.is_free(PROTO_TCP, 80))      # fuera del rango
        self.assertFalse(self.pool.is_free(PROTO_TCP, 1028))

    # ---------------------------------------------------------- preferencia
    def test_usa_el_puerto_preferido_si_esta_libre(self):
        self.assertEqual(self.pool.allocate(PROTO_TCP, preferred=1026), 1026)

    def test_preferido_ocupado_cae_al_pool(self):
        self.usados.add((PROTO_TCP, 1026))
        self.assertEqual(self.pool.allocate(PROTO_TCP, preferred=1026), 1024)

    def test_preferido_fuera_del_rango_cae_al_pool(self):
        for pref in (80, 1023, 1028, 5000, 0):
            with self.subTest(preferred=pref):
                pool = PortPool(lambda proto, port: False, 1024, 1027)   # cursor en el inicio
                self.assertEqual(pool.allocate(PROTO_TCP, preferred=pref), 1024)

    def test_preferido_ocupado_por_otro_protocolo_no_molesta(self):
        self.usados.add((PROTO_UDP, 1026))
        self.assertEqual(self.pool.allocate(PROTO_TCP, preferred=1026), 1026)

    def test_usar_el_preferido_no_mueve_el_cursor(self):
        self.assertEqual(self.toma_pref(1026), 1026)
        self.assertEqual(self.toma(), 1024)
        self.assertEqual(self.toma(), 1025)
        self.assertEqual(self.toma(), 1027)             # saltea el 1026, ya tomado

    def test_preferido_con_pool_agotado_sigue_siendo_none(self):
        for _ in range(4):
            self.toma()
        self.assertIsNone(self.pool.allocate(PROTO_TCP, preferred=1025))

    def test_sin_preferido_se_comporta_como_antes(self):
        self.assertEqual(self.pool.allocate(PROTO_TCP, preferred=None), 1024)

    def toma_pref(self, preferred, proto=PROTO_TCP):
        port = self.pool.allocate(proto, preferred=preferred)
        if port is not None:
            self.usados.add((proto, port))
        return port

    def test_rango_invalido(self):
        for low, high in ((0, 10), (2000, 1000), (1, 70000)):
            with self.subTest(low=low, high=high):
                with self.assertRaises(ValueError):
                    PortPool(lambda proto, port: False, low, high)

    def test_size(self):
        self.assertEqual(self.pool.size, 4)


class TestGetOrCreate(unittest.TestCase):
    def setUp(self):
        self.t = NatTable(port_min=1024, port_max=1027)

    def test_crea_con_puerto_del_pool(self):
        e, creada = self.t.get_or_create(PROTO_TCP, H2, 5000)
        self.assertTrue(creada)
        self.assertEqual(e.public_port, 1024)
        self.assertIs(self.t.lookup_inbound(PROTO_TCP, 1024), e)

    def test_es_idempotente(self):
        a, _ = self.t.get_or_create(PROTO_TCP, H2, 5000)
        b, creada = self.t.get_or_create(PROTO_TCP, H2, 5000)
        self.assertIs(a, b)
        self.assertFalse(creada)
        self.assertEqual(len(self.t), 1)

    def test_mismo_puerto_privado_en_hosts_distintos_no_colisiona(self):
        a, _ = self.t.get_or_create(PROTO_TCP, H2, 5000)
        b, _ = self.t.get_or_create(PROTO_TCP, H3, 5000)
        self.assertNotEqual(a.public_port, b.public_port)

    def test_pool_agotado(self):
        for i in range(4):
            e, _ = self.t.get_or_create(PROTO_TCP, H2, 5000 + i)
            self.assertIsNotNone(e)
        e, creada = self.t.get_or_create(PROTO_TCP, H3, 6000)
        self.assertIsNone(e)
        self.assertFalse(creada)
        self.assertEqual(len(self.t), 4)
        self.assertIsNone(self.t.lookup_outbound(PROTO_TCP, H3, 6000))

    def test_agotar_tcp_no_afecta_a_udp(self):
        for i in range(4):
            self.t.get_or_create(PROTO_TCP, H2, 5000 + i)
        e, creada = self.t.get_or_create(PROTO_UDP, H2, 5000)
        self.assertTrue(creada)
        self.assertEqual(e.public_port, 1024)

    def test_liberar_devuelve_el_puerto_al_pool(self):
        entradas = [self.t.get_or_create(PROTO_TCP, H2, 5000 + i)[0] for i in range(4)]
        self.t.remove(entradas[2])                      # libera el 1026
        e, creada = self.t.get_or_create(PROTO_TCP, H3, 6000)
        self.assertTrue(creada)
        self.assertEqual(e.public_port, 1026)

    def test_los_puertos_asignados_estan_siempre_en_rango(self):
        t = NatTable()
        for i in range(200):
            e, _ = t.get_or_create(PROTO_UDP, H2, 2000 + i)
            self.assertTrue(cfg.NAT_PORT_MIN <= e.public_port <= cfg.NAT_PORT_MAX)
        self.assertEqual(len({e.public_port for e in t.snapshot()}), 200)

    # ------------------------------------------------- reutilizar puerto privado
    def test_reutiliza_el_puerto_privado_si_esta_libre(self):
        t = NatTable()
        e, _ = t.get_or_create(PROTO_TCP, H2, 5000)
        self.assertEqual(e.public_port, 5000)
        self.assertEqual(e.private_port, 5000)

    def test_segundo_host_con_el_mismo_puerto_cae_al_pool(self):
        t = NatTable()
        a, _ = t.get_or_create(PROTO_TCP, H2, 5000)
        b, _ = t.get_or_create(PROTO_TCP, H3, 5000)
        c, _ = t.get_or_create(PROTO_TCP, H4, 5000)
        self.assertEqual([a.public_port, b.public_port, c.public_port], [5000, 1024, 1025])
        # las respuestas a cada puerto público llegan al host correcto
        self.assertIs(t.lookup_inbound(PROTO_TCP, 5000).private_ip, H2)
        self.assertIs(t.lookup_inbound(PROTO_TCP, 1024).private_ip, H3)
        self.assertIs(t.lookup_inbound(PROTO_TCP, 1025).private_ip, H4)

    def test_puerto_privado_bajo_no_se_reutiliza(self):
        t = NatTable()
        e, _ = t.get_or_create(PROTO_TCP, H2, 80)       # < 1024: fuera del pool
        self.assertEqual(e.public_port, 1024)

    def test_el_pool_saltea_los_puertos_tomados_por_reutilizacion(self):
        t = NatTable()
        t.get_or_create(PROTO_TCP, H2, 1024)            # se queda con 1024
        t.get_or_create(PROTO_TCP, H2, 1026)            # y con 1026
        b, _ = t.get_or_create(PROTO_TCP, H3, 7000)     # 7000 libre: se reutiliza
        c, _ = t.get_or_create(PROTO_TCP, H3, 80)       # pool: 1025
        d, _ = t.get_or_create(PROTO_TCP, H4, 81)       # pool: saltea el 1026 -> 1027
        self.assertEqual([b.public_port, c.public_port, d.public_port], [7000, 1025, 1027])

    def test_tcp_y_udp_reutilizan_el_mismo_numero(self):
        t = NatTable()
        a, _ = t.get_or_create(PROTO_TCP, H2, 5000)
        b, _ = t.get_or_create(PROTO_UDP, H2, 5000)
        self.assertEqual((a.public_port, b.public_port), (5000, 5000))

    def test_icmp_reutiliza_el_id_del_echo(self):
        t = NatTable()
        e, _ = t.get_or_create(PROTO_ICMP, H2, 4242)
        self.assertEqual(e.public_port, 4242)
        e2, _ = t.get_or_create(PROTO_ICMP, H3, 4242)   # mismo id desde otro host
        self.assertNotEqual(e2.public_port, 4242)

    def test_puerto_liberado_se_puede_reutilizar_por_preferencia(self):
        t = NatTable()
        a, _ = t.get_or_create(PROTO_TCP, H2, 5000)
        t.remove(a)
        b, _ = t.get_or_create(PROTO_TCP, H3, 5000)
        self.assertEqual(b.public_port, 5000)

    def test_mezcla_masiva_sin_colisiones_ni_indices_desincronizados(self):
        import random
        rnd = random.Random(1234)
        t = NatTable()
        hosts = [H2, H3, H4]
        vivas = []
        for _ in range(3000):
            if vivas and rnd.random() < 0.3:
                t.remove(vivas.pop(rnd.randrange(len(vivas))))
                continue
            proto = rnd.choice((PROTO_TCP, PROTO_UDP))
            e, creada = t.get_or_create(proto, rnd.choice(hosts), rnd.choice((80, 1024, 5000, 5001, 40000, 40001)))
            if creada:
                vivas.append(e)
        publicos = [(e.proto, e.public_port) for e in t.snapshot()]
        self.assertEqual(len(publicos), len(set(publicos)))
        self.assertEqual(len(t._outbound), len(t._inbound))
        self.assertEqual(len(t), len(vivas))
        for e in t.snapshot():
            self.assertIs(t.lookup_outbound(e.proto, e.private_ip, e.private_port), e)
            self.assertIs(t.lookup_inbound(e.proto, e.public_port), e)

    def test_asignacion_masiva_sin_colisiones(self):
        t = NatTable()
        hosts = [H2, H3, H4]
        for h in hosts:
            for port in range(40000, 40300):            # los 3 hosts usan los mismos puertos
                t.get_or_create(PROTO_TCP, h, port)
        self.assertEqual(len(t), 900)
        self.assertEqual(len({e.public_port for e in t.snapshot()}), 900)


if __name__ == '__main__':
    unittest.main(verbosity=2)
