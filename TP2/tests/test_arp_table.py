"""Tests unitarios de ArpTable (sin Mininet ni POX corriendo).

Ejecutar desde la raíz del repo:
    PYTHONPATH=$HOME/pox:ext python3 tests/test_arp_table.py
"""

import unittest

from pox.lib.addresses import EthAddr, IPAddr

from arp_table import ArpTable

IP_A = IPAddr("192.168.1.2")
IP_B = IPAddr("192.168.1.3")
MAC_A = EthAddr("00:00:00:00:00:02")
MAC_B = EthAddr("00:00:00:00:00:03")
MAC_C = EthAddr("00:00:00:00:00:09")


class FakeClock(object):
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, secs):
        self.now += secs


class TestArpTable(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.table = ArpTable(ttl=60, clock=self.clock)

    def test_learn_y_lookup(self):
        self.assertTrue(self.table.learn(IP_A, MAC_A, 2))
        entry = self.table.lookup(IP_A)
        self.assertEqual(entry.mac, MAC_A)
        self.assertEqual(entry.port, 2)
        self.assertEqual(self.table.get_mac(IP_A), MAC_A)
        self.assertEqual(self.table.get_port(IP_A), 2)
        self.assertIn(IP_A, self.table)

    def test_desconocida(self):
        self.assertIsNone(self.table.lookup(IP_B))
        self.assertIsNone(self.table.get_mac(IP_B))
        self.assertIsNone(self.table.get_port(IP_B))
        self.assertNotIn(IP_B, self.table)

    def test_learn_devuelve_si_hubo_cambio(self):
        self.assertTrue(self.table.learn(IP_A, MAC_A, 2))     # nueva
        self.assertFalse(self.table.learn(IP_A, MAC_A, 2))    # igual: solo refresca
        self.assertTrue(self.table.learn(IP_A, MAC_C, 2))     # cambió la MAC
        self.assertTrue(self.table.learn(IP_A, MAC_C, 3))     # cambió el puerto

    def test_expira_por_ttl(self):
        self.table.learn(IP_A, MAC_A, 2)
        self.clock.advance(59)
        self.assertIn(IP_A, self.table)
        self.clock.advance(1)                                 # justo en el TTL
        self.assertNotIn(IP_A, self.table)
        self.assertIsNone(self.table.lookup(IP_A))

    def test_refresco_extiende_la_vida(self):
        self.table.learn(IP_A, MAC_A, 2)
        self.clock.advance(50)
        self.table.learn(IP_A, MAC_A, 2)                      # se vuelve a escuchar
        self.clock.advance(50)                                # 100s desde el inicio
        self.assertIn(IP_A, self.table)
        self.clock.advance(10)
        self.assertNotIn(IP_A, self.table)

    def test_purge_devuelve_las_vencidas(self):
        self.table.learn(IP_A, MAC_A, 2)
        self.clock.advance(30)
        self.table.learn(IP_B, MAC_B, 3)
        self.clock.advance(35)                                # A: 65s, B: 35s
        self.assertEqual(self.table.purge(), [IP_A])
        self.assertIn(IP_B, self.table)
        self.assertEqual(len(self.table), 1)

    def test_remove(self):
        self.table.learn(IP_A, MAC_A, 2)
        self.assertTrue(self.table.remove(IP_A))
        self.assertFalse(self.table.remove(IP_A))
        self.assertNotIn(IP_A, self.table)

    def test_ignora_ip_no_especificada(self):
        self.assertFalse(self.table.learn(IPAddr("0.0.0.0"), MAC_A, 2))
        self.assertEqual(len(self.table), 0)

    def test_snapshot(self):
        self.table.learn(IP_B, MAC_B, 3)
        self.table.learn(IP_A, MAC_A, 2)
        self.clock.advance(10)
        snap = self.table.snapshot()
        self.assertEqual([s[0] for s in snap], [IP_A, IP_B])  # ordenado por IP
        self.assertEqual(snap[0][1:3], (MAC_A, 2))
        self.assertAlmostEqual(snap[0][3], 50.0)              # segundos restantes


if __name__ == '__main__':
    unittest.main(verbosity=2)
