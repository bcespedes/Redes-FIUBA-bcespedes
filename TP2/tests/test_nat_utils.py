"""Tests unitarios de los helpers (no necesitan Mininet ni POX corriendo).

Ejecutar desde la raíz del repo:
    PYTHONPATH=$HOME/pox:ext python3 tests/test_nat_utils.py
"""

import unittest

from pox.lib.addresses import EthAddr, IPAddr
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.arp import arp

import nat_utils

H2_MAC = EthAddr("00:00:00:00:00:02")
H2_IP = IPAddr("192.168.1.2")
GW_MAC = EthAddr("00:00:00:bb:bb:bb")
GW_IP = IPAddr("192.168.1.254")


def reparse(eth):
    """Serializa y vuelve a parsear, como lo haría un paquete real en el cable."""
    parsed = ethernet(raw=eth.pack())
    assert parsed.parsed
    return parsed


class TestArp(unittest.TestCase):
    def test_request(self):
        eth = reparse(nat_utils.build_arp_request(H2_MAC, H2_IP, GW_IP))
        self.assertEqual(eth.type, ethernet.ARP_TYPE)
        self.assertEqual(eth.dst, nat_utils.ETHER_BROADCAST)
        self.assertEqual(eth.src, H2_MAC)
        a = eth.payload
        self.assertEqual(a.opcode, arp.REQUEST)
        self.assertEqual(a.hwsrc, H2_MAC)
        self.assertEqual(a.protosrc, H2_IP)
        self.assertEqual(a.protodst, GW_IP)

    def test_reply_a_una_request(self):
        req = reparse(nat_utils.build_arp_request(H2_MAC, H2_IP, GW_IP)).payload
        eth = reparse(nat_utils.build_arp_reply(req, GW_MAC))
        self.assertEqual(eth.type, ethernet.ARP_TYPE)
        self.assertEqual(eth.src, GW_MAC)
        self.assertEqual(eth.dst, H2_MAC)
        a = eth.payload
        self.assertEqual(a.opcode, arp.REPLY)
        self.assertEqual(a.hwsrc, GW_MAC)
        self.assertEqual(a.protosrc, GW_IP)     # "la IP del gateway tiene esta MAC"
        self.assertEqual(a.hwdst, H2_MAC)
        self.assertEqual(a.protodst, H2_IP)


if __name__ == '__main__':
    unittest.main(verbosity=2)
