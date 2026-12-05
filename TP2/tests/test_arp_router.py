"""Tests unitarios de build_router_arp_reply (sin Mininet ni POX corriendo).

Ejecutar desde la raíz del repo:
    PYTHONPATH=pox:pox/ext python3 tests/test_arp_router.py
"""

import unittest

from pox.lib.addresses import EthAddr, IPAddr
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.arp import arp

import nat_config as cfg

cfg.PUBLIC_PORT = 1    # los tests fijan el puerto público (la detección automática: test_config.py)
import nat_utils

PRIV_PORT = cfg.PUBLIC_PORT + 1          # cualquier puerto distinto del público
H2_MAC = EthAddr("00:00:00:00:00:02")
H2_IP = IPAddr("192.168.1.2")
H1_MAC = EthAddr("00:00:00:00:00:01")
H1_IP = IPAddr("200.0.0.1")


def request(hwsrc, ipsrc, ipdst):
    """ARP request tal como la parsearía POX al recibirla."""
    eth = nat_utils.build_arp_request(hwsrc, ipsrc, ipdst)
    return ethernet(raw=eth.pack()).payload


def reparse(eth):
    parsed = ethernet(raw=eth.pack())
    assert parsed.parsed
    return parsed


class TestRouterArpReply(unittest.TestCase):
    def test_gateway_privado_desde_lado_privado(self):
        req = request(H2_MAC, H2_IP, cfg.PRIVATE_IP)
        reply, motivo = nat_utils.build_router_arp_reply(req, PRIV_PORT, cfg.PUBLIC_PORT)
        self.assertIsNone(motivo)
        eth = reparse(reply)
        self.assertEqual(eth.src, cfg.PRIVATE_MAC)
        self.assertEqual(eth.dst, H2_MAC)
        self.assertEqual(eth.payload.opcode, arp.REPLY)
        self.assertEqual(eth.payload.hwsrc, cfg.PRIVATE_MAC)
        self.assertEqual(eth.payload.protosrc, cfg.PRIVATE_IP)
        self.assertEqual(eth.payload.protodst, H2_IP)

    def test_gateway_publico_desde_lado_publico(self):
        req = request(H1_MAC, H1_IP, cfg.PUBLIC_IP)
        reply, motivo = nat_utils.build_router_arp_reply(req, cfg.PUBLIC_PORT, cfg.PUBLIC_PORT)
        self.assertIsNone(motivo)
        eth = reparse(reply)
        self.assertEqual(eth.src, cfg.PUBLIC_MAC)
        self.assertEqual(eth.dst, H1_MAC)
        self.assertEqual(eth.payload.hwsrc, cfg.PUBLIC_MAC)
        self.assertEqual(eth.payload.protosrc, cfg.PUBLIC_IP)

    def test_ip_privada_por_el_lado_publico_no_se_responde(self):
        req = request(H1_MAC, H1_IP, cfg.PRIVATE_IP)
        reply, motivo = nat_utils.build_router_arp_reply(req, cfg.PUBLIC_PORT, cfg.PUBLIC_PORT)
        self.assertIsNone(reply)
        self.assertIn("puerto público", motivo)

    def test_ip_publica_por_el_lado_privado_no_se_responde(self):
        req = request(H2_MAC, H2_IP, cfg.PUBLIC_IP)
        reply, motivo = nat_utils.build_router_arp_reply(req, PRIV_PORT, cfg.PUBLIC_PORT)
        self.assertIsNone(reply)
        self.assertIn("IP pública", motivo)

    def test_otra_ip_no_se_responde(self):
        req = request(H2_MAC, H2_IP, IPAddr("192.168.1.3"))
        reply, motivo = nat_utils.build_router_arp_reply(req, PRIV_PORT, cfg.PUBLIC_PORT)
        self.assertIsNone(reply)
        self.assertIn("no es una IP del router", motivo)

    def test_un_reply_no_se_responde(self):
        req = request(H2_MAC, H2_IP, cfg.PRIVATE_IP)
        rep = reparse(nat_utils.build_arp_reply(req, cfg.PRIVATE_MAC)).payload
        reply, motivo = nat_utils.build_router_arp_reply(rep, PRIV_PORT, cfg.PUBLIC_PORT)
        self.assertIsNone(reply)
        self.assertEqual(motivo, "no es una request")


if __name__ == '__main__':
    unittest.main(verbosity=2)
