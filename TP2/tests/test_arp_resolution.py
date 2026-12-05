"""Tests unitarios de build_resolution_request (sin Mininet ni POX corriendo).

Ejecutar desde la raíz del repo:
    PYTHONPATH=pox:pox/ext python3 tests/test_arp_resolution.py
"""

import unittest

from pox.lib.addresses import IPAddr
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.arp import arp

import nat_config as cfg

cfg.PUBLIC_PORT = 1    # los tests fijan el puerto público (la detección automática: test_config.py)
import nat_utils


def reparse(eth):
    parsed = ethernet(raw=eth.pack())
    assert parsed.parsed
    return parsed


class TestResolutionRequest(unittest.TestCase):
    def test_destino_privado_sale_por_interfaz_privada(self):
        target = IPAddr("192.168.1.3")
        frame, side = nat_utils.build_resolution_request(target)
        self.assertEqual(side, nat_utils.SIDE_PRIVATE)
        eth = reparse(frame)
        self.assertEqual(eth.dst, nat_utils.ETHER_BROADCAST)
        self.assertEqual(eth.src, cfg.PRIVATE_MAC)
        a = eth.payload
        self.assertEqual(a.opcode, arp.REQUEST)
        self.assertEqual(a.protosrc, cfg.PRIVATE_IP)
        self.assertEqual(a.hwsrc, cfg.PRIVATE_MAC)
        self.assertEqual(a.protodst, target)

    def test_destino_publico_sale_por_interfaz_publica(self):
        target = IPAddr("200.0.0.1")
        frame, side = nat_utils.build_resolution_request(target)
        self.assertEqual(side, nat_utils.SIDE_PUBLIC)
        eth = reparse(frame)
        self.assertEqual(eth.src, cfg.PUBLIC_MAC)
        a = eth.payload
        self.assertEqual(a.protosrc, cfg.PUBLIC_IP)
        self.assertEqual(a.hwsrc, cfg.PUBLIC_MAC)
        self.assertEqual(a.protodst, target)

    def test_ip_propia_no_se_pregunta(self):
        for ip in (cfg.PRIVATE_IP, cfg.PUBLIC_IP):
            frame, motivo = nat_utils.build_resolution_request(ip)
            self.assertIsNone(frame)
            self.assertIn("IP propia", motivo)

    def test_ip_fuera_de_las_redes_no_se_pregunta(self):
        frame, motivo = nat_utils.build_resolution_request(IPAddr("8.8.8.8"))
        self.assertIsNone(frame)
        self.assertIn("no pertenece", motivo)

    def test_la_request_generada_es_distinta_de_la_que_se_responde(self):
        """Una request generada por el router no debe ser respondida por el propio router."""
        frame, _ = nat_utils.build_resolution_request(IPAddr("200.0.0.1"))
        req = reparse(frame).payload
        reply, motivo = nat_utils.build_router_arp_reply(req, cfg.PUBLIC_PORT, cfg.PUBLIC_PORT)
        self.assertIsNone(reply)


if __name__ == '__main__':
    unittest.main(verbosity=2)
