"""Tests de la configuración por línea de comandos y de la detección del puerto público.

Verifican que el controlador no dependa de valores fijos: se cambian IPs, redes, MACs y
puerto público, y todo lo que sale (ARP, flujos, paquetes) usa los valores nuevos.

Ejecutar desde la raíz del repo:
    PYTHONPATH=pox:pox/ext python3 tests/test_config.py
"""

import unittest

from pox.lib.addresses import EthAddr, IPAddr
from pox.lib.packet.arp import arp
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.ipv4 import ipv4
from pox.lib.packet.tcp import tcp
import pox.openflow.libopenflow_01 as of

import nat_config as cfg

cfg.PUBLIC_PORT = 1    # los tests fijan el puerto público (acá se prueba cambiarlo)

from nat_table import NatTable, PROTO_TCP
from nat_utils import build_arp_request
from protorouter import ProtoRouter
from test_pending_queue import FakeConnection, FakeClock, FakeEvent
from test_outbound_flow import acciones


class ConfigBase(unittest.TestCase):
    def setUp(self):
        self._snapshot = dict(vars(cfg))

    def tearDown(self):
        vars(cfg).update(self._snapshot)


class TestConfigure(ConfigBase):
    def test_cambia_ips_macs_y_redes(self):
        cfg.configure(public_ip="10.0.0.254", public_net="10.0.0.0/24", public_mac="00:00:00:cc:cc:cc",
                      private_ip="172.16.0.254", private_net="172.16.0.0/16", private_mac="00:00:00:dc:dc:dc")
        self.assertEqual((cfg.PUBLIC_IP, cfg.PUBLIC_SUBNET, cfg.PUBLIC_MASK, cfg.PUBLIC_MAC),
                         (IPAddr("10.0.0.254"), IPAddr("10.0.0.0"), 24, EthAddr("00:00:00:cc:cc:cc")))
        self.assertEqual((cfg.PRIVATE_IP, cfg.PRIVATE_SUBNET, cfg.PRIVATE_MASK, cfg.PRIVATE_MAC),
                         (IPAddr("172.16.0.254"), IPAddr("172.16.0.0"), 16, EthAddr("00:00:00:dc:dc:dc")))

    def test_la_red_se_normaliza_a_su_direccion_de_red(self):
        cfg.configure(private_net="192.168.7.33/24", private_ip="192.168.7.254")
        self.assertEqual(cfg.PRIVATE_SUBNET, IPAddr("192.168.7.0"))

    def test_puerto_publico_fijo_y_auto(self):
        cfg.configure(public_port="3")
        self.assertEqual(cfg.PUBLIC_PORT, 3)
        cfg.configure(public_port="auto")
        self.assertIsNone(cfg.PUBLIC_PORT)

    def test_timeouts(self):
        cfg.configure(flow_idle_timeout="5", icmp_timeout="12.5", arp_ttl="30")
        self.assertEqual((cfg.FLOW_IDLE_TIMEOUT, cfg.NAT_ICMP_TIMEOUT, cfg.ARP_TTL), (5, 12.5, 30))

    def test_lo_que_no_se_pasa_no_cambia(self):
        antes = (cfg.PRIVATE_IP, cfg.PRIVATE_SUBNET, cfg.PUBLIC_MAC)
        cfg.configure(public_ip="200.0.0.253")
        self.assertEqual((cfg.PRIVATE_IP, cfg.PRIVATE_SUBNET, cfg.PUBLIC_MAC), antes)

    def test_valores_invalidos_se_rechazan_sin_cambiar_nada(self):
        casos = [
            dict(public_ip="no-es-una-ip"),
            dict(public_net="200.0.0.0/99"),
            dict(public_mac="zz:zz"),
            dict(public_mac="01:00:5e:00:00:01"),                         # multicast
            dict(public_ip="10.1.1.1"),                                   # fuera de su red
            dict(public_net="192.168.1.0/24", public_ip="192.168.1.9"),   # solapa con la privada
            dict(public_mac="00:00:00:bb:bb:bb"),                         # igual a la privada
            dict(public_port="uno"),
            dict(public_port="0"),
            dict(flow_idle_timeout="-1"),
            dict(arp_ttl="abc"),
            dict(inventada="1"),
            # el par válido no debe aplicarse si otro valor del mismo llamado falla
            dict(private_ip="192.168.1.9", public_mac="mala"),
        ]
        antes = dict(vars(cfg))
        for caso in casos:
            with self.subTest(caso=caso):
                with self.assertRaises(ValueError):
                    cfg.configure(**caso)
                self.assertEqual(dict(vars(cfg)), antes)

    def test_describe_menciona_los_valores_vigentes(self):
        cfg.configure(public_ip="10.0.0.254", public_net="10.0.0.0/24", public_port="3")
        texto = cfg.describe()
        self.assertIn("10.0.0.254", texto)
        self.assertIn("puerto público: 3", texto)


# ---------------------------------------------------------------- helpers de paquetes
def arp_event(op, hw_src, ip_src, ip_dst, port, hw_dst=None):
    a = arp()
    a.opcode = op
    a.hwsrc, a.protosrc, a.protodst = hw_src, ip_src, ip_dst
    a.hwdst = hw_dst if hw_dst is not None else EthAddr("00:00:00:00:00:00")
    eth = ethernet(type=ethernet.ARP_TYPE, src=hw_src,
                   dst=EthAddr("ff:ff:ff:ff:ff:ff") if op == arp.REQUEST else a.hwdst, payload=a)
    return FakeEvent(ethernet(raw=eth.pack()), port)


def syn_event(src_ip, src_mac, dst_ip, dst_mac, port, sport=5000, dport=80):
    seg = tcp()
    seg.seq, seg.ack, seg.off, seg.SYN, seg.win, seg.payload = 1, 0, 5, True, 1000, b""
    seg.srcport, seg.dstport = sport, dport
    ip = ipv4(srcip=src_ip, dstip=dst_ip, protocol=ipv4.TCP_PROTOCOL)
    ip.payload = seg
    eth = ethernet(type=ethernet.IP_TYPE, src=src_mac, dst=dst_mac)
    eth.payload = ip
    return FakeEvent(ethernet(raw=eth.pack()), port)


class TestSinValoresFijos(ConfigBase):
    """Otra red pública, otra privada, otras MAC y el puerto público en el 3."""
    SRV, SRV_MAC = IPAddr("10.20.30.9"), EthAddr("0a:00:00:00:00:09")
    CLI, CLI_MAC = IPAddr("172.16.5.7"), EthAddr("02:00:00:00:00:07")
    CLI2, CLI2_MAC = IPAddr("172.16.5.8"), EthAddr("02:00:00:00:00:08")

    def setUp(self):
        super().setUp()
        cfg.configure(public_ip="10.20.30.1", public_net="10.20.30.0/24", public_mac="0c:00:00:00:00:01",
                      private_ip="172.16.0.1", private_net="172.16.0.0/16", private_mac="0e:00:00:00:00:01",
                      public_port="3")
        self.conn = FakeConnection(ports=(1, 2, 3, 4))
        self.router = ProtoRouter(self.conn, clock=FakeClock())

    def resolver_servidor(self):
        self.router.handle_arp(arp_event(arp.REPLY, self.SRV_MAC, self.SRV, cfg.PUBLIC_IP, 3, cfg.PUBLIC_MAC))

    def test_el_router_responde_arp_con_sus_nuevas_macs(self):
        self.router.handle_arp(arp_event(arp.REQUEST, self.CLI_MAC, self.CLI, cfg.PRIVATE_IP, 1))
        self.router.handle_arp(arp_event(arp.REQUEST, self.SRV_MAC, self.SRV, cfg.PUBLIC_IP, 3))
        macs = [(ethernet(raw=o.data).src, [a.port for a in o.actions]) for o in self.conn.packet_outs()]
        self.assertEqual(macs, [(cfg.PRIVATE_MAC, [1]), (cfg.PUBLIC_MAC, [3])])

    def test_las_ips_de_antes_ya_no_son_del_router(self):
        self.router.handle_arp(arp_event(arp.REQUEST, self.CLI_MAC, self.CLI, IPAddr("192.168.1.254"), 1))
        self.router.handle_arp(arp_event(arp.REQUEST, self.SRV_MAC, self.SRV, IPAddr("200.0.0.254"), 3))
        self.assertEqual(self.conn.packet_outs(), [])

    def test_el_arp_hacia_el_servidor_sale_solo_por_el_puerto_publico_configurado(self):
        self.router.handle_ip(syn_event(self.CLI, self.CLI_MAC, self.SRV, cfg.PRIVATE_MAC, 1))
        (out,) = self.conn.packet_outs()
        pkt = ethernet(raw=out.data)
        self.assertEqual([a.port for a in out.actions], [3])
        self.assertEqual((pkt.src, pkt.payload.protosrc, pkt.payload.protodst),
                         (cfg.PUBLIC_MAC, cfg.PUBLIC_IP, self.SRV))

    def test_conexion_completa_con_los_valores_nuevos(self):
        self.router.handle_ip(syn_event(self.CLI, self.CLI_MAC, self.SRV, cfg.PRIVATE_MAC, 1))
        self.resolver_servidor()
        sal, ent = self.conn.flow_mods()
        self.assertEqual((sal.match.in_port, sal.match.nw_src, sal.match.nw_dst), (1, self.CLI, self.SRV))
        self.assertEqual(acciones(sal), [
            (of.OFPAT_SET_DL_SRC, cfg.PUBLIC_MAC), (of.OFPAT_SET_DL_DST, self.SRV_MAC),
            (of.OFPAT_SET_NW_SRC, cfg.PUBLIC_IP), (of.OFPAT_SET_TP_SRC, 5000), (of.OFPAT_OUTPUT, 3)])
        self.assertEqual((ent.match.in_port, ent.match.nw_src, ent.match.nw_dst), (3, self.SRV, cfg.PUBLIC_IP))
        self.assertEqual(acciones(ent), [
            (of.OFPAT_SET_DL_SRC, cfg.PRIVATE_MAC), (of.OFPAT_SET_DL_DST, self.CLI_MAC),
            (of.OFPAT_SET_NW_DST, self.CLI), (of.OFPAT_SET_TP_DST, 5000), (of.OFPAT_OUTPUT, 1)])

    def test_dos_clientes_comparten_la_ip_publica_nueva(self):
        self.resolver_servidor()
        self.router.handle_ip(syn_event(self.CLI, self.CLI_MAC, self.SRV, cfg.PRIVATE_MAC, 1))
        self.router.handle_ip(syn_event(self.CLI2, self.CLI2_MAC, self.SRV, cfg.PRIVATE_MAC, 2))
        publicas = {f.actions[2].nw_addr for f in self.conn.flow_mods() if f.match.in_port != 3}
        self.assertEqual(publicas, {cfg.PUBLIC_IP})
        self.assertEqual(len(self.router.nat_table), 2)

    def test_la_tabla_nat_usa_la_ip_publica_configurada(self):
        self.assertEqual(self.router.nat_table.public_ip, cfg.PUBLIC_IP)

    def test_los_timeouts_configurados_llegan_a_los_flujos(self):
        cfg.configure(flow_idle_timeout="7")
        self.resolver_servidor()
        self.router.handle_ip(syn_event(self.CLI, self.CLI_MAC, self.SRV, cfg.PRIVATE_MAC, 1))
        self.assertEqual({f.idle_timeout for f in self.conn.flow_mods()}, {7})

    def test_cola_de_pendientes_y_clasificacion_usan_las_redes_nuevas(self):
        # 192.168.1.x ya no es "privada": un paquete suyo no se traduce
        self.router.handle_ip(syn_event(IPAddr("192.168.1.2"), self.CLI_MAC, self.SRV, cfg.PRIVATE_MAC, 1))
        self.assertEqual((self.conn.sent, len(self.router.nat_table)), ([], 0))


class TestDeteccionDelPuertoPublico(ConfigBase):
    SRV, SRV_MAC = IPAddr("200.0.0.1"), EthAddr("00:00:00:00:00:01")
    CLI, CLI_MAC = IPAddr("192.168.1.2"), EthAddr("00:00:00:00:00:02")

    def setUp(self):
        super().setUp()
        cfg.PUBLIC_PORT = None
        self.conn = FakeConnection(ports=(1, 2, 3, 4))
        self.router = ProtoRouter(self.conn, clock=FakeClock())

    def test_arranca_sin_puerto_publico(self):
        self.assertIsNone(self.router.public_port)

    def test_se_detecta_con_el_arp_del_host_publico(self):
        self.router.handle_arp(arp_event(arp.REQUEST, self.SRV_MAC, self.SRV, cfg.PUBLIC_IP, 3))
        self.assertEqual(self.router.public_port, 3)
        (out,) = self.conn.packet_outs()                         # y ya se le puede responder
        self.assertEqual(([a.port for a in out.actions], ethernet(raw=out.data).src), ([3], cfg.PUBLIC_MAC))

    def test_se_detecta_con_trafico_ipv4_de_la_red_publica(self):
        self.router.handle_ip(syn_event(self.SRV, self.SRV_MAC, cfg.PUBLIC_IP, cfg.PUBLIC_MAC, 4))
        self.assertEqual(self.router.public_port, 4)

    def test_un_host_privado_no_define_el_puerto_publico(self):
        self.router.handle_arp(arp_event(arp.REQUEST, self.CLI_MAC, self.CLI, cfg.PRIVATE_IP, 2))
        self.assertIsNone(self.router.public_port)

    def test_la_ip_propia_del_router_no_cuenta_como_evidencia(self):
        self.router.handle_arp(arp_event(arp.REQUEST, self.SRV_MAC, cfg.PUBLIC_IP, self.SRV, 3))
        self.assertIsNone(self.router.public_port)

    def test_un_puerto_con_un_host_privado_no_se_toma_como_publico(self):
        self.router.handle_arp(arp_event(arp.REQUEST, self.CLI_MAC, self.CLI, cfg.PRIVATE_IP, 2))
        self.router.handle_arp(arp_event(arp.REQUEST, self.SRV_MAC, self.SRV, cfg.PUBLIC_IP, 2))
        self.assertIsNone(self.router.public_port)

    def test_una_vez_detectado_no_cambia(self):
        self.router.handle_arp(arp_event(arp.REQUEST, self.SRV_MAC, self.SRV, cfg.PUBLIC_IP, 3))
        self.router.handle_arp(arp_event(arp.REQUEST, self.CLI_MAC, IPAddr("200.0.0.7"), cfg.PUBLIC_IP, 2))
        self.assertEqual(self.router.public_port, 3)

    def test_un_puerto_fijo_por_configuracion_no_se_detecta(self):
        cfg.PUBLIC_PORT = 4
        router = ProtoRouter(self.conn, clock=FakeClock())
        router.handle_arp(arp_event(arp.REQUEST, self.SRV_MAC, self.SRV, cfg.PUBLIC_IP, 3))
        self.assertEqual(router.public_port, 4)

    def test_primer_paquete_privado_el_arp_al_servidor_sale_por_todos_los_puertos(self):
        self.router.handle_ip(syn_event(self.CLI, self.CLI_MAC, self.SRV, cfg.PRIVATE_MAC, 2))
        (out,) = self.conn.packet_outs()
        self.assertEqual([a.port for a in out.actions], [1, 2, 3, 4])
        self.assertEqual(ethernet(raw=out.data).payload.protodst, self.SRV)

    def test_la_respuesta_arp_revela_el_puerto_y_el_primer_paquete_sale_por_ahi(self):
        self.router.handle_ip(syn_event(self.CLI, self.CLI_MAC, self.SRV, cfg.PRIVATE_MAC, 2))
        self.conn.sent.clear()
        self.router.handle_arp(arp_event(arp.REPLY, self.SRV_MAC, self.SRV, cfg.PUBLIC_IP, 3, cfg.PUBLIC_MAC))
        self.assertEqual(self.router.public_port, 3)
        sal, ent, pkt_out = self.conn.sent
        self.assertEqual(acciones(sal)[-1], (of.OFPAT_OUTPUT, 3))
        self.assertEqual((ent.match.in_port, acciones(ent)[-1]), (3, (of.OFPAT_OUTPUT, 2)))
        self.assertEqual([a.port for a in pkt_out.actions], [3])

    def test_con_el_puerto_detectado_los_arp_a_hosts_privados_no_van_por_el_publico(self):
        self.router.handle_arp(arp_event(arp.REQUEST, self.SRV_MAC, self.SRV, cfg.PUBLIC_IP, 3))
        self.conn.sent.clear()
        self.assertEqual(self.router.private_ports(), [1, 2, 4])


if __name__ == '__main__':
    unittest.main(verbosity=2)
