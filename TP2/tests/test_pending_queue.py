"""Tests unitarios de PendingQueue y de la cola de pendientes en ProtoRouter (sin Mininet ni POX corriendo).

Ejecutar desde la raíz del repo:
    PYTHONPATH=pox:pox/ext python3 tests/test_pending_queue.py
"""

import unittest

from pox.lib.addresses import EthAddr, IPAddr
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.arp import arp
from pox.lib.packet.ipv4 import ipv4
from pox.lib.packet.icmp import icmp, echo
import pox.openflow.libopenflow_01 as of

import nat_config as cfg

cfg.PUBLIC_PORT = 1    # los tests fijan el puerto público (la detección automática: test_config.py)
from pending_queue import PendingQueue
from protorouter import ProtoRouter

H1_IP = IPAddr("200.0.0.1")
H2_IP = IPAddr("192.168.1.2")
H2_MAC = EthAddr("00:00:00:00:00:02")
OTRA_IP = IPAddr("200.0.0.7")


class TestPendingQueue(unittest.TestCase):
    def setUp(self):
        self.q = PendingQueue(max_per_ip=3)

    def test_add_y_count(self):
        self.assertTrue(self.q.add(H1_IP, b"a", 2))
        self.assertTrue(self.q.add(H1_IP, b"b", 3))
        self.assertEqual(self.q.count(H1_IP), 2)
        self.assertIn(H1_IP, self.q)
        self.assertEqual(len(self.q), 2)

    def test_ip_sin_paquetes(self):
        self.assertNotIn(H1_IP, self.q)
        self.assertEqual(self.q.count(H1_IP), 0)
        self.assertEqual(self.q.pop_all(H1_IP), [])

    def test_pop_all_conserva_orden_y_vacia(self):
        for i, d in enumerate((b"a", b"b", b"c")):
            self.q.add(H1_IP, d, 2 + i)
        pkts = self.q.pop_all(H1_IP)
        self.assertEqual([p.data for p in pkts], [b"a", b"b", b"c"])
        self.assertEqual([p.in_port for p in pkts], [2, 3, 4])
        self.assertNotIn(H1_IP, self.q)

    def test_limite_por_ip(self):
        for d in (b"a", b"b", b"c"):
            self.assertTrue(self.q.add(H1_IP, d, 2))
        self.assertFalse(self.q.add(H1_IP, b"d", 2))
        self.assertEqual(self.q.count(H1_IP), 3)
        # otra IP tiene su propio cupo
        self.assertTrue(self.q.add(OTRA_IP, b"x", 2))

    def test_discard(self):
        self.q.add(H1_IP, b"a", 2)
        self.q.add(H1_IP, b"b", 2)
        self.assertEqual(self.q.discard(H1_IP), 2)
        self.assertEqual(self.q.discard(H1_IP), 0)
        self.assertNotIn(H1_IP, self.q)

    def test_timestamp_con_reloj_inyectado(self):
        q = PendingQueue(clock=lambda: 42.0)
        q.add(H1_IP, b"a", 2)
        self.assertEqual(q.pop_all(H1_IP)[0].queued_at, 42.0)

    def test_mark_request_y_attempts(self):
        self.assertEqual(self.q.attempts(H1_IP), 0)
        self.q.add(H1_IP, b"a", 2)
        self.assertEqual(self.q.mark_request(H1_IP), 1)
        self.assertEqual(self.q.mark_request(H1_IP), 2)
        self.assertEqual(self.q.attempts(H1_IP), 2)

    def test_due_segun_el_intervalo(self):
        clock = FakeClock()
        q = PendingQueue(clock=clock)
        q.add(H1_IP, b"a", 2)
        q.mark_request(H1_IP)
        self.assertEqual(q.due(1.0), [])
        clock.advance(0.9)
        self.assertEqual(q.due(1.0), [])
        clock.advance(0.1)
        self.assertEqual(q.due(1.0), [H1_IP])
        q.mark_request(H1_IP)               # un nuevo intento reinicia la espera
        self.assertEqual(q.due(1.0), [])

    def test_due_ignora_ips_sin_request_enviada(self):
        clock = FakeClock()
        q = PendingQueue(clock=clock)
        q.add(H1_IP, b"a", 2)
        clock.advance(10)
        self.assertEqual(q.due(1.0), [])

    def test_pop_all_y_discard_reinician_los_intentos(self):
        self.q.add(H1_IP, b"a", 2)
        self.q.mark_request(H1_IP)
        self.q.pop_all(H1_IP)
        self.assertEqual(self.q.attempts(H1_IP), 0)
        self.q.add(H1_IP, b"a", 2)
        self.q.mark_request(H1_IP)
        self.q.discard(H1_IP)
        self.assertEqual(self.q.attempts(H1_IP), 0)


class FakeClock(object):
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, secs):
        self.now += secs


class FakeConnection(object):
    """Lo mínimo de una conexión POX: registra lo enviado."""

    def __init__(self, ports=(1, 2, 3, 4)):
        self.sent = []
        self.features = type("F", (), {"ports": [type("P", (), {"port_no": p})() for p in ports]})()

    def addListeners(self, _):
        pass

    def send(self, msg):
        self.sent.append(msg)

    def packet_outs(self):
        return [m for m in self.sent if isinstance(m, of.ofp_packet_out)]

    def flow_mods(self):
        return [m for m in self.sent if isinstance(m, of.ofp_flow_mod)]


def echo_request(src_ip, dst_ip, src_mac, dst_mac, seq=1):
    ping = icmp(type=8, payload=echo(id=1, seq=seq))
    ip = ipv4(srcip=src_ip, dstip=dst_ip, protocol=ipv4.ICMP_PROTOCOL, payload=ping)
    eth = ethernet(type=ethernet.IP_TYPE, src=src_mac, dst=dst_mac, payload=ip)
    return ethernet(raw=eth.pack())     # tal como lo parsearía POX


class FakeEvent(object):
    def __init__(self, parsed, port):
        self.parsed = parsed
        self.port = port


class TestEncoladoEnRouter(unittest.TestCase):
    def setUp(self):
        self.conn = FakeConnection()
        self.router = ProtoRouter(self.conn)

    def ping(self, dst=H1_IP, seq=1, port=2):
        pkt = echo_request(H2_IP, dst, H2_MAC, cfg.PRIVATE_MAC, seq)
        self.router.handle_ip(FakeEvent(pkt, port))

    def arp_requests(self):
        return [m for m in self.conn.packet_outs()
                if ethernet(raw=m.data).type == ethernet.ARP_TYPE]

    def test_sin_mac_encola_y_pregunta_por_arp(self):
        self.ping()
        self.assertEqual(self.router.pending.count(H1_IP), 1)
        reqs = self.arp_requests()
        self.assertEqual(len(reqs), 1)
        self.assertEqual(ethernet(raw=reqs[0].data).payload.protodst, H1_IP)
        # el paquete NO se reenvía ni se instalan flujos mientras no hay MAC
        self.assertEqual(len(self.conn.packet_outs()), 1)   # solo la ARP request
        self.assertEqual(self.conn.flow_mods(), [])

    def test_un_solo_arp_request_por_ip(self):
        for seq in (1, 2, 3):
            self.ping(seq=seq)
        self.assertEqual(self.router.pending.count(H1_IP), 3)
        self.assertEqual(len(self.arp_requests()), 1)

    def test_la_cola_guarda_el_paquete_original_sin_modificar(self):
        self.ping(seq=7)
        pkt = self.router.pending.pop_all(H1_IP)[0]
        eth = ethernet(raw=pkt.data)
        self.assertEqual(pkt.in_port, 2)
        self.assertEqual(eth.src, H2_MAC)
        self.assertEqual(eth.dst, cfg.PRIVATE_MAC)
        self.assertEqual(eth.payload.dstip, H1_IP)

    def test_destinos_distintos_tienen_colas_y_arp_separados(self):
        self.ping(dst=H1_IP)
        self.ping(dst=OTRA_IP)
        self.assertEqual(self.router.pending.count(H1_IP), 1)
        self.assertEqual(self.router.pending.count(OTRA_IP), 1)
        self.assertEqual(len(self.arp_requests()), 2)

    def test_destino_irresoluble_se_descarta(self):
        self.ping(dst=IPAddr("8.8.8.8"))
        self.assertNotIn(IPAddr("8.8.8.8"), self.router.pending)
        self.assertEqual(self.conn.packet_outs(), [])

    def test_cola_llena_descarta_sin_nuevo_arp(self):
        for seq in range(cfg.PENDING_MAX_PER_IP + 5):
            self.ping(seq=seq)
        self.assertEqual(self.router.pending.count(H1_IP), cfg.PENDING_MAX_PER_IP)
        self.assertEqual(len(self.arp_requests()), 1)

    def test_con_mac_conocida_no_encola_y_reenvia(self):
        self.router.arp_table.learn(H1_IP, EthAddr("00:00:00:00:00:01"), cfg.PUBLIC_PORT)
        self.ping()
        self.assertNotIn(H1_IP, self.router.pending)
        self.assertEqual(self.conn.flow_mods(), [])         # ICMP: sin flujos (commit 21)
        self.assertEqual(len(self.conn.packet_outs()), 1)   # el paquete reenviado


H1_REAL_MAC = EthAddr("00:00:00:00:00:99")      # distinta de la de la topología: nada hardcodeado


def arp_reply_event(ip, mac, port):
    """ARP reply de `ip`/`mac` dirigida al router, tal como la parsearía POX."""
    rep = arp()
    rep.opcode = arp.REPLY
    rep.hwsrc = mac
    rep.hwdst = cfg.PUBLIC_MAC
    rep.protosrc = ip
    rep.protodst = cfg.PUBLIC_IP
    eth = ethernet(type=ethernet.ARP_TYPE, src=mac, dst=cfg.PUBLIC_MAC, payload=rep)
    return FakeEvent(ethernet(raw=eth.pack()), port)


class TestDrenadoYReintentos(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.conn = FakeConnection()
        self.router = ProtoRouter(self.conn)
        self.router.pending = PendingQueue(clock=self.clock)

    def ping(self, dst=H1_IP, seq=1, port=2):
        pkt = echo_request(H2_IP, dst, H2_MAC, cfg.PRIVATE_MAC, seq)
        self.router.handle_ip(FakeEvent(pkt, port))

    def arp_requests(self):
        out = []
        for m in self.conn.packet_outs():
            eth = ethernet(raw=m.data)
            if eth.type == ethernet.ARP_TYPE:
                out.append(eth.payload.protodst)
        return out

    def forwarded(self):
        """Paquetes IP reenviados (no ARP), parseados, en orden de envío."""
        pkts = [ethernet(raw=m.data) for m in self.conn.packet_outs()]
        return [p for p in pkts if p.type == ethernet.IP_TYPE]

    def reply(self, ip=H1_IP, mac=H1_REAL_MAC):
        self.router.handle_arp(arp_reply_event(ip, mac, cfg.PUBLIC_PORT))

    # ------------------------------------------------------------- drenado
    def test_el_reply_drena_la_cola_en_orden(self):
        for seq in (1, 2, 3):
            self.ping(seq=seq)
        self.assertEqual(self.forwarded(), [])
        self.reply()
        self.assertNotIn(H1_IP, self.router.pending)
        fwd = self.forwarded()
        self.assertEqual([p.payload.payload.payload.seq for p in fwd], [1, 2, 3])

    def test_los_paquetes_drenados_salen_con_las_macs_aprendidas(self):
        self.ping()
        self.reply()
        pkt = self.forwarded()[0]
        self.assertEqual(pkt.src, cfg.PUBLIC_MAC)
        self.assertEqual(pkt.dst, H1_REAL_MAC)
        self.assertEqual(pkt.payload.dstip, H1_IP)
        self.assertEqual(pkt.payload.srcip, cfg.PUBLIC_IP)      # ICMP: traducido por el controlador
        self.assertEqual(self.conn.flow_mods(), [])

    def test_reply_de_otra_ip_no_drena(self):
        self.ping()
        self.reply(ip=OTRA_IP, mac=EthAddr("00:00:00:00:00:77"))
        self.assertEqual(self.router.pending.count(H1_IP), 1)
        self.assertEqual(self.forwarded(), [])

    def test_despues_del_drenado_no_quedan_reintentos_pendientes(self):
        self.ping()
        self.reply()
        self.clock.advance(60)
        self.router.check_pending()
        self.assertEqual(self.arp_requests(), [H1_IP])      # solo la original

    # ---------------------------------------------------------- reintentos
    def test_no_reintenta_antes_del_intervalo(self):
        self.ping()
        self.clock.advance(cfg.ARP_RETRY_INTERVAL - 0.1)
        self.router.check_pending()
        self.assertEqual(self.arp_requests(), [H1_IP])

    def test_reintenta_al_vencer_el_intervalo(self):
        self.ping()
        self.clock.advance(cfg.ARP_RETRY_INTERVAL)
        self.router.check_pending()
        self.assertEqual(self.arp_requests(), [H1_IP, H1_IP])
        self.assertEqual(self.router.pending.attempts(H1_IP), 2)

    def test_agotados_los_intentos_descarta_la_cola(self):
        self.ping()
        self.ping(seq=2)
        for _ in range(cfg.ARP_MAX_ATTEMPTS + 2):
            self.clock.advance(cfg.ARP_RETRY_INTERVAL)
            self.router.check_pending()
        self.assertEqual(len(self.arp_requests()), cfg.ARP_MAX_ATTEMPTS)
        self.assertNotIn(H1_IP, self.router.pending)
        self.assertEqual(self.forwarded(), [])

    def test_paquetes_nuevos_durante_la_espera_no_generan_requests(self):
        self.ping(seq=1)
        self.clock.advance(cfg.ARP_RETRY_INTERVAL)
        self.router.check_pending()
        self.ping(seq=2)
        self.assertEqual(self.arp_requests(), [H1_IP, H1_IP])
        self.assertEqual(self.router.pending.count(H1_IP), 2)

    def test_reply_tardio_tras_un_reintento_drena(self):
        self.ping()
        self.clock.advance(cfg.ARP_RETRY_INTERVAL)
        self.router.check_pending()
        self.reply()
        self.assertEqual(len(self.forwarded()), 1)
        self.assertNotIn(H1_IP, self.router.pending)

    def test_tras_descartar_un_paquete_nuevo_empieza_un_ciclo_nuevo(self):
        self.ping()
        for _ in range(cfg.ARP_MAX_ATTEMPTS + 1):
            self.clock.advance(cfg.ARP_RETRY_INTERVAL)
            self.router.check_pending()
        self.assertNotIn(H1_IP, self.router.pending)
        antes = len(self.arp_requests())
        self.ping(seq=9)
        self.assertEqual(len(self.arp_requests()), antes + 1)
        self.assertEqual(self.router.pending.attempts(H1_IP), 1)

    def test_check_pending_no_devuelve_false(self):
        """Un False cancelaría el Timer de POX (selfStoppable)."""
        self.ping()
        self.clock.advance(cfg.ARP_RETRY_INTERVAL)
        self.assertIsNone(self.router.check_pending())


if __name__ == '__main__':
    unittest.main(verbosity=2)
