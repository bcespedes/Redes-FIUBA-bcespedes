"""Tests de nat_checks (análisis de las salidas de las pruebas de integración).

Ejecutar desde la raíz del repo:
    PYTHONPATH=pox:pox/ext python3 tests/test_nat_checks.py
"""

import unittest

import nat_checks as nc

PUB = "200.0.0.254"
PRIV_NET = "192.168.1.0/24"

DUMP = """\
00:00:00:aa:aa:aa > 00:00:00:00:00:01, ethertype IPv4 (0x0800), length 74: 200.0.0.254.5000 > 200.0.0.1.80: Flags [S], seq 100, win 64240, length 0
1700000000.100000 00:00:00:aa:aa:aa > 00:00:00:00:00:01, ethertype IPv4 (0x0800), length 74: 200.0.0.254.5000 > 200.0.0.1.80: Flags [S], seq 100, win 64240, length 0
1700000000.100500 00:00:00:00:00:01 > 00:00:00:aa:aa:aa, ethertype IPv4 (0x0800), length 74: 200.0.0.1.80 > 200.0.0.254.5000: Flags [S.], seq 7, ack 101, win 65160, length 0
1700000000.200000 00:00:00:aa:aa:aa > 00:00:00:00:00:01, ethertype IPv4 (0x0800), length 74: 200.0.0.254.5000 > 200.0.0.1.80: Flags [S], seq 100, win 64240, length 0
1700000000.300000 00:00:00:aa:aa:aa > 00:00:00:00:00:01, ethertype IPv4 (0x0800), length 74: 200.0.0.254.1024 > 200.0.0.1.80: Flags [S], seq 5, win 64240, length 0
1700000001.000000 00:00:00:aa:aa:aa > 00:00:00:00:00:01, ethertype IPv4 (0x0800), length 46: 200.0.0.254.5555 > 200.0.0.1.9999: UDP, length 4
1700000001.100000 00:00:00:aa:aa:aa > 00:00:00:00:00:01, ethertype IPv4 (0x0800), length 98: 200.0.0.254 > 200.0.0.1: ICMP echo request, id 1024, seq 1, length 64
1700000001.200000 00:00:00:00:00:01 > 00:00:00:aa:aa:aa, ethertype IPv4 (0x0800), length 98: 200.0.0.1 > 200.0.0.254: ICMP echo reply, id 1024, seq 1, length 64
1700000001.300000 00:00:00:00:00:01 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 200.0.0.254 tell 200.0.0.1, length 28
1700000001.400000 00:00:00:00:00:02 > 00:00:00:bb:bb:bb, ethertype IPv4 (0x0800), length 98: 192.168.1.2 > 200.0.0.1: ICMP echo request, id 921, seq 1, length 64
tcpdump: listening on h1-eth0
"""

FLOWS = """\
NXST_FLOW reply (xid=0x4):
 cookie=0x0, duration=4.0s, table=0, n_packets=40, n_bytes=3000, idle_timeout=10, idle_age=0, tcp,in_port=2,nw_src=192.168.1.2,nw_dst=200.0.0.1,tp_src=5000,tp_dst=9000 actions=mod_dl_src:00:00:00:aa:aa:aa,mod_dl_dst:00:00:00:00:00:01,mod_nw_src:200.0.0.254,mod_tp_src:5000,output:1
 cookie=0x0, duration=4.0s, table=0, n_packets=38, n_bytes=2800, idle_timeout=10, idle_age=0, tcp,in_port=1,nw_src=200.0.0.1,nw_dst=200.0.0.254,tp_src=9000,tp_dst=5000 actions=mod_dl_src:00:00:00:bb:bb:bb,mod_dl_dst:00:00:00:00:00:02,mod_nw_dst:192.168.1.2,mod_tp_dst:5000,output:2
 cookie=0x0, duration=3.0s, table=0, n_packets=30, n_bytes=2200, idle_timeout=10, idle_age=0, tcp,in_port=3,nw_src=192.168.1.3,nw_dst=200.0.0.1,tp_src=5000,tp_dst=9000 actions=mod_dl_src:00:00:00:aa:aa:aa,mod_dl_dst:00:00:00:00:00:01,mod_nw_src:200.0.0.254,mod_tp_src:1024,output:1
 cookie=0x0, duration=3.0s, table=0, n_packets=29, n_bytes=2100, idle_timeout=10, idle_age=0, tcp,in_port=1,nw_src=200.0.0.1,nw_dst=200.0.0.254,tp_src=9000,tp_dst=1024 actions=mod_dl_src:00:00:00:bb:bb:bb,mod_dl_dst:00:00:00:00:00:03,mod_nw_dst:192.168.1.3,mod_tp_dst:5000,output:3
 cookie=0x0, duration=3.0s, table=0, n_packets=5, n_bytes=490, idle_timeout=10, idle_age=1, ip,in_port=2,nw_src=192.168.1.2,nw_dst=192.168.1.3 actions=mod_dl_src:00:00:00:bb:bb:bb,mod_dl_dst:00:00:00:00:00:03,output:3
"""


class TestTcpdump(unittest.TestCase):
    def setUp(self):
        self.pk = nc.parse_tcpdump(DUMP)

    def test_ignora_lo_que_no_es_ip_tcp_udp_icmp_echo(self):
        self.assertEqual(len(self.pk), 8)         # sin la línea sin timestamp, el ARP ni el mensaje de tcpdump

    def test_campos_tcp(self):
        p = self.pk[0]
        self.assertEqual((p.proto, p.src_ip, p.src_port, p.dst_ip, p.dst_port, p.flags),
                         ("tcp", "200.0.0.254", 5000, "200.0.0.1", 80, "S"))
        self.assertEqual((p.src_mac, p.dst_mac), ("00:00:00:aa:aa:aa", "00:00:00:00:00:01"))

    def test_udp_e_icmp(self):
        udp = [p for p in self.pk if p.proto == "udp"][0]
        self.assertEqual((udp.src_port, udp.dst_port), (5555, 9999))
        icmp = [p for p in self.pk if p.proto == "icmp"]
        self.assertEqual([(p.icmp_type, p.icmp_id, p.src_port) for p in icmp],
                         [("request", 1024, None), ("reply", 1024, None), ("request", 921, None)])

    def test_syns_ignora_retransmisiones_y_syn_ack(self):
        s = nc.syns(self.pk, 80)
        self.assertEqual([(p.src_ip, p.src_port) for p in s], [("200.0.0.254", 5000), ("200.0.0.254", 1024)])

    def test_udp_from(self):
        self.assertEqual([p.src_port for p in nc.udp_from(self.pk, 9999)], [5555])

    def test_ids_de_echo_request(self):
        self.assertEqual(nc.icmp_request_ids(self.pk), [1024, 921])

    def test_private_leaks(self):
        fugas = nc.private_leaks(self.pk, PRIV_NET)
        self.assertEqual([(p.src_ip, p.icmp_id) for p in fugas], [("192.168.1.2", 921)])
        self.assertEqual(nc.private_leaks(self.pk[:7], PRIV_NET), [])


class TestFlows(unittest.TestCase):
    def setUp(self):
        self.flows = nc.parse_flows(FLOWS)

    def test_parsea_proto_match_y_acciones(self):
        f = self.flows[0]
        self.assertEqual((f.proto, f.match["nw_src"], f.match["tp_dst"], f.match["n_packets"]),
                         ("tcp", "192.168.1.2", "9000", "40"))
        self.assertEqual(nc.action(f, "mod_nw_src"), PUB)
        self.assertEqual(nc.action(f, "output"), "1")
        self.assertEqual(nc.action(f, "mod_dl_src"), "00:00:00:aa:aa:aa")
        self.assertIsNone(nc.action(f, "mod_nw_dst"))

    def test_ignora_lineas_sin_acciones(self):
        self.assertEqual(len(self.flows), 5)

    def test_salientes_y_entrantes_solo_nat(self):
        out = nc.outbound_flows(self.flows, PUB)
        inn = nc.inbound_flows(self.flows, PUB)
        self.assertEqual([(o["private_ip"], o["private_port"], o["public_port"]) for o in out],
                         [("192.168.1.2", 5000, 5000), ("192.168.1.3", 5000, 1024)])
        self.assertEqual([(i["public_port"], i["private_ip"], i["private_port"]) for i in inn],
                         [(5000, "192.168.1.2", 5000), (1024, "192.168.1.3", 5000)])
        self.assertEqual(out[0]["n_packets"], 40)
        self.assertEqual(out[0]["idle_timeout"], 10)

    def test_el_flujo_privado_a_privado_no_es_nat(self):
        self.assertEqual(len(nc.outbound_flows(self.flows, PUB)), 2)

    def test_filtro_por_puerto_remoto(self):
        self.assertEqual(nc.outbound_flows(self.flows, PUB, remote_port=80), [])
        self.assertEqual(len(nc.outbound_flows(self.flows, PUB, remote_port=9000)), 2)

    def test_tabla_coherente(self):
        self.assertEqual(nc.check_nat_table(self.flows, PUB, 9000, 2), [])

    def test_detecta_cantidad_inesperada(self):
        self.assertTrue(nc.check_nat_table(self.flows, PUB, 9000, 3))

    def test_detecta_flujo_sin_entrante(self):
        sin_entrante = [f for f in self.flows if f.match.get("tp_dst") != "1024"]
        problemas = nc.check_nat_table(sin_entrante, PUB, 9000, 2)
        self.assertTrue(any("no tiene flujo entrante" in p for p in problemas))

    def test_detecta_entrante_que_vuelve_a_otro_host(self):
        malos = FLOWS.replace("mod_nw_dst:192.168.1.3", "mod_nw_dst:192.168.1.2")
        problemas = nc.check_nat_table(nc.parse_flows(malos), PUB, 9000, 2)
        self.assertTrue(any("vuelve a" in p for p in problemas))

    def test_detecta_colision_de_puerto_publico(self):
        colision = FLOWS.replace("mod_tp_src:1024", "mod_tp_src:5000").replace("tp_dst=1024", "tp_dst=5000")
        problemas = nc.check_nat_table(nc.parse_flows(colision), PUB, 9000, 2)
        self.assertTrue(any("colisión" in p for p in problemas))

    def test_mismo_socket_a_dos_servidores_comparte_puerto_sin_colision(self):
        extra = (" cookie=0x0, duration=1.0s, table=0, n_packets=1, n_bytes=74, idle_timeout=10, idle_age=1, "
                 "tcp,in_port=2,nw_src=192.168.1.2,nw_dst=200.0.0.7,tp_src=5000,tp_dst=9000 "
                 "actions=mod_dl_src:00:00:00:aa:aa:aa,mod_dl_dst:00:00:00:00:00:07,mod_nw_src:200.0.0.254,"
                 "mod_tp_src:5000,output:1\n"
                 " cookie=0x0, duration=1.0s, table=0, n_packets=1, n_bytes=74, idle_timeout=10, idle_age=1, "
                 "tcp,in_port=1,nw_src=200.0.0.7,nw_dst=200.0.0.254,tp_src=9000,tp_dst=5000 "
                 "actions=mod_dl_src:00:00:00:bb:bb:bb,mod_dl_dst:00:00:00:00:00:02,mod_nw_dst:192.168.1.2,"
                 "mod_tp_dst:5000,output:2\n")
        self.assertEqual(nc.check_nat_table(nc.parse_flows(FLOWS + extra), PUB, 9000, 2), [])

    def test_in_port_con_nombre_no_afecta(self):
        nombrado = FLOWS.replace("in_port=2", 'in_port="s1-eth2"').replace("in_port=1", 'in_port="s1-eth1"')
        self.assertEqual(nc.check_nat_table(nc.parse_flows(nombrado), PUB, 9000, 2), [])


class TestSalidasDeHerramientas(unittest.TestCase):
    def test_ping_loss(self):
        self.assertEqual(nc.ping_loss("3 packets transmitted, 3 received, 0% packet loss, time 2003ms"), 0.0)
        self.assertEqual(nc.ping_loss("2 packets transmitted, 0 received, 100% packet loss, time 1001ms"), 100.0)
        self.assertEqual(nc.ping_loss("3 packets transmitted, 2 received, 33.3333% packet loss"), 33.3333)
        self.assertIsNone(nc.ping_loss("ping: connect: Network is unreachable"))

    def test_curl_code(self):
        self.assertEqual(nc.curl_code("200"), 200)
        self.assertEqual(nc.curl_code("000"), 0)
        self.assertEqual(nc.curl_code("aviso\n200\n"), 200)
        self.assertIsNone(nc.curl_code(""))

    def test_iperf_bps(self):
        txt = ("[  3]  0.0- 1.0 sec  1.20 GBytes  10.3 Gbits/sec\n"
               "[  3]  0.0- 3.0 sec  3.50 GBytes  9.80 Gbits/sec\n")
        self.assertAlmostEqual(nc.iperf_bps(txt), 9.8e9)
        self.assertAlmostEqual(nc.iperf_bps("[  3]  0.0-10.0 sec  1.19 MBytes  1.00 Mbits/sec"), 1e6)
        self.assertAlmostEqual(nc.iperf_bps("500 Kbits/sec"), 5e5)
        self.assertIsNone(nc.iperf_bps("connect failed: Connection timed out"))

    def test_iperf_udp_loss(self):
        txt = ("[  3]  0.0- 3.0 sec   375 KBytes  1.00 Mbits/sec\n"
               "[  3] Sent 262 datagrams\n"
               "[  3] Server Report:\n"
               "[  3]  0.0- 3.0 sec   375 KBytes  1.00 Mbits/sec   0.015 ms    2/  262 (0.76%)\n")
        self.assertEqual(nc.iperf_udp_loss(txt), (2, 262, 0.76))
        self.assertEqual(nc.iperf_udp_loss("0.015 ms    0/  262 (0%)"), (0, 262, 0.0))
        self.assertIsNone(nc.iperf_udp_loss("read failed"))


if __name__ == '__main__':
    unittest.main(verbosity=2)
