#!/usr/bin/python3
"""Pruebas de integración del NAT sobre Mininet: PASS/FAIL automáticos, sin mirar logs a mano.

Requiere root, Mininet y el controlador ya corriendo (en otra terminal):
    ./run_controller.sh            # (con las mismas opciones que topo.py imprime si cambiaste la topología)
    ./run_tests.sh integration     # equivale a: sudo python3 tests/run_integration.py

Arma la misma topología que topo.py (acepta sus opciones: --hosts, --public-host-ip, etc.),
corre las pruebas y sale con código 1 si alguna falla. Usa tcpdump, iperf y curl si están
instalados (las pruebas que los necesitan se omiten con SKIP si faltan).

    sudo python3 tests/run_integration.py --list           # nombres de las pruebas
    sudo python3 tests/run_integration.py --only tcp udp   # solo las que contengan esos nombres
    sudo python3 tests/run_integration.py --skip-expiry    # sin la prueba lenta de expiración
    sudo python3 tests/run_integration.py --cli            # al final deja la CLI de Mininet abierta
"""

import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import ipaddress

from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel

import topo
import nat_checks as nc

WORK = "/tmp/nat_it"
HTTP_PORT, TCP_ECHO_PORT, UDP_ECHO_PORT = 80, 9000, 9999
IPERF_TCP_PORT, IPERF_UDP_PORT = 5001, 5002

# ------------------------------------------------------------------ scripts auxiliares
TCP_ECHO_SERVER = """\
import socket, sys, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("", int(sys.argv[1]))); s.listen(64)
def handle(c):
    try:
        while True:
            d = c.recv(1024)
            if not d: break
            c.sendall(d)
    finally:
        c.close()
while True:
    c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
"""

TCP_HOLD_CLIENT = """\
import socket, sys, time
dst, port, lport, secs = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
try:
    s = socket.socket(); s.settimeout(3)
    if lport:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("", lport))
    s.connect((dst, port)); echoed = 0; end = time.time() + secs
    while time.time() < end:
        s.sendall(b"x"); echoed += len(s.recv(16)); time.sleep(0.5)
    print("OK", echoed)
except Exception as e:
    print("FAIL", e); sys.exit(1)
"""

UDP_ECHO_SERVER = """\
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("", int(sys.argv[1])))
while True:
    d, a = s.recvfrom(1024); s.sendto(d, a)
"""

# manda un datagrama cada 0.5 s durante `secs` y cuenta los ecos (UDP no deja TIME_WAIT)
UDP_HOLD_CLIENT = """\
import socket, sys, time
dst, port, lport, secs = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
if lport: s.bind(("", lport))
sent = got = 0; end = time.time() + secs; first = None
while time.time() < end or sent == 0:
    s.sendto(b"ping", (dst, port)); sent += 1
    try:
        s.recvfrom(64); got += 1
        if first is None: first = sent
    except socket.timeout:
        pass
    time.sleep(0.5)
print("OK" if first == 1 else "FAIL", "primer_eco_en=%s enviados=%d ecos=%d" % (first, sent, got))
"""


# ------------------------------------------------------------------------ infraestructura
class Report(object):
    def __init__(self):
        self.passed = self.failed = self.skipped = 0

    def section(self, name):
        print("\n== " + name)

    def check(self, text, ok, detail=""):
        if ok:
            self.passed += 1
            print("  [PASS] " + text)
        else:
            self.failed += 1
            print("  [FAIL] " + text + (" — " + str(detail) if detail else ""))
        return ok

    def skip(self, text, why):
        self.skipped += 1
        print("  [SKIP] " + text + " — " + why)


class Capture(object):
    """tcpdump en un host, escribiendo a un archivo (formato que entiende nat_checks)."""

    def __init__(self, host, bpf, tag):
        self.host, self.path = host, "%s/%s_%s.txt" % (WORK, host.name, tag)
        host.cmd("tcpdump -nn -e -tt -l -i %s %s > %s 2>/dev/null &" % (host.defaultIntf().name, bpf, self.path))
        self.pid = host.cmd("echo $!").strip()
        time.sleep(1.0)                                     # que tcpdump esté escuchando

    def stop(self):
        time.sleep(0.7)                                     # paquetes en vuelo
        self.host.cmd("kill %s 2>/dev/null" % self.pid)
        time.sleep(0.3)
        with open(self.path) as f:
            return nc.parse_tcpdump(f.read())


class Ctx(object):
    def __init__(self, net, args, report):
        self.net, self.args, self.report = net, args, report
        self.s1 = net.get("s1")
        self.h1 = net.get("h1")
        self.clients = [net.get("h%d" % n) for n in range(2, args.hosts + 2)]
        self.h1_ip = str(ipaddress.ip_interface(args.public_host_ip).ip)
        self.pub_router_ip = args.public_router_ip
        self.priv_router_ip = args.private_router_ip
        self.priv_net = args.private_net
        self.bg = []                                        # (host, pid) de procesos a matar al final

    check = property(lambda self: self.report.check)
    skip = property(lambda self: self.report.skip)

    def has(self, tool):
        return bool(self.h1.cmd("which %s" % tool).strip())

    def start_bg(self, host, cmd):
        host.cmd("%s > /dev/null 2>&1 &" % cmd)
        pid = host.cmd("echo $!").strip()
        self.bg.append((host, pid))
        return pid

    def stop_bg(self, host, pid):
        host.cmd("kill %s 2>/dev/null" % pid)

    def parallel(self, hosts, cmd):
        """Corre el mismo comando en varios hosts a la vez; devuelve las salidas en orden."""
        for h in hosts:
            h.sendCmd(cmd(h) if callable(cmd) else cmd)
        return [h.waitOutput() for h in hosts]

    def flows(self):
        return nc.parse_flows(self.s1.cmd("ovs-ofctl -O OpenFlow10 dump-flows s1"))

    def capture(self, host, bpf, tag):
        return Capture(host, bpf, tag)


# ------------------------------------------------------------------------------ pruebas
def t_conectividad(c):
    """Cada host privado llega a h1 y al router; h1 llega al router."""
    for h in c.clients:
        loss = nc.ping_loss(h.cmd("ping -c 3 -W 2 %s" % c.h1_ip))
        c.check("%s → h1 (%s) por ICMP" % (h.name, c.h1_ip), loss == 0, "pérdida=%s%%" % loss)
    h = c.clients[0]
    for nombre, ip in (("IP privada del router", c.priv_router_ip), ("IP pública del router", c.pub_router_ip)):
        loss = nc.ping_loss(h.cmd("ping -c 2 -W 2 %s" % ip))
        c.check("%s → %s (%s)" % (h.name, nombre, ip), loss == 0, "pérdida=%s%%" % loss)
    loss = nc.ping_loss(c.h1.cmd("ping -c 2 -W 2 %s" % c.pub_router_ip))
    c.check("h1 → IP pública del router", loss == 0, "pérdida=%s%%" % loss)


def t_icmp_varios_clientes(c):
    """Pings simultáneos: cada host usa un id público distinto y no se filtra ninguna IP privada."""
    if not c.has("tcpdump"):
        return c.skip("ICMP simultáneo", "falta tcpdump")
    cap = c.capture(c.h1, "icmp", "icmp")
    outs = c.parallel(c.clients, "ping -c 5 -i 0.3 -W 2 %s" % c.h1_ip)
    pk = cap.stop()
    for h, out in zip(c.clients, outs):
        loss = nc.ping_loss(out)
        c.check("%s: ping simultáneo sin pérdida" % h.name, loss == 0, "pérdida=%s%%" % loss)
    ids = set(nc.icmp_request_ids(pk))
    c.check("h1 ve %d ids de echo distintos (uno por host)" % len(c.clients), len(ids) == len(c.clients), sorted(ids))
    origenes = {p.src_ip for p in pk if p.icmp_type == "request"}
    c.check("todos los echo salen con la IP pública %s" % c.pub_router_ip, origenes == {c.pub_router_ip}, origenes)
    c.check("h1 no ve IPs privadas", not nc.private_leaks(pk, c.priv_net), nc.private_leaks(pk, c.priv_net)[:2])


def t_tcp_varios_clientes(c):
    """Todos conectan con el mismo puerto origen a la vez: puertos públicos únicos, sin fugas."""
    if not c.has("tcpdump"):
        return c.skip("TCP simultáneo", "falta tcpdump")
    cap = c.capture(c.h1, "tcp port %d" % HTTP_PORT, "tcp")
    url = "http://%s:%d/" % (c.h1_ip, HTTP_PORT)
    outs = c.parallel(c.clients, 'curl -s -m 5 -o /dev/null -w "%{http_code}" --local-port 5000 ' + url)
    pk = cap.stop()
    for h, out in zip(c.clients, outs):
        c.check("%s: HTTP 200 desde el puerto origen 5000" % h.name, nc.curl_code(out) == 200, out.strip()[-60:])
    s = nc.syns(pk, HTTP_PORT)
    puertos = [p.src_port for p in s]
    c.check("h1 recibe %d conexiones con puertos públicos distintos" % len(c.clients),
            len(puertos) == len(c.clients) and len(set(puertos)) == len(puertos), puertos)
    c.check("los puertos públicos reutilizan el 5000 una sola vez (el resto del pool 1024+)",
            puertos.count(5000) == 1 and all(p >= 1024 for p in puertos), puertos)
    c.check("origen = IP pública del router", {p.src_ip for p in s} == {c.pub_router_ip}, {p.src_ip for p in s})
    macs = {p.src_mac for p in s}
    c.check("MAC origen = MAC pública del router (%s)" % c.args.public_router_mac,
            macs == {c.args.public_router_mac}, macs)
    c.check("h1 no ve IPs privadas", not nc.private_leaks(pk, c.priv_net), nc.private_leaks(pk, c.priv_net)[:2])
    c.check("sin SYN retransmitidos (el primer paquete se reenvía)", len(s) == len([
        p for p in pk if p.proto == "tcp" and p.flags == "S" and p.dst_port == HTTP_PORT]),
        "hay SYN repetidos")


def t_tcp_un_host_varias_conexiones(c):
    """Un host abre 5 conexiones simultáneas: 5 puertos públicos distintos."""
    if not c.has("tcpdump"):
        return c.skip("TCP un host", "falta tcpdump")
    h = c.clients[0]
    cap = c.capture(c.h1, "tcp port %d" % HTTP_PORT, "tcp5")
    url = "http://%s:%d/" % (c.h1_ip, HTTP_PORT)
    out = h.cmd('for i in 1 2 3 4 5; do curl -s -m 5 -o /dev/null -w "%{http_code}\\n" ' + url + ' & done; wait')
    pk = cap.stop()
    codigos = [l.strip() for l in out.splitlines() if l.strip()]
    c.check("%s: 5 conexiones simultáneas, todas HTTP 200" % h.name, codigos.count("200") == 5, codigos)
    puertos = [p.src_port for p in nc.syns(pk, HTTP_PORT)]
    c.check("5 puertos públicos distintos", len(puertos) == 5 and len(set(puertos)) == 5, puertos)


def t_udp_primer_datagrama(c):
    """El primer datagrama de cada host llega y su eco vuelve, sin retransmitir."""
    cap = c.capture(c.h1, "udp port %d" % UDP_ECHO_PORT, "udp") if c.has("tcpdump") else None
    outs = c.parallel(c.clients, "python3 %s/udp_hold.py %s %d 5555 1" % (WORK, c.h1_ip, UDP_ECHO_PORT))
    for h, out in zip(c.clients, outs):
        c.check("%s: eco del primer datagrama (sin reintento)" % h.name, out.strip().startswith("OK"), out.strip()[-70:])
    if cap is None:
        return c.skip("capturas UDP", "falta tcpdump")
    pk = cap.stop()
    u = nc.udp_from(pk, UDP_ECHO_PORT)
    c.check("%d orígenes UDP públicos distintos" % len(c.clients),
            len({p.src_port for p in u}) == len(c.clients), [p.src_port for p in u])
    c.check("origen = IP pública del router", {p.src_ip for p in u} == {c.pub_router_ip}, {p.src_ip for p in u})
    c.check("h1 no ve IPs privadas", not nc.private_leaks(pk, c.priv_net), nc.private_leaks(pk, c.priv_net)[:2])


def t_tabla_nat(c):
    """Con una conexión viva por host, los flujos instalados reflejan una tabla NAT coherente."""
    outs_cmd = "python3 %s/tcp_hold.py %s %d 5200 6" % (WORK, c.h1_ip, TCP_ECHO_PORT)
    for h in c.clients:
        h.sendCmd(outs_cmd)
    time.sleep(3)
    flows = c.flows()
    problemas = nc.check_nat_table(flows, c.pub_router_ip, TCP_ECHO_PORT, len(c.clients))
    c.check("un flujo saliente y uno entrante por host, puertos públicos sin colisión", not problemas, "; ".join(problemas))
    out = nc.outbound_flows(flows, c.pub_router_ip, TCP_ECHO_PORT)
    c.check("los flujos salientes ya procesaron paquetes en el switch", out and all(o["n_packets"] > 0 for o in out),
            [o["n_packets"] for o in out])
    c.check("idle_timeout de los flujos = %ss" % c.args.idle_timeout,
            out and all(o["idle_timeout"] == c.args.idle_timeout for o in out), [o["idle_timeout"] for o in out])
    c.check("el puerto privado 5200 coincide en todos y los públicos difieren",
            len({o["public_port"] for o in out}) == len(c.clients), [o["public_port"] for o in out])
    for h in c.clients:
        r = h.waitOutput()
        c.check("%s: la conexión mantenida recibió todos los ecos" % h.name, r.strip().startswith("OK"), r.strip()[-60:])


def t_iperf_tcp(c):
    """iperf TCP desde todos los hosts a la vez; los datos los reenvía el switch, no el controlador."""
    if not c.has("iperf"):
        return c.skip("iperf TCP", "falta iperf")
    pid = c.start_bg(c.h1, "iperf -s -p %d" % IPERF_TCP_PORT)
    time.sleep(1)
    outs = c.parallel(c.clients, "iperf -c %s -p %d -t 3 -f m" % (c.h1_ip, IPERF_TCP_PORT))
    flows = c.flows()
    c.stop_bg(c.h1, pid)
    for h, out in zip(c.clients, outs):
        bps = nc.iperf_bps(out)
        c.check("%s: iperf TCP con tráfico (%s)" % (h.name, "%.1f Mbit/s" % (bps / 1e6) if bps else "sin datos"),
                bps is not None and bps > 0, out.strip()[-80:])
    out = nc.outbound_flows(flows, c.pub_router_ip, IPERF_TCP_PORT)
    total = sum(o["n_packets"] for o in out)
    c.check("el switch reenvió los datos con los flujos instalados (%d paquetes contados)" % total,
            len(out) >= len(c.clients) and total > 100, "flujos=%d paquetes=%d" % (len(out), total))


def t_iperf_udp(c):
    """iperf UDP simultáneo: el reporte del servidor vuelve a cada cliente con pérdida baja."""
    if not c.has("iperf"):
        return c.skip("iperf UDP", "falta iperf")
    pid = c.start_bg(c.h1, "iperf -s -u -p %d" % IPERF_UDP_PORT)
    time.sleep(1)
    outs = c.parallel(c.clients, "iperf -c %s -u -b 1M -t 3 -p %d -f m" % (c.h1_ip, IPERF_UDP_PORT))
    c.stop_bg(c.h1, pid)
    for h, out in zip(c.clients, outs):
        loss = nc.iperf_udp_loss(out)
        c.check("%s: reporte UDP del servidor recibido, pérdida < 10%% (%s)" % (
            h.name, "%d/%d (%.1f%%)" % loss if loss else "sin reporte"),
            loss is not None and loss[1] > 0 and loss[2] < 10, out.strip()[-120:])


def t_router_y_aislamiento(c):
    """Lo dirigido al router (salvo ping) se descarta y desde afuera no se llega a la red privada."""
    h = c.clients[0]
    code = nc.curl_code(h.cmd('curl -s -m 2 -o /dev/null -w "%{http_code}" http://' + c.priv_router_ip + "/"))
    c.check("TCP a la IP del router no obtiene respuesta", code in (None, 0), code)
    objetivo = str(ipaddress.ip_network(c.priv_net).network_address + 2)
    loss = nc.ping_loss(c.h1.cmd("ping -c 2 -W 1 %s" % objetivo))
    c.check("h1 no alcanza %s (red privada sin NAT entrante)" % objetivo, loss == 100, "pérdida=%s%%" % loss)


def t_expiracion_y_reuso(c):
    """Los flujos expiran, el puerto público se libera y se reasigna (UDP, sin TIME_WAIT)."""
    if len(c.clients) < 2:
        return c.skip("expiración y reuso", "hacen falta al menos 2 hosts privados")
    if not c.has("tcpdump"):
        return c.skip("expiración y reuso", "falta tcpdump")
    a, b = c.clients[0], c.clients[1]
    hold = "python3 %s/udp_hold.py %s %d 5600 " % (WORK, c.h1_ip, UDP_ECHO_PORT)

    cap = c.capture(c.h1, "udp port %d" % UDP_ECHO_PORT, "reuso1")
    a.sendCmd(hold + "5")
    time.sleep(1.5)
    b.cmd(hold + "2")
    a.waitOutput()
    u = nc.udp_from(cap.stop(), UDP_ECHO_PORT)
    ports = [p.src_port for p in u]
    c.check("%s toma el puerto público 5600 (el mismo que su puerto privado)" % a.name, ports[:1] == [5600], ports)
    c.check("%s, con el mismo puerto privado, recibe otro del pool (sin colisión)" % b.name,
            len(ports) == 2 and ports[1] != 5600 and ports[1] >= 1024, ports)

    espera = c.args.idle_timeout + 5
    print("  ... esperando %ds a que expiren los flujos" % espera)
    time.sleep(espera)
    restantes = nc.outbound_flows(c.flows(), c.pub_router_ip, UDP_ECHO_PORT) + \
        nc.inbound_flows(c.flows(), c.pub_router_ip, UDP_ECHO_PORT)
    c.check("sin tráfico, los flujos UDP expiraron del switch", not restantes, restantes[:2])

    cap = c.capture(c.h1, "udp port %d" % UDP_ECHO_PORT, "reuso3")
    b.cmd(hold + "1")
    u = nc.udp_from(cap.stop(), UDP_ECHO_PORT)
    c.check("%s vuelve a 5600: el puerto se liberó con el vencimiento" % b.name,
            [p.src_port for p in u][:1] == [5600], [p.src_port for p in u])


TESTS = [
    ("conectividad", t_conectividad, False),
    ("icmp", t_icmp_varios_clientes, False),
    ("tcp", t_tcp_varios_clientes, False),
    ("tcp_un_host", t_tcp_un_host_varias_conexiones, False),
    ("udp", t_udp_primer_datagrama, False),
    ("tabla_nat", t_tabla_nat, False),
    ("iperf_tcp", t_iperf_tcp, False),
    ("iperf_udp", t_iperf_udp, False),
    ("router", t_router_y_aislamiento, False),
    ("expiracion", t_expiracion_y_reuso, True),
]


# ---------------------------------------------------------------------------------- main
def build_parser():
    p = topo.build_parser()
    p.description = "Pruebas de integración del NAT sobre Mininet (opciones de topología: las de topo.py)."
    p.add_argument("--only", nargs="+", metavar="NOMBRE", help="solo las pruebas cuyo nombre contenga alguno de estos textos")
    p.add_argument("--list", action="store_true", help="lista las pruebas y sale")
    p.add_argument("--skip-expiry", action="store_true", help="omite la prueba lenta de expiración y reuso de puertos")
    p.add_argument("--idle-timeout", type=float, default=10.0,
                   help="idle_timeout de los flujos del controlador [default: 10 = nat_config.FLOW_IDLE_TIMEOUT]")
    p.add_argument("--public-router-mac", default="00:00:00:aa:aa:aa", help="MAC del router en la red pública")
    p.add_argument("--private-router-mac", default="00:00:00:bb:bb:bb", help="MAC del router en la red privada")
    p.add_argument("--cli", action="store_true", help="al terminar deja la CLI de Mininet abierta")
    return p


def prepare(ctx):
    os.makedirs(WORK, exist_ok=True)
    for name, src in (("tcp_echo.py", TCP_ECHO_SERVER), ("tcp_hold.py", TCP_HOLD_CLIENT),
                      ("udp_echo.py", UDP_ECHO_SERVER), ("udp_hold.py", UDP_HOLD_CLIENT)):
        with open(os.path.join(WORK, name), "w") as f:
            f.write(src)
    ctx.start_bg(ctx.h1, "cd /tmp && python3 -m http.server %d --bind 0.0.0.0" % HTTP_PORT)
    ctx.start_bg(ctx.h1, "python3 %s/tcp_echo.py %d" % (WORK, TCP_ECHO_PORT))
    ctx.start_bg(ctx.h1, "python3 %s/udp_echo.py %d" % (WORK, UDP_ECHO_PORT))
    time.sleep(1.5)


def main():
    parser = build_parser()
    args = topo.parse_args(parser)

    selected = [(n, f, slow) for n, f, slow in TESTS
                if (not args.only or any(o in n for o in args.only)) and not (slow and args.skip_expiry)]
    if args.list:
        for n, f, slow in TESTS:
            print("%-14s %s%s" % (n, (f.__doc__ or "").strip(), "  [lenta]" if slow else ""))
        return 0
    if os.geteuid() != 0:
        print("Hay que correrlo como root: sudo python3 tests/run_integration.py", file=sys.stderr)
        return 2

    setLogLevel("warning")
    net = Mininet(topo=topo.NATTopo(cfg=args), controller=RemoteController, link=TCLink)
    report = Report()
    try:
        net.start()
        for host in net.hosts + [net.get("s1")]:
            host.cmd("sysctl -w net.ipv6.conf.all.disable_ipv6=1")
        if hasattr(net, "waitConnected"):
            if not net.waitConnected(timeout=10):
                print("El switch no se conectó a ningún controlador: levantalo con ./run_controller.sh", file=sys.stderr)
                return 2
        else:                                                # Mininet viejo: sin waitConnected
            time.sleep(3)
        print("Topología: h1 %s | router pub %s / priv %s | %d hosts privados en %s"
              % (args.public_host_ip, args.public_router_ip, args.private_router_ip, args.hosts, args.private_net))

        ctx = Ctx(net, args, report)
        prepare(ctx)
        for name, func, _slow in selected:
            report.section("%s — %s" % (name, (func.__doc__ or "").strip()))
            try:
                func(ctx)
            except Exception as e:                           # una prueba rota no tapa a las demás
                report.check("la prueba terminó sin errores", False, "%s: %s" % (type(e).__name__, e))
        for host, pid in ctx.bg:
            host.cmd("kill %s 2>/dev/null" % pid)
        print("\n== Resumen: %d PASS, %d FAIL, %d SKIP" % (report.passed, report.failed, report.skipped))
        if args.cli:
            CLI(net)
    finally:
        net.stop()
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())
