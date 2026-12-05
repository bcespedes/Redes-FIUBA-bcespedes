#!/usr/bin/python3

import argparse
import ipaddress
import sys

from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel, info


#                                      Tráfico Saliente
#
#                                      <---------------
#
#                           Red Pública                Red Privada
#
#
#                              port 1                     port 2..N
#        ┌───────┐     IP:  <public-router-ip> /\  IP: <private-router-ip>   ┌───────┐
#        │       │     MAC: <public-router-mac>/  \ MAC:<private-router-mac>  │       │
#        │  h1   ├───────────────────────────/ s1 \───────────────────────────│ h2..hN│
#        └───────┘                           \    /                           └───────┘
#       /       /                             \  /                           /       /
#      ─────────                               \/                           ─────────
#  IP:  <public-host-ip>                                                IP:  <private-net> (en orden)
#  DG:  <public-router-ip>                                              DG:  <private-router-ip>
#  MAC: 00:00:00:00:00:01                                               MAC: 00:00:00:00:00:0X
#
#  Todos los valores tienen un default y se pueden cambiar por argumento.
#  Ejemplo: sudo python3 topo.py --hosts 5
#


def host_mac(n):
    """MAC del host hN: 00:00:00:00:HH:LL con N = HH*256 + LL."""
    return "00:00:00:00:{:02x}:{:02x}".format(n >> 8, n & 0xFF)


def build_parser():
    p = argparse.ArgumentParser(
        description="Topología Mininet del TP2 (SDN NAT): h1 público, "
                    "h2..hN privados, un switch s1.")
    p.add_argument('--hosts', type=int, default=3,
                   help="cantidad de hosts privados (h2..h(N+1)) [default: 3]")
    p.add_argument('--public-host-ip', default='200.0.0.1/24',
                   help="IP/prefijo del host público h1 [default: 200.0.0.1/24]")
    p.add_argument('--public-router-ip', default='200.0.0.254',
                   help="IP del router en la red pública [default: 200.0.0.254]")
    p.add_argument('--private-net', default='192.168.1.0/24',
                   help="red privada [default: 192.168.1.0/24]")
    p.add_argument('--private-router-ip', default='192.168.1.254',
                   help="IP del router en la red privada [default: 192.168.1.254]")
    return p


def parse_args(parser=None, argv=None):
    """Parsea y valida los argumentos. `parser` permite agregarle opciones propias
    (lo usa tests/run_integration.py)."""
    p = parser or build_parser()
    args = p.parse_args(argv)
    validate(p, args)
    return args


def validate(parser, args):
    """Chequea la coherencia de los parámetros antes de levantar Mininet."""
    try:
        pub_host = ipaddress.ip_interface(args.public_host_ip)
        pub_router = ipaddress.ip_address(args.public_router_ip)
        priv_net = ipaddress.ip_network(args.private_net)
        priv_router = ipaddress.ip_address(args.private_router_ip)
    except ValueError as e:
        parser.error(str(e))

    if args.hosts < 1:
        parser.error("--hosts debe ser >= 1")
    if pub_router not in pub_host.network:
        parser.error("--public-router-ip debe estar en la red de --public-host-ip")
    if pub_router == pub_host.ip:
        parser.error("--public-router-ip no puede ser igual a la IP de h1")
    if priv_router not in priv_net:
        parser.error("--private-router-ip debe pertenecer a --private-net")
    if priv_net.overlaps(pub_host.network):
        parser.error("la red privada y la pública no pueden solaparse")

    # El host hN usa la IP <red>.N (h2 -> .2, h3 -> .3, ...)
    if args.hosts + 1 > priv_net.num_addresses - 2:
        parser.error("--private-net no tiene lugar para {} hosts"
                     .format(args.hosts))
    router_offset = int(priv_router) - int(priv_net.network_address)
    if 2 <= router_offset <= args.hosts + 1:
        parser.error("--private-router-ip colisiona con la IP de h{}"
                     .format(router_offset))


class NATTopo(Topo):
    def build(self, cfg):
        s1 = self.addSwitch('s1')

        # h1: servidor en la red pública. Primer link -> puerto 1 de s1
        h1 = self.addHost('h1', ip=cfg.public_host_ip, mac=host_mac(1),
                          defaultRoute='via ' + cfg.public_router_ip)
        self.addLink(h1, s1)

        # h2..h(N+1): clientes privados. Puerto k de s1 = host h(k)
        priv_net = ipaddress.ip_network(cfg.private_net)

        for n in range(2, cfg.hosts + 2):
            ip = priv_net.network_address + n
            h = self.addHost('h{}'.format(n),
                             ip='{}/{}'.format(ip, priv_net.prefixlen),
                             mac=host_mac(n),
                             defaultRoute='via ' + cfg.private_router_ip)
            self.addLink(h, s1)


def controller_args(cfg):
    """Opciones de ./run_controller.sh que coinciden con los parámetros de esta topología."""
    return ('--public_ip={} --public_net={} --private_ip={} --private_net={}'.format(
        cfg.public_router_ip, ipaddress.ip_interface(cfg.public_host_ip).network,
        cfg.private_router_ip, ipaddress.ip_network(cfg.private_net)))


def run(cfg):
    topo = NATTopo(cfg=cfg)
    net = Mininet(topo=topo, controller=RemoteController, link=TCLink)
    net.start()

    # Deshabilita IPv6 en hosts
    for host in net.hosts:
        host.cmd("sysctl -w net.ipv6.conf.all.disable_ipv6=1")
        host.cmd("sysctl -w net.ipv6.conf.default.disable_ipv6=1")
        host.cmd("sysctl -w net.ipv6.conf.lo.disable_ipv6=1")

    # Deshabilita IPv6 en switch
    s1 = net.get('s1')
    s1.cmd("sysctl -w net.ipv6.conf.all.disable_ipv6=1")
    s1.cmd("sysctl -w net.ipv6.conf.default.disable_ipv6=1")
    s1.cmd("sysctl -w net.ipv6.conf.lo.disable_ipv6=1")

    # Sin entradas ARP estáticas: los hosts resuelven la MAC del gateway
    # por ARP y es el controlador quien debe responder.

    info('*** Topología: h1 {} (puerto 1) | gateway pub {} | '
         'gateway priv {} | {} hosts privados en {}\n'.format(
             cfg.public_host_ip, cfg.public_router_ip,
             cfg.private_router_ip, cfg.hosts, cfg.private_net))

    # Las IP del router viven en el controlador: si no son las de nat_config.py, hay que
    # pasárselas al levantarlo (el resto de lo que cambie en la topología se aprende solo).
    info('*** Controlador para esta topología:\n    ./run_controller.sh {}\n'.format(
        controller_args(cfg)))

    CLI(net)
    net.stop()


if __name__ == '__main__':
    cfg = parse_args()
    setLogLevel('info')
    run(cfg)
