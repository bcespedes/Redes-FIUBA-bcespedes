"""Configuración del NAT / router SDN.

Único lugar donde viven las direcciones y parámetros del dispositivo.

Se pueden cambiar de dos formas, sin tocar el código del controlador:
  * editando los valores por defecto de este archivo, o
  * por línea de comandos al levantar POX (tienen prioridad), por ejemplo:
        ./run_controller.sh --public_ip=10.0.0.254 --public_net=10.0.0.0/24 \\
                            --private_ip=172.16.0.254 --private_net=172.16.0.0/16
    (ver `configure` más abajo para la lista completa de opciones).

Solo las interfaces del router están acá. Las IP y MAC de los hosts (públicos y
privados) y el puerto del switch donde está la red pública se aprenden en
ejecución (ARP / tráfico), así que cambiarlos en la topología no requiere
tocar nada del controlador.
"""

import ipaddress

from pox.lib.addresses import EthAddr, IPAddr

# --- Red privada -----------------------------------------------------------
PRIVATE_SUBNET = IPAddr("192.168.1.0")      # Red interna
PRIVATE_MASK = 24                           # Máscara de la red interna
PRIVATE_IP = IPAddr("192.168.1.254")        # IP del router en la red privada
PRIVATE_MAC = EthAddr("00:00:00:bb:bb:bb")  # MAC del router hacia la red privada

# --- Red pública -----------------------------------------------------------
PUBLIC_IP = IPAddr("200.0.0.254")           # IP del router en la red pública
PUBLIC_MAC = EthAddr("00:00:00:aa:aa:aa")   # MAC del router hacia la red pública
PUBLIC_PORT = None                          # Puerto del switch conectado a la red pública.
                                            # None = detectarlo (primer origen de la red pública que se vea)

# --- Flujos OpenFlow -------------------------------------------------------
FLOW_IDLE_TIMEOUT = 10                      # Segundos sin tráfico antes de expirar un flujo
NAT_ICMP_TIMEOUT = 30                       # Segundos sin echo antes de liberar una traducción ICMP (no tiene flujos)

# --- ARP -------------------------------------------------------------------
ARP_TTL = 60                                # Segundos de vida de una entrada ARP aprendida

# --- Subred pública (para clasificar IPs en ARP) ---------------------------
PUBLIC_SUBNET = IPAddr("200.0.0.0")         # Red pública
PUBLIC_MASK = 24                            # Máscara de la red pública

# --- Cola de pendientes (paquetes esperando la MAC del destino) -------------
PENDING_MAX_PER_IP = 16                     # Paquetes máx. en espera por IP destino (el resto se descarta)
ARP_RETRY_INTERVAL = 1.0                    # Segundos sin reply antes de reenviar la ARP request
ARP_MAX_ATTEMPTS = 3                        # ARP requests totales (la 1ª + reintentos) antes de descartar la cola

# --- Pool de puertos públicos (PAT) -----------------------------------------
NAT_PORT_MIN = 1024                         # Primer puerto público asignable (los < 1024 son privilegiados)
NAT_PORT_MAX = 65535                        # Último puerto público asignable


# --- Configuración por línea de comandos -------------------------------------
_OPTIONS = ("public_ip", "public_mac", "public_net", "private_ip", "private_mac", "private_net",
            "public_port", "flow_idle_timeout", "icmp_timeout", "arp_ttl")


def _net(text, name):
    try:
        net = ipaddress.ip_network(str(text), strict=False)
    except ValueError:
        raise ValueError(f"{name}: red inválida {text!r} (esperado a.b.c.d/n)")
    if net.version != 4:
        raise ValueError(f"{name}: solo se soporta IPv4")
    return net


def _ip(text, name):
    try:
        return IPAddr(str(text))
    except Exception:
        raise ValueError(f"{name}: IP inválida {text!r}")


def _mac(text, name):
    try:
        mac = EthAddr(str(text))
    except Exception:
        raise ValueError(f"{name}: MAC inválida {text!r}")
    if mac.raw[0] & 1:
        raise ValueError(f"{name}: {mac} es una MAC multicast/broadcast")
    return mac


def _seconds(text, name):
    try:
        value = float(text)
    except (TypeError, ValueError):
        raise ValueError(f"{name}: número inválido {text!r}")
    if value <= 0:
        raise ValueError(f"{name}: debe ser > 0")
    return int(value) if value == int(value) else value


def configure(**opts):
    """Reemplaza valores de este módulo con los recibidos por línea de comandos.

    Opciones (todas opcionales, texto):
      public_ip / public_mac / public_net     interfaz pública del router y su red (a.b.c.d/n)
      private_ip / private_mac / private_net  interfaz privada del router y su red
      public_port                             número de puerto del switch, o "auto" para detectarlo
      flow_idle_timeout / icmp_timeout / arp_ttl   segundos

    Es atómico: si algún valor es inválido o incoherente lanza ValueError y no
    cambia nada. Devuelve un dict con lo que quedó modificado.
    """
    unknown = sorted(set(opts) - set(_OPTIONS))
    if unknown:
        raise ValueError("opciones desconocidas: " + ", ".join(unknown)
                         + " (válidas: " + ", ".join(_OPTIONS) + ")")

    g = globals()
    new = {}

    def given(key):
        return opts.get(key) is not None

    for side in ("public", "private"):
        up = side.upper()
        if given(side + "_net"):
            net = _net(opts[side + "_net"], side + "_net")
            new[up + "_SUBNET"] = IPAddr(str(net.network_address))
            new[up + "_MASK"] = net.prefixlen
        if given(side + "_ip"):
            new[up + "_IP"] = _ip(opts[side + "_ip"], side + "_ip")
        if given(side + "_mac"):
            new[up + "_MAC"] = _mac(opts[side + "_mac"], side + "_mac")

    if given("public_port"):
        text = str(opts["public_port"]).strip().lower()
        if text == "auto":
            new["PUBLIC_PORT"] = None
        else:
            try:
                port = int(text)
            except ValueError:
                raise ValueError(f"public_port: {opts['public_port']!r} no es un número ni 'auto'")
            if not 1 <= port < 0xff00:
                raise ValueError(f"public_port: {port} fuera de rango")
            new["PUBLIC_PORT"] = port

    for key, name in (("flow_idle_timeout", "FLOW_IDLE_TIMEOUT"), ("icmp_timeout", "NAT_ICMP_TIMEOUT"),
                      ("arp_ttl", "ARP_TTL")):
        if given(key):
            new[name] = _seconds(opts[key], key)

    # Coherencia del conjunto resultante
    def value(name):
        return new.get(name, g[name])

    nets = {}
    for side in ("PUBLIC", "PRIVATE"):
        nets[side] = ipaddress.ip_network(f"{value(side + '_SUBNET')}/{value(side + '_MASK')}", strict=False)
        ip = ipaddress.ip_address(str(value(side + "_IP")))
        if ip not in nets[side]:
            raise ValueError(f"{side.lower()}_ip {ip} no pertenece a la red {nets[side]}")
    if nets["PUBLIC"].overlaps(nets["PRIVATE"]):
        raise ValueError(f"las redes pública ({nets['PUBLIC']}) y privada ({nets['PRIVATE']}) no pueden solaparse")
    if value("PUBLIC_MAC") == value("PRIVATE_MAC"):
        raise ValueError("public_mac y private_mac deben ser distintas")

    g.update(new)
    return new


def describe():
    """Resumen legible de la configuración vigente (para el log de arranque)."""
    puerto = PUBLIC_PORT if PUBLIC_PORT is not None else "auto (se detecta)"
    return (f"pública {PUBLIC_IP} ({PUBLIC_MAC}) en {PUBLIC_SUBNET}/{PUBLIC_MASK} | "
            f"privada {PRIVATE_IP} ({PRIVATE_MAC}) en {PRIVATE_SUBNET}/{PRIVATE_MASK} | "
            f"puerto público: {puerto} | idle flujos {FLOW_IDLE_TIMEOUT}s | idle ICMP {NAT_ICMP_TIMEOUT}s | "
            f"TTL ARP {ARP_TTL}s")
