"""Tabla de traducción del NAT (PAT): conexión privada <-> puerto público.

Cada entrada une un "socket" privado (protocolo, IP privada, puerto privado)
con un puerto de la única IP pública del router. Se mantienen dos índices
sobre las mismas entradas, uno por cada sentido del tráfico:

    saliente: (proto, ip_privada, puerto_privado) -> entrada
        Al llegar un paquete de la red privada: ¿ya tiene puerto público?

    entrante: (proto, puerto_publico) -> entrada
        Al llegar la respuesta desde afuera: ¿a qué host privado va?

Decisiones de diseño:
  * La clave no incluye el destino remoto: un mismo socket privado usa el
    mismo puerto público contra cualquier servidor. El filtrado por origen
    de las respuestas lo hacen los flujos entrantes, que sí matchean al remoto.
  * El protocolo es parte de ambas claves: TCP 5000 y UDP 5000 son sockets
    distintos, y también lo son sus puertos públicos.
  * "Puerto" es el puerto L4 para TCP/UDP. Para ICMP echo se reutiliza este
    mismo esquema con el identificador del echo en su lugar.

`add` registra una traducción con el puerto público que se le indique;
`get_or_create` además elige ese puerto del pool (port_pool.PortPool).

No depende de pox.core.
"""

from pox.lib.addresses import IPAddr

import nat_config as cfg
from port_pool import PortPool

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17
SUPPORTED_PROTOS = (PROTO_ICMP, PROTO_TCP, PROTO_UDP)

PROTO_NAMES = {PROTO_ICMP: "ICMP", PROTO_TCP: "TCP", PROTO_UDP: "UDP"}


def proto_name(proto):
    return PROTO_NAMES.get(proto, str(proto))


class NatEntry(object):
    __slots__ = ("proto", "private_ip", "private_port", "public_ip", "public_port")

    def __init__(self, proto, private_ip, private_port, public_ip, public_port):
        self.proto = proto
        self.private_ip = private_ip
        self.private_port = private_port
        self.public_ip = public_ip
        self.public_port = public_port

    def __repr__(self):
        return (f"NatEntry({proto_name(self.proto)} {self.private_ip}:{self.private_port}"
                f" <-> {self.public_ip}:{self.public_port})")


class NatTable(object):
    def __init__(self, public_ip=None, port_min=None, port_max=None):
        self.public_ip = public_ip if public_ip is not None else cfg.PUBLIC_IP
        self.pool = PortPool(self.public_port_in_use,
                             port_min if port_min is not None else cfg.NAT_PORT_MIN,
                             port_max if port_max is not None else cfg.NAT_PORT_MAX)
        self._outbound = {}     # (proto, private_ip, private_port) -> NatEntry
        self._inbound = {}      # (proto, public_port)              -> NatEntry

    # ---------------------------------------------------------------- escritura
    def add(self, proto, private_ip, private_port, public_port):
        """Crea la entrada (proto, private_ip:private_port) <-> public_ip:public_port.

        Lanza ValueError, sin modificar la tabla, si los datos no son válidos o si
        el socket privado ya tiene entrada o el puerto público ya está en uso para
        ese protocolo.
        """
        if proto not in SUPPORTED_PROTOS:
            raise ValueError(f"protocolo no soportado: {proto}")
        if not isinstance(private_ip, IPAddr):
            raise ValueError(f"IP privada inválida: {private_ip!r}")
        if not 0 <= private_port <= 65535:
            raise ValueError(f"puerto privado fuera de rango: {private_port}")
        if not 1 <= public_port <= 65535:
            raise ValueError(f"puerto público fuera de rango: {public_port}")

        out_key = (proto, private_ip, private_port)
        in_key = (proto, public_port)
        if out_key in self._outbound:
            raise ValueError(f"{proto_name(proto)} {private_ip}:{private_port} ya tiene una entrada")
        if in_key in self._inbound:
            raise ValueError(f"el puerto público {public_port}/{proto_name(proto)} ya está en uso")

        entry = NatEntry(proto, private_ip, private_port, self.public_ip, public_port)
        self._outbound[out_key] = entry
        self._inbound[in_key] = entry
        return entry

    def get_or_create(self, proto, private_ip, private_port):
        """Devuelve (entrada, creada) para el socket privado.

        Si ya tiene entrada la devuelve tal cual (creada=False). Si no, la crea
        (creada=True) con un puerto público elegido así:
          1. el mismo número que el puerto privado, si está libre y dentro del rango;
          2. si no (otro host ya lo usa, o está fuera del rango), el siguiente libre
             del pool.
        Si el pool está agotado devuelve (None, False) y la tabla no cambia.
        """
        entry = self.lookup_outbound(proto, private_ip, private_port)
        if entry is not None:
            return entry, False

        public_port = self.pool.allocate(proto, preferred=private_port)
        if public_port is None:
            return None, False
        return self.add(proto, private_ip, private_port, public_port), True

    def remove(self, entry):
        """Borra `entry` de ambos índices. Devuelve True si estaba en la tabla.

        Solo borra si la entrada guardada es esa misma: si ya se había liberado y
        el puerto fue reasignado a otra conexión, no toca la nueva.
        """
        in_key = (entry.proto, entry.public_port)
        if self._inbound.get(in_key) is not entry:
            return False
        del self._inbound[in_key]
        del self._outbound[(entry.proto, entry.private_ip, entry.private_port)]
        return True

    def remove_inbound(self, proto, public_port):
        """Borra la entrada que usa `public_port`. Devuelve la entrada, o None si no había."""
        entry = self.lookup_inbound(proto, public_port)
        if entry is not None:
            self.remove(entry)
        return entry

    # ------------------------------------------------------------------ lectura
    def lookup_outbound(self, proto, private_ip, private_port):
        """Entrada del socket privado, o None si todavía no tiene puerto público."""
        return self._outbound.get((proto, private_ip, private_port))

    def lookup_inbound(self, proto, public_port):
        """Entrada que usa ese puerto público, o None."""
        return self._inbound.get((proto, public_port))

    def public_port_in_use(self, proto, public_port):
        return (proto, public_port) in self._inbound

    def __len__(self):
        return len(self._inbound)

    def __contains__(self, entry):
        return self._inbound.get((entry.proto, entry.public_port)) is entry

    def snapshot(self):
        """Entradas ordenadas por (proto, puerto público), para logging."""
        return [e for _, e in sorted(self._inbound.items())]
