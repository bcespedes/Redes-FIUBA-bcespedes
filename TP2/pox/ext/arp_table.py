"""Tabla ARP dinámica: ip -> (mac, puerto del switch), con expiración por TTL.

No depende de pox.core. El reloj es inyectable para poder testear la expiración
sin esperar tiempo real.
"""

import time

from pox.lib.addresses import IPAddr

import nat_config as cfg

UNSPECIFIED = IPAddr("0.0.0.0")   # IP origen de los ARP probes: no es un host real


class ArpEntry(object):
    __slots__ = ("mac", "port", "learned_at")

    def __init__(self, mac, port, learned_at):
        self.mac = mac
        self.port = port
        self.learned_at = learned_at

    def __repr__(self):
        return f"ArpEntry(mac={self.mac}, port={self.port})"


class ArpTable(object):
    def __init__(self, ttl=None, clock=time.monotonic):
        self.ttl = ttl if ttl is not None else cfg.ARP_TTL
        self._clock = clock
        self._entries = {}      # IPAddr -> ArpEntry

    # ---------------------------------------------------------------- escritura
    def learn(self, ip, mac, port):
        """Registra (o refresca) que `ip` tiene `mac` y está detrás de `port`.

        Devuelve True si la entrada es nueva o cambió su MAC o su puerto, y
        False si solo se refrescó el tiempo de vida (o se ignoró la IP).
        """
        if ip == UNSPECIFIED:
            return False

        now = self._clock()
        current = self._entries.get(ip)
        changed = current is None or current.mac != mac or current.port != port
        self._entries[ip] = ArpEntry(mac, port, now)
        return changed

    def remove(self, ip):
        """Borra la entrada de `ip`. Devuelve True si existía."""
        return self._entries.pop(ip, None) is not None

    def purge(self):
        """Elimina todas las entradas vencidas. Devuelve la lista de IPs borradas."""
        vencidas = [ip for ip, e in self._entries.items() if self._expired(e)]
        for ip in vencidas:
            del self._entries[ip]
        return vencidas

    # ------------------------------------------------------------------ lectura
    def lookup(self, ip):
        """Devuelve la ArpEntry vigente de `ip`, o None si no existe o venció."""
        entry = self._entries.get(ip)
        if entry is None:
            return None
        if self._expired(entry):
            del self._entries[ip]
            return None
        return entry

    def get_mac(self, ip):
        entry = self.lookup(ip)
        return entry.mac if entry else None

    def get_port(self, ip):
        entry = self.lookup(ip)
        return entry.port if entry else None

    def __contains__(self, ip):
        return self.lookup(ip) is not None

    def __len__(self):
        self.purge()
        return len(self._entries)

    def snapshot(self):
        """Lista de (ip, mac, port, segundos_restantes) vigentes, para logging."""
        self.purge()
        now = self._clock()
        return [(ip, e.mac, e.port, self.ttl - (now - e.learned_at))
                for ip, e in sorted(self._entries.items(), key=lambda kv: str(kv[0]))]

    # ----------------------------------------------------------------- internos
    def _expired(self, entry):
        return (self._clock() - entry.learned_at) >= self.ttl
