"""Cola de paquetes pendientes de resolución ARP: ip destino -> [paquetes].

Cuando el router necesita reenviar un paquete pero todavía no conoce la MAC
del destino, lo guarda acá mientras se resuelve por ARP. Un solo ARP request
por IP, sin importar cuántos paquetes esperen.

Además lleva la cuenta de los intentos de resolución de cada IP (cuántas ARP
requests se mandaron y cuándo fue la última), para que el controlador pueda
reintentar y rendirse. Quién manda las requests es el controlador, no la cola.

No depende de pox.core. El reloj es inyectable para poder testear sin esperar.
"""

import time

import nat_config as cfg


class PendingPacket(object):
    __slots__ = ("data", "in_port", "queued_at")

    def __init__(self, data, in_port, queued_at):
        self.data = data            # trama ethernet original, ya empaquetada (bytes)
        self.in_port = in_port      # puerto del switch por donde entró
        self.queued_at = queued_at

    def __repr__(self):
        return f"PendingPacket(in_port={self.in_port}, {len(self.data)} bytes)"


class PendingQueue(object):
    def __init__(self, max_per_ip=cfg.PENDING_MAX_PER_IP, clock=time.monotonic):
        self.max_per_ip = max_per_ip
        self._clock = clock
        self._queues = {}           # IPAddr -> [PendingPacket] (orden de llegada)
        self._attempts = {}         # IPAddr -> [cantidad de requests, instante de la última]

    # ---------------------------------------------------------------- escritura
    def add(self, ip, data, in_port):
        """Encola un paquete esperando la MAC de `ip`.

        Devuelve True si se encoló, False si la cola de esa IP está llena
        (el paquete se descarta).
        """
        queue = self._queues.setdefault(ip, [])
        if len(queue) >= self.max_per_ip:
            return False
        queue.append(PendingPacket(data, in_port, self._clock()))
        return True

    def mark_request(self, ip):
        """Registra que se mandó una ARP request por `ip`. Devuelve el nº de intentos."""
        entry = self._attempts.setdefault(ip, [0, 0.0])
        entry[0] += 1
        entry[1] = self._clock()
        return entry[0]

    def pop_all(self, ip):
        """Saca y devuelve todos los paquetes de `ip` en orden de llegada.

        También borra la cuenta de intentos: si vuelve a hacer falta resolver
        esa IP, se empieza de cero.
        """
        self._attempts.pop(ip, None)
        return self._queues.pop(ip, [])

    def discard(self, ip):
        """Descarta los paquetes de `ip`. Devuelve cuántos había."""
        return len(self.pop_all(ip))

    # ------------------------------------------------------------------ lectura
    def count(self, ip):
        return len(self._queues.get(ip, ()))

    def attempts(self, ip):
        """ARP requests enviadas hasta ahora por `ip` (0 si nunca se mandó ninguna)."""
        return self._attempts.get(ip, (0, 0.0))[0]

    def due(self, interval):
        """IPs en espera cuya última ARP request fue hace `interval` segundos o más."""
        now = self._clock()
        return [ip for ip in self.waiting_ips()
                if ip in self._attempts and now - self._attempts[ip][1] >= interval]

    def waiting_ips(self):
        """IPs con paquetes esperando, para logging."""
        return sorted(self._queues, key=str)

    def __contains__(self, ip):
        return ip in self._queues

    def __len__(self):
        return sum(len(q) for q in self._queues.values())
