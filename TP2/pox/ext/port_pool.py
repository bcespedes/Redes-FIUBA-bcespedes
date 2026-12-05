"""Pool de puertos públicos del NAT (rango configurable, por protocolo).

El pool no guarda qué puertos están ocupados: se lo pregunta a quien lo usa
(`is_used`, normalmente NatTable.public_port_in_use). Así hay una única fuente
de verdad y liberar un puerto es simplemente borrar la entrada de la tabla.

`allocate` solo ELIGE un puerto libre: no lo reserva. Quien lo pide debe
registrarlo en la tabla enseguida, antes de pedir otro.

Preferencia: si se indica un puerto preferido (el puerto privado de la conexión)
y está libre dentro del rango, se usa ese. Mantener el mismo número de puerto
a ambos lados hace el NAT más fácil de seguir con tcpdump/wireshark. Si está
ocupado (otro host ya lo usa) o fuera del rango, se recurre al recorrido del pool.

Los puertos del pool se recorren en orden circular, retomando donde terminó la
asignación anterior. Un puerto recién liberado no se reutiliza de inmediato
(hasta dar toda la vuelta al rango), lo que evita que paquetes retrasados de
la conexión vieja le lleguen a la nueva.

No depende de pox.core.
"""

import nat_config as cfg


class PortPool(object):
    def __init__(self, is_used, low=cfg.NAT_PORT_MIN, high=cfg.NAT_PORT_MAX):
        if not 1 <= low <= high <= 65535:
            raise ValueError(f"rango de puertos inválido: {low}-{high}")
        self._is_used = is_used         # callable(proto, port) -> bool
        self.low = low
        self.high = high
        self._cursor = {}               # proto -> próximo puerto a probar

    @property
    def size(self):
        return self.high - self.low + 1

    def in_range(self, port):
        return self.low <= port <= self.high

    def is_free(self, proto, port):
        """True si `port` pertenece al rango del pool y nadie lo usa para `proto`."""
        return self.in_range(port) and not self._is_used(proto, port)

    def allocate(self, proto, preferred=None):
        """Elige un puerto libre para `proto`, o None si el pool está agotado.

        Devuelve `preferred` si es utilizable (ver is_free). Reutilizar el puerto
        preferido no mueve el cursor del recorrido circular.
        """
        if preferred is not None and self.is_free(proto, preferred):
            return preferred

        start = self._cursor.get(proto, self.low) - self.low
        for i in range(self.size):
            offset = (start + i) % self.size
            port = self.low + offset
            if not self._is_used(proto, port):
                self._cursor[proto] = self.low + (offset + 1) % self.size
                return port
        return None
