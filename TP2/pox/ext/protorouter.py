import time

# Import some POX stuff
from pox.core import core                       # Main POX object
import pox.openflow.libopenflow_01 as of        # OpenFlow 1.0 library
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.arp import arp
from pox.lib.recoco import Timer               # Timer del scheduler de POX

import nat_config as cfg                        # Direcciones y parámetros
from arp_table import ArpTable
from pending_queue import PendingQueue
from nat_table import NatTable
from nat_utils import (log, log_color, send_packet, build_router_arp_reply,
                       build_resolution_request, extract_l4, extract_icmp_echo, SIDE_PUBLIC,
                       RED, GREEN, YELLOW, CYAN)
from nat_table import proto_name, PROTO_ICMP, PROTO_TCP, PROTO_UDP
from pox.lib.packet.icmp import TYPE_ECHO_REQUEST, TYPE_ECHO_REPLY
from pox.lib.packet.ipv4 import ipv4


class ProtoRouter(object):
    def __init__(self, connection, clock=time.monotonic):
        self.connection = connection
        self._clock = clock
        self.public_port = cfg.PUBLIC_PORT      # None hasta detectarlo (detect_public_port)
        self.arp_table = ArpTable()
        self.pending = PendingQueue()
        self.nat_table = NatTable()
        self._retry_timer = None
        self._live_flows = {}       # NatEntry -> {(sentido, ip remota, puerto remoto)} de flujos instalados
        self._icmp_last_seen = {}   # NatEntry ICMP -> instante del último echo (no tiene flujos)
        connection.addListeners(self)

        # EtherType -> handler
        self.handlers = {
            ethernet.IP_TYPE: self.handle_ip,
            ethernet.ARP_TYPE: self.handle_arp,
        }

    def start_retry_timer(self):
        """Arranca el timer de mantenimiento: reintenta o descarta las resoluciones ARP
        sin respuesta y libera las traducciones ICMP inactivas.

        Se llama aparte (desde launch) para poder construir el router en los
        tests sin el scheduler de POX.
        """
        self._retry_timer = Timer(cfg.ARP_RETRY_INTERVAL / 2, self._tick, recurring=True)

    def _handle_ConnectionDown(self, event):
        if self._retry_timer is not None:
            self._retry_timer.cancel()
            self._retry_timer = None

    def _tick(self):
        self.check_pending()
        self.expire_icmp()

    def _handle_PacketIn(self, event):
        packet = event.parsed
        if not packet.parsed:
            log.warning("[DROP] PacketIn con trama no reconocida. POX no pudo decodificar el paquete.")
            return

        handler = self.handlers.get(packet.type)
        if handler is None:
            log_color(YELLOW, f"Paquete ignorado: EtherType 0x{packet.type:04x} no soportado.")
            return

        handler(event)

    # ------------------------------------------------------------------ ARP
    def handle_arp(self, event):
        arp_pkt = event.parsed.payload
        in_port = event.port

        if arp_pkt.opcode not in (arp.REQUEST, arp.REPLY):
            log_color(YELLOW, f"ARP con opcode {arp_pkt.opcode} ignorado.")
            return

        op = "REQUEST" if arp_pkt.opcode == arp.REQUEST else "REPLY"
        log_color(
            YELLOW, f"ARP {op}: {arp_pkt.protosrc} ({arp_pkt.hwsrc}) → {arp_pkt.protodst} | "
            f"In Port: {in_port}")

        self.detect_public_port(arp_pkt.protosrc, in_port)
        self.learn_arp(arp_pkt, in_port)
        self.reply_arp(arp_pkt, in_port)

        # Si algún paquete esperaba la MAC de quien acaba de hablar, ya se puede reenviar
        if arp_pkt.protosrc in self.pending and arp_pkt.protosrc in self.arp_table:
            self.drain_pending(arp_pkt.protosrc)

    def detect_public_port(self, src_ip, in_port):
        """Descubre el puerto de la red pública: el primero por el que se ve un origen de esa red.

        La IP propia del router no cuenta (podría venir de cualquier lado) y un puerto
        donde ya se vio un host privado no puede ser el público. Una vez detectado
        no cambia: así un host privado que se hace pasar por público no lo mueve.
        """
        if self.public_port is not None:
            return
        if src_ip in (cfg.PUBLIC_IP, cfg.PRIVATE_IP) or not src_ip.inNetwork(cfg.PUBLIC_SUBNET, cfg.PUBLIC_MASK):
            return
        for ip, _mac, port, _left in self.arp_table.snapshot():
            if port == in_port and ip.inNetwork(cfg.PRIVATE_SUBNET, cfg.PRIVATE_MASK):
                log_color(RED, f"Puerto público no detectado: {src_ip} llegó por el puerto {in_port}, "
                               f"donde ya está {ip} (red privada).")
                return
        self.public_port = in_port
        log_color(GREEN, f"PUERTO PÚBLICO detectado: {in_port} (origen {src_ip} de {cfg.PUBLIC_SUBNET}/{cfg.PUBLIC_MASK})")

    def learn_arp(self, arp_pkt, in_port):
        """Aprende (IP origen -> MAC origen, puerto) del ARP recibido, si es válido."""
        ip = arp_pkt.protosrc
        mac = arp_pkt.hwsrc

        # Nunca aprender las IP propias del router
        if ip in (cfg.PRIVATE_IP, cfg.PUBLIC_IP):
            return False

        en_publica = ip.inNetwork(cfg.PUBLIC_SUBNET, cfg.PUBLIC_MASK)
        en_privada = ip.inNetwork(cfg.PRIVATE_SUBNET, cfg.PRIVATE_MASK)

        if not (en_publica or en_privada):
            log_color(RED, f"ARP ignorado: {ip} no pertenece a ninguna de las redes del router.")
            return False

        # Coherencia IP <-> puerto: las IP públicas solo entran por el puerto público
        if en_publica != (in_port == self.public_port):
            log_color(RED, f"ARP ignorado: {ip} llegó por el puerto {in_port}, que no corresponde a su red.")
            return False

        if self.arp_table.learn(ip, mac, in_port):
            log_color(GREEN, f"ARP TABLE: aprendido {ip} → {mac} (puerto {in_port})")
            self.log_arp_table()
            return True
        return False

    def reply_arp(self, arp_pkt, in_port):
        """Responde las ARP requests dirigidas a una IP del router."""
        if arp_pkt.opcode != arp.REQUEST:
            return

        reply, motivo = build_router_arp_reply(arp_pkt, in_port, self.public_port)
        if reply is None:
            log_color(YELLOW, f"ARP request sin respuesta: {motivo}")
            return

        log_color(CYAN, f"ARP REPLY: {arp_pkt.protodst} está en {reply.src} → {arp_pkt.protosrc} | Out Port: {in_port}")
        send_packet(self.connection, reply, in_port)

    def private_ports(self):
        """Puertos del switch de la red privada: todos los físicos menos el público
        (si todavía no se detectó, todos)."""
        return [p.port_no for p in self.connection.features.ports
                if p.port_no < of.OFPP_MAX and p.port_no != self.public_port]

    def all_ports(self):
        return [p.port_no for p in self.connection.features.ports if p.port_no < of.OFPP_MAX]

    def send_arp_request(self, target_ip):
        """Pregunta por la MAC de `target_ip` desde la interfaz del router que corresponde.

        Devuelve True si se envió la request.
        """
        request, info = build_resolution_request(target_ip)
        if request is None:
            log_color(YELLOW, f"ARP request no generada: {info}")
            return False

        if info == SIDE_PUBLIC:
            # Sin puerto público detectado se pregunta por todos: la respuesta lo revela
            out_ports = [self.public_port] if self.public_port is not None else self.all_ports()
        else:
            out_ports = self.private_ports()
        if not out_ports:
            log_color(RED, f"ARP request no generada: el switch no tiene puertos para llegar a {target_ip}")
            return False

        arp_pkt = request.payload
        log_color(CYAN, f"ARP REQUEST generada: ¿quién tiene {target_ip}? dice {arp_pkt.protosrc} ({arp_pkt.hwsrc}) | Out Ports: {out_ports}")
        send_packet(self.connection, request, out_ports)
        return True

    def enqueue_pending(self, packet, target_ip, in_port):
        """Guarda `packet` hasta conocer la MAC de `target_ip` y la pregunta por ARP.

        Solo el primer paquete de cada IP dispara la ARP request; los siguientes
        esperan la misma respuesta. Si no se puede resolver la IP, se descarta.
        """
        first = target_ip not in self.pending

        if not self.pending.add(target_ip, packet.pack(), in_port):
            log_color(RED, f"[DROP] cola de pendientes de {target_ip} llena ({self.pending.max_per_ip} paquetes).")
            return False

        log_color(YELLOW, f"PENDIENTE: paquete encolado esperando la MAC de {target_ip} "
                          f"({self.pending.count(target_ip)} en cola)")

        if first:
            self.pending.mark_request(target_ip)
            if not self.send_arp_request(target_ip):
                dropped = self.pending.discard(target_ip)
                log_color(RED, f"[DROP] {dropped} paquete(s) para {target_ip}: no se puede resolver su MAC.")
                return False
        return True

    def drain_pending(self, ip):
        """Reenvía, en orden de llegada, los paquetes que esperaban la MAC de `ip`."""
        packets = self.pending.pop_all(ip)
        log_color(GREEN, f"DRENANDO: {len(packets)} paquete(s) pendientes de {ip}")
        for pending in packets:
            packet = ethernet(raw=pending.data)
            if not packet.parsed:
                log_color(RED, "[DROP] paquete pendiente no decodificable.")
                continue
            self.process_ip(packet, pending.in_port)

    def check_pending(self):
        """Corre periódicamente: reintenta la ARP request de las IP sin respuesta y,
        agotados los intentos, descarta sus paquetes. (No debe devolver False:
        el Timer de POX se cancelaría.)"""
        for ip in self.pending.due(cfg.ARP_RETRY_INTERVAL):
            intentos = self.pending.attempts(ip)
            if intentos >= cfg.ARP_MAX_ATTEMPTS:
                dropped = self.pending.discard(ip)
                log_color(RED, f"[DROP] {dropped} paquete(s) para {ip}: sin ARP reply tras {intentos} intentos.")
                continue

            self.pending.mark_request(ip)
            log_color(YELLOW, f"REINTENTO ARP {intentos + 1}/{cfg.ARP_MAX_ATTEMPTS} para {ip}")
            if not self.send_arp_request(ip):
                dropped = self.pending.discard(ip)
                log_color(RED, f"[DROP] {dropped} paquete(s) para {ip}: no se puede resolver su MAC.")

    def log_arp_table(self):
        entradas = self.arp_table.snapshot()
        log_color(CYAN, f"ARP TABLE ({len(entradas)} entradas):")
        for ip, mac, port, restante in entradas:
            log_color(CYAN, f"    {ip} → {mac} | puerto {port} | expira en {restante:.0f}s")

    # ----------------------------------------------------------------- IPv4
    def handle_ip(self, event):
        self.process_ip(event.parsed, event.port)

    def install_outbound_flow(self, ip_pkt, l4, in_port, dst_mac):
        """Instala el flujo saliente de una conexión TCP/UDP privada -> pública.

        Obtiene (o crea) la traducción del socket privado y deja en el switch un
        flujo por conexión que matchea la 5-tupla original y reescribe MAC origen
        y destino, IP origen pública y puerto origen público. Devuelve la entrada
        NAT, o None si no quedan puertos públicos (el paquete se descarta).
        """
        entry, created = self.nat_table.get_or_create(l4.proto, ip_pkt.srcip, l4.src_port)
        if entry is None:
            log_color(RED, f"[DROP] sin puertos públicos libres para {proto_name(l4.proto)} "
                           f"{ip_pkt.srcip}:{l4.src_port}")
            return None
        if created:
            log_color(CYAN, f"NAT NUEVA: {proto_name(l4.proto)} {entry.private_ip}:{entry.private_port} "
                            f"↔ {entry.public_ip}:{entry.public_port}")

        fm = of.ofp_flow_mod()
        fm.idle_timeout = cfg.FLOW_IDLE_TIMEOUT
        fm.flags |= of.OFPFF_SEND_FLOW_REM      # avisar al expirar: ahí se libera el puerto

        # Filtro (saliente): la conexión tal como la manda el host privado
        fm.match.in_port = in_port
        fm.match.dl_type = 0x800  # IPv4
        fm.match.nw_proto = l4.proto
        fm.match.nw_src = ip_pkt.srcip
        fm.match.tp_src = l4.src_port
        fm.match.nw_dst = ip_pkt.dstip
        fm.match.tp_dst = l4.dst_port

        # Acciones (saliente): MACs, IP y puerto origen públicos, y salir por la red pública
        fm.actions.append(of.ofp_action_dl_addr.set_src(cfg.PUBLIC_MAC))
        fm.actions.append(of.ofp_action_dl_addr.set_dst(dst_mac))
        fm.actions.append(of.ofp_action_nw_addr.set_src(entry.public_ip))
        fm.actions.append(of.ofp_action_tp_port.set_src(entry.public_port))
        fm.actions.append(of.ofp_action_output(port=self.public_port))
        self.connection.send(fm)
        self._live_flows.setdefault(entry, set()).add(("out", ip_pkt.dstip, l4.dst_port))

        log_color(GREEN, f"FLUJO SALIENTE: {proto_name(l4.proto)} {ip_pkt.srcip}:{l4.src_port} → "
                         f"{ip_pkt.dstip}:{l4.dst_port} | reescribe origen a {entry.public_ip}:{entry.public_port} | "
                         f"MAC: {cfg.PUBLIC_MAC} → {dst_mac} | Out Port: {self.public_port}")
        return entry

    def forward_first_packet(self, packet, entry, dst_mac):
        """Reenvía el paquete que disparó la conexión (SYN, primer datagrama UDP), ya traducido.

        El flow_mod solo aplica a lo que llega después: este paquete ya está en el
        controlador y, sin esto, se perdería (el cliente tendría que retransmitirlo).
        Se aplican las mismas reescrituras que el flujo saliente (MAC origen/destino,
        IP y puerto origen públicos); POX recalcula los checksums al empaquetar.
        """
        ip_pkt = packet.payload
        segment = ip_pkt.payload
        packet.src = cfg.PUBLIC_MAC
        packet.dst = dst_mac
        ip_pkt.srcip = entry.public_ip
        segment.srcport = entry.public_port
        log_color(GREEN, f"PRIMER PAQUETE: {proto_name(entry.proto)} {entry.private_ip}:{entry.private_port} → "
                         f"{ip_pkt.dstip}:{segment.dstport} reenviado como {entry.public_ip}:{entry.public_port} | "
                         f"Out Port: {self.public_port}")
        send_packet(self.connection, packet, self.public_port)

    def install_inbound_flow(self, entry, remote_ip, remote_port, private_port_no, private_mac):
        """Instala el flujo entrante: la respuesta del servidor público -> host privado.

        Matchea lo que llega por el puerto público ya con la IP/puerto públicos del NAT
        como destino (y el servidor remoto como origen), y deshace la traducción:
        MAC origen = la del router hacia la red privada, MAC destino = la del host
        privado, IP y puerto destino privados. Sale por el puerto del switch por
        el que entró el tráfico saliente (`private_port_no`).
        """
        fm = of.ofp_flow_mod()
        fm.idle_timeout = cfg.FLOW_IDLE_TIMEOUT
        fm.flags |= of.OFPFF_SEND_FLOW_REM

        # Filtro (entrante): la respuesta tal como llega desde la red pública
        fm.match.in_port = self.public_port
        fm.match.dl_type = 0x800  # IPv4
        fm.match.nw_proto = entry.proto
        fm.match.nw_src = remote_ip
        fm.match.tp_src = remote_port
        fm.match.nw_dst = entry.public_ip
        fm.match.tp_dst = entry.public_port

        # Acciones (entrante): MACs, IP y puerto destino privados, y salir hacia el host
        fm.actions.append(of.ofp_action_dl_addr.set_src(cfg.PRIVATE_MAC))
        fm.actions.append(of.ofp_action_dl_addr.set_dst(private_mac))
        fm.actions.append(of.ofp_action_nw_addr.set_dst(entry.private_ip))
        fm.actions.append(of.ofp_action_tp_port.set_dst(entry.private_port))
        fm.actions.append(of.ofp_action_output(port=private_port_no))
        self.connection.send(fm)
        self._live_flows.setdefault(entry, set()).add(("in", remote_ip, remote_port))

        log_color(RED, f"FLUJO ENTRANTE: {proto_name(entry.proto)} {remote_ip}:{remote_port} → "
                       f"{entry.public_ip}:{entry.public_port} | reescribe destino a "
                       f"{entry.private_ip}:{entry.private_port} | "
                       f"MAC: {cfg.PRIVATE_MAC} → {private_mac} | Out Port: {private_port_no}")

    # --------------------------------------------------- liberación de traducciones
    def release_entry(self, entry, motivo):
        """Borra la traducción de la tabla NAT: su puerto público vuelve a estar libre."""
        self._live_flows.pop(entry, None)
        self._icmp_last_seen.pop(entry, None)
        if self.nat_table.remove(entry):
            log_color(CYAN, f"NAT LIBERADA ({motivo}): {proto_name(entry.proto)} "
                            f"{entry.private_ip}:{entry.private_port} ↔ {entry.public_ip}:{entry.public_port} "
                            f"| quedan {len(self.nat_table)} entradas")

    def _handle_FlowRemoved(self, event):
        """Un flujo expiró en el switch. La traducción se libera cuando expiraron
        todos los flujos de la conexión: mientras quede uno (por ejemplo el entrante
        de un servidor que sigue enviando), el puerto público no se puede reasignar."""
        ofp = event.ofp
        m = ofp.match
        if m.dl_type != 0x800 or m.nw_proto not in (PROTO_TCP, PROTO_UDP):
            return

        if m.in_port == self.public_port:
            entry = self.nat_table.lookup_inbound(m.nw_proto, m.tp_dst)
            key = ("in", m.nw_src, m.tp_src)
        else:
            entry = self.nat_table.lookup_outbound(m.nw_proto, m.nw_src, m.tp_src)
            key = ("out", m.nw_dst, m.tp_dst)

        live = self._live_flows.get(entry) if entry is not None else None
        if live is None or key not in live:
            log_color(YELLOW, f"FLUJO EXPIRADO sin traducción asociada: {m.nw_src}:{m.tp_src} → {m.nw_dst}:{m.tp_dst}")
            return

        live.discard(key)
        sentido = "saliente" if key[0] == "out" else "entrante"
        log_color(YELLOW, f"FLUJO EXPIRADO ({sentido}): {proto_name(entry.proto)} "
                          f"{entry.private_ip}:{entry.private_port} ↔ {entry.public_ip}:{entry.public_port} "
                          f"| flujos activos de la conexión: {len(live)}")
        if not live:
            self.release_entry(entry, "expiraron todos sus flujos")

    def expire_icmp(self):
        """Libera las traducciones ICMP sin echos hace NAT_ICMP_TIMEOUT segundos
        (no tienen flujos, así que no hay FlowRemoved que las libere)."""
        now = self._clock()
        for entry, last in list(self._icmp_last_seen.items()):
            if now - last >= cfg.NAT_ICMP_TIMEOUT:
                self.release_entry(entry, f"{cfg.NAT_ICMP_TIMEOUT}s sin echos")

    def forward_icmp_outbound(self, packet, in_port, dst_mac):
        """Traduce y reenvía un ICMP echo request privado -> público.

        No instala flujos: el echo se identifica por su `id`, que hace de puerto
        en la NatTable. Cada request llega al controlador, que reescribe MAC
        origen/destino, IP origen pública e id público, y lo saca por el puerto
        público. Devuelve la entrada NAT, o None si se descartó.
        """
        ip_pkt = packet.payload
        msg = ip_pkt.payload
        ident = msg.payload.id

        entry, created = self.nat_table.get_or_create(PROTO_ICMP, ip_pkt.srcip, ident)
        if entry is None:
            log_color(RED, f"[DROP] sin ids públicos libres para ICMP {ip_pkt.srcip} id={ident}")
            return None
        if created:
            log_color(CYAN, f"NAT NUEVA: ICMP {entry.private_ip} id={entry.private_port} "
                            f"↔ {entry.public_ip} id={entry.public_port}")

        # La respuesta no tiene flujo: hay que recordar dónde está el host privado
        # (se refresca con cada request, así no expira mientras haya pings).
        self.arp_table.learn(ip_pkt.srcip, packet.src, in_port)
        self._icmp_last_seen[entry] = self._clock()

        packet.src = cfg.PUBLIC_MAC
        packet.dst = dst_mac
        ip_pkt.srcip = entry.public_ip
        msg.payload.id = entry.public_port
        log_color(CYAN, f"ICMP SALIENTE: echo request {entry.private_ip} id={entry.private_port} → "
                        f"{ip_pkt.dstip} | origen {entry.public_ip} id={entry.public_port} | "
                        f"MAC: {cfg.PUBLIC_MAC} → {dst_mac} | Out Port: {self.public_port}")
        send_packet(self.connection, packet, self.public_port)
        return entry

    def forward_icmp_inbound(self, packet):
        """Traduce y reenvía un ICMP echo reply público -> privado, buscando por su id."""
        ip_pkt = packet.payload
        echo_info, motivo = extract_icmp_echo(ip_pkt)
        if echo_info is None or echo_info.type != TYPE_ECHO_REPLY:
            log_color(YELLOW, f"ICMP: {motivo or 'solo se traducen echo replies'}")
            log_color(RED, f"[DROP] {ip_pkt.srcip} → {ip_pkt.dstip}: no se puede traducir.")
            return None

        entry = self.nat_table.lookup_inbound(PROTO_ICMP, echo_info.ident)
        if entry is None:
            log_color(RED, f"[DROP] echo reply de {ip_pkt.srcip} con id={echo_info.ident}: sin traducción.")
            return None

        host_mac = self.arp_table.get_mac(entry.private_ip)
        host_port = self.arp_table.get_port(entry.private_ip)
        if host_mac is None or host_port is None:
            log_color(RED, f"[DROP] echo reply para {entry.private_ip}: no se conoce su MAC/puerto.")
            return None

        self._icmp_last_seen[entry] = self._clock()
        packet.src = cfg.PRIVATE_MAC
        packet.dst = host_mac
        ip_pkt.dstip = entry.private_ip
        ip_pkt.payload.payload.id = entry.private_port
        log_color(RED, f"ICMP ENTRANTE: echo reply {ip_pkt.srcip} id={entry.public_port} → "
                       f"{entry.private_ip} id={entry.private_port} | "
                       f"MAC: {cfg.PRIVATE_MAC} → {host_mac} | Out Port: {host_port}")
        send_packet(self.connection, packet, host_port)
        return entry

    def process_ip(self, packet, in_port):
        """Procesa un paquete IPv4 (recién llegado o sacado de la cola de pendientes)."""
        ip_pkt = packet.payload

        log_color(
            YELLOW, f"RECIBIDO: {ip_pkt.srcip} → {ip_pkt.dstip} | "
            f"MAC: {packet.src} → {packet.dst} | In Port: {in_port}")

        self.detect_public_port(ip_pkt.srcip, in_port)

        if in_port == self.public_port:
            self.process_from_public(packet)
        elif ip_pkt.srcip.inNetwork(cfg.PRIVATE_SUBNET, cfg.PRIVATE_MASK):
            self.process_from_private(packet, in_port)
        else:
            log_color(RED, f"NO MATCH: {ip_pkt.srcip} no pertenece a {cfg.PRIVATE_SUBNET}/{cfg.PRIVATE_MASK}")

    # ----------------------------------------------------- tráfico de la red privada
    def process_from_private(self, packet, in_port):
        ip_pkt = packet.payload

        log_color(GREEN, f"MATCH: {ip_pkt.srcip} pertenece a la red privada {cfg.PRIVATE_SUBNET}/{cfg.PRIVATE_MASK}")

        # Dónde está el host (lo usa el camino de vuelta de lo que no tiene flujo)
        self.arp_table.learn(ip_pkt.srcip, packet.src, in_port)

        # Dirigido al router mismo: no se traduce ni se reenvía
        if ip_pkt.dstip in (cfg.PRIVATE_IP, cfg.PUBLIC_IP):
            self.answer_router_echo(packet, in_port)
            return

        # Privado -> privado: se rutea sin NAT (si no, saldría traducido a la red pública)
        if ip_pkt.dstip.inNetwork(cfg.PRIVATE_SUBNET, cfg.PRIVATE_MASK):
            self.forward_private(packet, in_port)
            return

        # Conexión L4 del paquete
        l4, motivo = extract_l4(ip_pkt)
        if l4 is not None:
            log_color(CYAN, f"L4: {proto_name(l4.proto)} {ip_pkt.srcip}:{l4.src_port} → "
                            f"{ip_pkt.dstip}:{l4.dst_port}")
        elif ip_pkt.protocol == ipv4.ICMP_PROTOCOL:
            # ICMP: solo se traduce el echo request (el id del echo hace de puerto)
            echo_info, motivo = extract_icmp_echo(ip_pkt)
            if echo_info is None or echo_info.type != TYPE_ECHO_REQUEST:
                log_color(YELLOW, f"ICMP: {motivo or 'solo se traducen echo requests'}")
                log_color(RED, f"[DROP] {ip_pkt.srcip} → {ip_pkt.dstip}: no se puede traducir.")
                return
        else:
            # Sin puertos no hay conexión que traducir y reenviarlo con IP privada
            # lo filtraría a la red pública.
            log_color(YELLOW, f"L4: {motivo}")
            log_color(RED, f"[DROP] {ip_pkt.srcip} → {ip_pkt.dstip}: no se puede traducir.")
            return

        # Sin MAC del destino no se puede reenviar: el paquete espera en la cola
        # y se dispara la resolución ARP. Se drena al llegar el reply (drain_pending).
        if ip_pkt.dstip not in self.arp_table:
            self.enqueue_pending(packet, ip_pkt.dstip, in_port)
            return

        dst_mac = self.arp_table.get_mac(ip_pkt.dstip)

        # TCP/UDP: NAT por puertos. Los flujos van primero (así la respuesta ya encuentra
        # el entrante) y el primer paquete, que ya está en el controlador, se reenvía
        # con un packet_out.
        if l4 is not None:
            entry = self.install_outbound_flow(ip_pkt, l4, in_port, dst_mac)
            if entry is not None:
                self.install_inbound_flow(entry, ip_pkt.dstip, l4.dst_port, in_port, packet.src)
                self.forward_first_packet(packet, entry, dst_mac)
            return

        # ICMP echo: lo traduce el controlador paquete a paquete (sin flujos)
        self.forward_icmp_outbound(packet, in_port, dst_mac)

    def forward_private(self, packet, in_port):
        """Rutea un paquete privado -> privado sin NAT: reescribe las MAC y lo saca por el
        puerto del destino, con un flujo para que el resto no pase por el controlador."""
        ip_pkt = packet.payload

        if ip_pkt.dstip == ip_pkt.srcip:
            log_color(RED, f"[DROP] {ip_pkt.srcip} → {ip_pkt.dstip}: origen y destino iguales.")
            return

        if ip_pkt.dstip not in self.arp_table:
            self.enqueue_pending(packet, ip_pkt.dstip, in_port)
            return

        dst_mac = self.arp_table.get_mac(ip_pkt.dstip)
        out_port = self.arp_table.get_port(ip_pkt.dstip)
        if out_port == in_port:
            log_color(RED, f"[DROP] {ip_pkt.srcip} → {ip_pkt.dstip}: el destino está en el mismo puerto ({in_port}).")
            return

        fm = of.ofp_flow_mod()
        fm.idle_timeout = cfg.FLOW_IDLE_TIMEOUT
        fm.match.in_port = in_port
        fm.match.dl_type = 0x800  # IPv4
        fm.match.nw_src = ip_pkt.srcip
        fm.match.nw_dst = ip_pkt.dstip
        fm.actions.append(of.ofp_action_dl_addr.set_src(cfg.PRIVATE_MAC))
        fm.actions.append(of.ofp_action_dl_addr.set_dst(dst_mac))
        fm.actions.append(of.ofp_action_output(port=out_port))
        self.connection.send(fm)

        log_color(GREEN, f"FLUJO PRIVADO: {ip_pkt.srcip} → {ip_pkt.dstip} sin NAT | "
                         f"MAC: {cfg.PRIVATE_MAC} → {dst_mac} | Out Port: {out_port}")

        packet.src = cfg.PRIVATE_MAC
        packet.dst = dst_mac
        send_packet(self.connection, packet, out_port)

    def answer_router_echo(self, packet, in_port):
        """El router responde los ICMP echo request dirigidos a sus IP (cualquiera de las
        dos interfaces, desde cualquiera de las dos redes). Lo demás dirigido al router se descarta."""
        ip_pkt = packet.payload
        echo_info, motivo = extract_icmp_echo(ip_pkt)
        if echo_info is None or echo_info.type != TYPE_ECHO_REQUEST:
            log_color(RED, f"[DROP] {ip_pkt.srcip} → {ip_pkt.dstip}: tráfico dirigido al router "
                           f"({motivo or 'solo se responden echo requests'}).")
            return

        iface_mac = cfg.PUBLIC_MAC if in_port == self.public_port else cfg.PRIVATE_MAC
        packet.dst = packet.src
        packet.src = iface_mac
        ip_pkt.srcip, ip_pkt.dstip = ip_pkt.dstip, ip_pkt.srcip
        ip_pkt.ttl = 64
        ip_pkt.payload.type = TYPE_ECHO_REPLY
        log_color(CYAN, f"ICMP ROUTER: echo reply {ip_pkt.srcip} → {ip_pkt.dstip} | "
                        f"MAC: {packet.src} → {packet.dst} | Out Port: {in_port}")
        send_packet(self.connection, packet, in_port)

    # ------------------------------------------------------ tráfico de la red pública
    def process_from_public(self, packet):
        ip_pkt = packet.payload

        if ip_pkt.srcip.inNetwork(cfg.PRIVATE_SUBNET, cfg.PRIVATE_MASK):
            log_color(RED, f"[DROP] {ip_pkt.srcip} → {ip_pkt.dstip}: origen de la red privada "
                           f"llegando por el puerto público.")
            return

        if ip_pkt.dstip != cfg.PUBLIC_IP:
            log_color(RED, f"[DROP] {ip_pkt.srcip} → {ip_pkt.dstip}: el destino no es la IP pública del router.")
            return

        if ip_pkt.protocol == ipv4.ICMP_PROTOCOL:
            echo_info, _ = extract_icmp_echo(ip_pkt)
            if echo_info is not None and echo_info.type == TYPE_ECHO_REQUEST:
                self.answer_router_echo(packet, self.public_port)    # ping al router
            else:
                self.forward_icmp_inbound(packet)                   # respuesta a un ping privado
            return

        l4, motivo = extract_l4(ip_pkt)
        if l4 is None:
            log_color(RED, f"[DROP] {ip_pkt.srcip} → {ip_pkt.dstip}: {motivo}.")
            return
        self.forward_public_l4(packet, l4)

    def forward_public_l4(self, packet, l4):
        """TCP/UDP entrante que llegó al controlador: o no tiene traducción (se descarta) o
        es una respuesta cuyo flujo entrante ya expiró mientras el saliente seguía vivo
        (típico de UDP en un solo sentido): se reinstala el flujo y se reenvía traducida."""
        ip_pkt = packet.payload
        segment = ip_pkt.payload

        entry = self.nat_table.lookup_inbound(l4.proto, l4.dst_port)
        if entry is None:
            log_color(RED, f"[DROP] {proto_name(l4.proto)} {ip_pkt.srcip}:{l4.src_port} → "
                           f"{ip_pkt.dstip}:{l4.dst_port}: sin traducción.")
            return

        # Solo se acepta de un servidor al que el host ya le habló (con flujo saliente vivo)
        if ("out", ip_pkt.srcip, l4.src_port) not in self._live_flows.get(entry, ()):
            log_color(RED, f"[DROP] {proto_name(l4.proto)} {ip_pkt.srcip}:{l4.src_port} → "
                           f"{ip_pkt.dstip}:{l4.dst_port}: {entry.private_ip} no inició conexión con ese origen.")
            return

        host_mac = self.arp_table.get_mac(entry.private_ip)
        host_port = self.arp_table.get_port(entry.private_ip)
        if host_mac is None or host_port is None:
            log_color(RED, f"[DROP] respuesta para {entry.private_ip}: no se conoce su MAC/puerto.")
            return

        self.install_inbound_flow(entry, ip_pkt.srcip, l4.src_port, host_port, host_mac)
        packet.src = cfg.PRIVATE_MAC
        packet.dst = host_mac
        ip_pkt.dstip = entry.private_ip
        segment.dstport = entry.private_port
        log_color(RED, f"ENTRANTE POR CONTROLADOR: {proto_name(l4.proto)} {ip_pkt.srcip}:{l4.src_port} → "
                       f"{entry.private_ip}:{entry.private_port} | Out Port: {host_port}")
        send_packet(self.connection, packet, host_port)


def launch(**opts):
    """Opciones por línea de comandos (todas opcionales), ver nat_config.configure:
        ./pox.py protorouter --public_ip=200.0.0.254 --public_net=200.0.0.0/24 \\
                             --private_ip=192.168.1.254 --private_net=192.168.1.0/24 \\
                             --public_mac=00:00:00:aa:aa:aa --private_mac=00:00:00:bb:bb:bb \\
                             --public_port=auto
    """
    try:
        cambios = cfg.configure(**opts)
    except ValueError as e:
        log.error(f"Configuración inválida: {e}")
        raise SystemExit(2)
    if cambios:
        log_color(CYAN, "CONFIGURACIÓN por línea de comandos: " + ", ".join(f"{k}={v}" for k, v in cambios.items()))
    log_color(CYAN, "CONFIGURACIÓN vigente: " + cfg.describe())

    def start_switch(event):
        log_color(YELLOW, f"Iniciando ProtoRouter para Switch {event.connection.dpid}")
        ProtoRouter(event.connection).start_retry_timer()

    core.openflow.addListenerByName("ConnectionUp", start_switch)
