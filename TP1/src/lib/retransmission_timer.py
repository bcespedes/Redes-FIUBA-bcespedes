import time
from queue import Empty

from .dto import REJECT_SYN

TOTAL_ATTEMPTS_SYNC = 5
TOTAL_ATTEMPTS_SEND = 25
TOTAL_ATTEMPTS_LAST_ACK = 7

INITIAL_TIMEOUT = 0.5
ALPHA = 0.125
BETA = 0.25


class RetransmissionTimer:

    '''
    Sends a DTO and retransmits it until a valid response arrives or
    all attempts are exhausted.

    RTO is updated after each unretransmitted exchange using the
    Jacobson/Karels algorithm (EWMA of RTT + 4× variance).
    '''

    def __init__(
            self,
            queue_data,
            protocol_socket,
            addr,
            verbose: bool = False,
            quiet: bool = False):
        self.queue_data = queue_data
        self.protocol_socket = protocol_socket
        self.addr = addr
        self.verbose = verbose
        self.quiet = quiet

        self.is_running: bool = False
        self.attempts_timer: int = 0
        self.retransmitted: bool = False

        self.rto: float = INITIAL_TIMEOUT
        self.timeout_history: float = INITIAL_TIMEOUT
        self.detour_history: float = 0.0
        self.time_send: float = 0.0
        self.deadline: float = 0.0

    def SYNC(self, dto):

        '''
        Send a SYN packet and wait for a SYN-ACK or REJECT_SYN.
        Returns the response DTO on success, or False if all attempts fail.
        '''

        self._start(TOTAL_ATTEMPTS_SYNC)
        self.protocol_socket.send_dto(dto, self.addr)

        response = self._loop(dto, self._sync_callback)
        if response is None:
            self.stop()
            return False

        self.timeout_history = time.time() - self.time_send
        return response

    def timer_send_stop_and_wait(self, dto, validate_packet, args):

        '''
        Send a data/ACK packet and wait for the expected response.
        Updates RTO via EWMA if the packet was not retransmitted.
        Returns the response DTO, or None if all attempts fail.
        '''

        self._start(TOTAL_ATTEMPTS_SEND)
        self.retransmitted = False
        self.protocol_socket.send_dto(dto, self.addr)

        response = self._loop(dto, self._data_callback, validate_packet, args)
        if response is None:
            self.stop()
            return None

        if not self.retransmitted:
            self._update_rto(time.time() - self.time_send)

        return response

    def send_last_ack(self, dto, validate_ack, args):

        '''
        Send the final ACK and wait to confirm the peer received it.
        Returns the response DTO, or None if all attempts fail.
        '''

        self._start(TOTAL_ATTEMPTS_LAST_ACK)
        self.protocol_socket.send_dto(dto, self.addr)

        response = self._loop(dto, self._data_callback, validate_ack, args)
        if response is None:
            self.stop()

        return response

    def stop(self) -> None:

        '''
        Halt the retransmission loop.
        '''

        self.is_running = False

    def _loop(self, dto, callback, validate_packet=None, args=None):

        '''
        Drive the send-wait-retransmit cycle until a valid response arrives
        or the attempt budget runs out.
        '''

        while self.is_running and self.attempts_timer > 0:
            try:
                response = callback(dto, validate_packet, args)
                if response is not None:
                    return response
            except OSError as e:
                self._handle_socket_error(e)
                break

        return None

    def _sync_callback(self, dto, _validate, _args):

        '''
        Wait for a SYN-ACK; retransmit on timeout with exponential backoff.
        '''

        remaining = self.deadline - time.time()
        if remaining <= 0:
            return self._on_sync_timeout(dto)

        try:
            packet = self.queue_data.get(timeout=remaining)
            return (
                packet
                if self._is_valid_sync_response(packet, dto)
                else None
            )
        except Empty:
            return self._on_sync_timeout(dto)

    def _data_callback(self, dto, validate_packet, args):

        '''
        Wait for a validated data response; retransmit on timeout.
        '''

        remaining = self.deadline - time.time()
        if remaining <= 0:
            return self._on_data_timeout(dto)

        try:
            packet = self.queue_data.get(timeout=remaining)
            if packet is None:
                self.is_running = False
                return None
            return packet if validate_packet(packet, dto, args) else None
        except Empty:
            return self._on_data_timeout(dto)

    def _on_sync_timeout(self, dto) -> None:

        '''
        Retransmit a SYN and double the timeout (exponential backoff).
        '''

        self.protocol_socket.send_dto(dto, self.addr)
        self.timeout_history *= 2
        self.deadline = time.time() + self.timeout_history
        self.attempts_timer -= 1
        self._log(
            f"SYN timeout — retransmitting. "
            f"New timeout: {self.timeout_history:.2f}s, "
            f"attempts left: {self.attempts_timer}"
        )

    def _on_data_timeout(self, dto) -> None:

        '''
        Retransmit a data packet and apply exponential backoff to RTO.
        '''

        self.retransmitted = True
        self.rto *= 2
        self.protocol_socket.send_dto(dto, self.addr)
        self.deadline = time.time() + self.rto
        self.attempts_timer -= 1
        self._log(
            f"Data timeout — retransmitting seq {dto.seq}. "
            f"Attempts left: {self.attempts_timer}"
        )

    def _update_rto(self, rtt: float) -> None:

        '''
        Recalculate RTO using the Jacobson/Karels EWMA algorithm:
          SRTT  = (1 - α) × SRTT  + α × RTT
          RTTVAR = (1 - β) × RTTVAR + β × |SRTT - RTT|
          RTO   = SRTT + 4 × RTTVAR
        '''

        self.timeout_history = (1 - ALPHA) * self.timeout_history + ALPHA * rtt
        self.detour_history = (
            (1 - BETA) * self.detour_history
            + BETA * abs(self.timeout_history - rtt)
        )
        self.rto = self.timeout_history + 4 * self.detour_history

    def _start(self, attempts: int) -> None:

        '''
        Reset loop state before a new send operation.
        '''

        self.is_running = True
        self.attempts_timer = attempts
        self.time_send = time.time()
        self.deadline = self.time_send + self.rto

    def _is_valid_sync_response(self, packet, dto) -> bool:

        '''
        Return True if the packet is a valid SYN-ACK or a REJECT_SYN.
        '''

        return (
            (packet.is_ack and packet.seq == dto.seq)
            or packet.seq == REJECT_SYN
        )

    def _handle_socket_error(self, error: OSError) -> None:

        '''
        Log the socket error, distinguishing expected
        shutdown from real failures.
        '''

        if not self.is_running:
            self._log("Socket closed during shutdown — stopping loop.")
        else:
            print(f"[RetransmissionTimer] Unexpected socket error: {error}")

    def _log(self, message: str) -> None:

        '''
        Print only when verbose mode is active.
        '''

        if self.verbose:
            print(f"[RetransmissionTimer] {message}")
