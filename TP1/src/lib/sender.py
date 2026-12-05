import time
import os
from queue import Empty

from .dto import create_data_dto, Protocol, SEQ_SYN_ACK
from .helper import validate_ack

CHUNK_SIZE = 960

WINDOW_SIZE = 4
MAX_RETRANSMISSIONS = 10
FIN_ATTEMPTS = 5
FIN_TIMEOUT = 1.0

BASE = "base"
NEXT_SEQ = "next_seq"
SENT_PACKETS = "sent_packets"
TIMER_START = "timer_start"
RETRANSMISSIONS = "retransmissions"
EOF_REACHED = "eof_reached"
PACKET = "packet"
SEND_TIME = "send_time"
QUEUE_YIELD_TIME = 0.005
BACKOFF_FACTOR = 2.0
MAX_RTO = 2.0


class Sender:

    '''
    Reads a file in chunks and delivers it
    reliably using the configured protocol.
    '''

    def __init__(
            self,
            addr,
            filename: str,
            src: str,
            retransmission_timer,
            verbose: bool = False,
            quiet: bool = False
            ):

        self.addr = addr
        self.filename = filename
        self.src = src
        self.retransmission_timer = retransmission_timer
        self.verbose = verbose
        self.quiet = quiet

        self.is_running: bool = True

    def send_file(self, protocol):

        '''
        Dispatch to the appropriate protocol implementation.
        '''

        if protocol == Protocol.STOP_AND_WAIT:
            self._send_stop_and_wait()
        elif protocol == Protocol.GO_BACK_N:
            self._send_go_back_n()
        else:
            print(f"[Sender] Unsupported protocol: {protocol}")

    def stop(self) -> None:

        '''
        Abort the ongoing transfer.
        '''

        self.is_running = False

    def _send_stop_and_wait(self) -> None:

        '''
        Send each chunk and wait for its ACK before reading the next one.
        '''

        filepath = os.path.join(self.src, self.filename)

        with open(filepath, "rb") as file:
            seq = self._send_chunks(file)
            if self.is_running:
                self._send_fin_stop_and_wait(seq)

        self.stop()

    def _send_chunks(self, file) -> int:

        '''
        Send file chunks one at a time, returning the final sequence number.
        '''

        seq = SEQ_SYN_ACK

        while (chunk := file.read(CHUNK_SIZE)) and self.is_running:
            packet = create_data_dto(is_fin=False, seq=seq, data=chunk)
            acked = self.retransmission_timer.timer_send_stop_and_wait(
                packet, validate_ack, self.verbose
            )
            if not acked:
                print(
                    f"[S&W] "
                    f"Failed to receive ACK for seq {seq}, stopping sender."
                )
                self.stop()
                break

            seq += 1

        return seq

    def _send_fin_stop_and_wait(self, seq: int) -> None:

        '''
        Send the FIN packet and confirm the receiver acknowledged it.
        '''

        fin = create_data_dto(is_fin=True, seq=seq, data="")
        acked = self.retransmission_timer.timer_send_stop_and_wait(
            fin, validate_ack, self.verbose
        )
        if acked:
            self._log("File sent successfully.", force=not self.quiet)

    def _send_go_back_n(self) -> None:

        ''''
        Slide a window of up to WINDOW_SIZE unacknowledged
        packets over the file, retransmitting the entire
        window on timeout.
        '''

        filepath = os.path.join(self.src, self.filename)
        with open(filepath, "rb") as file:
            state = self._initial_gbn_state()

            while self.is_running:
                self._fill_window(file, state)
                self._process_ack_queue(state)
                self._handle_timeout(state)

                if self._transfer_complete(state):
                    break

            if self.is_running:
                self._send_fin_go_back_n(state[NEXT_SEQ])

        self.stop()

    def _initial_gbn_state(self) -> dict:

        '''
        Return a fresh GBN state dictionary.
        '''

        return {
            BASE:            SEQ_SYN_ACK,
            NEXT_SEQ:        SEQ_SYN_ACK,
            SENT_PACKETS:    {},
            TIMER_START:     None,
            RETRANSMISSIONS: 0,
            EOF_REACHED:     False,
        }

    def _fill_window(self, file, state: dict) -> None:

        '''
        Read chunks from file and send them until the window is full or EOF.
        '''

        while (
            state[NEXT_SEQ] < state[BASE] + WINDOW_SIZE
            and not state[EOF_REACHED]
            and self.is_running
        ):
            chunk = file.read(CHUNK_SIZE)
            if not chunk:
                state[EOF_REACHED] = True
                break

            seq = state[NEXT_SEQ]
            packet = create_data_dto(is_fin=False, seq=seq, data=chunk)
            self.retransmission_timer.protocol_socket.send_dto(
                packet,
                self.addr
                )

            state[SENT_PACKETS][seq] = {
                PACKET:          packet,
                SEND_TIME:       time.time(),
                RETRANSMISSIONS: False,
            }

            if state[BASE] == seq:
                state[TIMER_START] = time.time()

            state[NEXT_SEQ] += 1
            self._log(f"[GBN] Sent seq {seq}")

    def _process_ack_queue(self, state: dict) -> None:

        '''
        Drain all available ACKs from the queue, advancing the window base.
        '''

        window_full = state[NEXT_SEQ] >= state[BASE] + WINDOW_SIZE
        wait = QUEUE_YIELD_TIME if window_full else 0.0

        try:
            while True:
                packet = (
                    self.retransmission_timer.queue_data.get(timeout=wait)
                    if wait > 0
                    else self.retransmission_timer.queue_data.get_nowait()
                )

                wait = 0.0

                if packet is None:
                    self.stop()
                    break

                if not packet.is_ack:
                    continue

                in_window = state[BASE] <= packet.seq < state[NEXT_SEQ]
                if not in_window:
                    continue

                self._handle_ack(packet, state)

        except Empty:
            pass

    def _handle_ack(self, packet, state: dict) -> None:

        '''
        Advance the window base and update RTO when a valid ACK arrives.
        '''

        acked_seq = packet.seq
        self._log(f"[GBN] ACK received for seq {acked_seq}")

        old_base = state[BASE]

        entry = state[SENT_PACKETS].get(acked_seq)
        if entry and not entry[RETRANSMISSIONS]:
            rtt = time.time() - entry[SEND_TIME]
            self.retransmission_timer._update_rto(rtt)

        state[BASE] = acked_seq + 1
        for seq in list(state[SENT_PACKETS]):
            if seq < state[BASE]:
                del state[SENT_PACKETS][seq]

        state[RETRANSMISSIONS] = 0

        if state[BASE] == state[NEXT_SEQ]:
            state[TIMER_START] = None
        elif state[BASE] != old_base:
            state[TIMER_START] = time.time()

    def _handle_timeout(self, state: dict) -> None:

        '''
        Retransmit the entire window if the oldest
        unACKed packet has timed out.
        '''

        if state[TIMER_START] is None:
            return

        elapsed = time.time() - state[TIMER_START]
        if elapsed <= self.retransmission_timer.rto:
            return

        state[RETRANSMISSIONS] += 1
        self._log(f"[GBN] Timeout at base {state[BASE]}")

        if state[RETRANSMISSIONS] >= MAX_RETRANSMISSIONS:
            print("[GBN] Max retransmissions reached, stopping sender.")
            self.stop()
            return

        self._retransmit_window(state)
        self.retransmission_timer.rto = min(
            self.retransmission_timer.rto * BACKOFF_FACTOR,
            MAX_RTO
            )
        state[TIMER_START] = time.time()

    def _retransmit_window(self, state: dict) -> None:

        '''
        Resend every unACKed packet in the current window.
        '''

        for seq in range(state[BASE], state[NEXT_SEQ]):
            entry = state[SENT_PACKETS].get(seq)
            if entry is None:
                continue

            self.retransmission_timer.protocol_socket.send_dto(
                entry[PACKET],
                self.addr
                )
            entry[SEND_TIME] = time.time()
            entry[RETRANSMISSIONS] = True
            self._log(f"[GBN] Retransmitted seq {seq}")

    def _transfer_complete(self, state: dict) -> bool:

        '''
        Return True when every chunk has been sent and fully acknowledged.
        '''

        return state[EOF_REACHED] and state[BASE] == state[NEXT_SEQ]

    def _send_fin_go_back_n(self, fin_seq: int) -> None:

        '''
        Send FIN and retry until ACKed or the attempt budget runs out.
        '''

        fin = create_data_dto(is_fin=True, seq=fin_seq, data="")

        for attempt in range(FIN_ATTEMPTS, 0, -1):
            self.retransmission_timer.protocol_socket.send_dto(fin, self.addr)
            self._log(
                f"[GBN] Sent FIN seq {fin_seq}, attempts left: {attempt}"
                )

            if self._wait_for_fin_ack(fin_seq):
                self._log("File sent successfully.", force=not self.quiet)
                return

            if attempt > 1:
                self._log(
                    f"[GBN] "
                    f"FIN ACK timeout — retransmitting, "
                    f"attempts left: {attempt - 1}"
                    )

        print(
            "[GBN] "
            "Failed to receive FIN ACK after multiple attempts, "
            "stopping sender."
            )

    def _wait_for_fin_ack(self, fin_seq: int) -> bool:

        '''
        Block for up to FIN_TIMEOUT seconds waiting for the FIN ACK.
        '''

        deadline = time.time() + FIN_TIMEOUT

        while time.time() < deadline:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            try:
                packet = self.retransmission_timer.queue_data.get(
                    timeout=remaining
                    )
                if packet is None:
                    return False
                if packet.is_ack and packet.seq == fin_seq:
                    return True
            except Empty:
                break

        return False

    def _log(self, message: str, *, force: bool = False) -> None:

        '''
        Print when verbose is on, or when force=True.
        '''

        if self.verbose or force:
            print(f"[Sender] {message}")
