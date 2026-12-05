import os
from threading import Thread
from queue import Queue

from .dto import Action, create_ack_dto, REJECT_SYN
from .receiver import Receiver
from .sender import Sender
from .retransmission_timer import RetransmissionTimer
from .helper import validate_ack

_SENTINEL = None


class ClientHandler:

    def __init__(
            self,
            protocol_socket,
            addr,
            filename,
            storage,
            action,
            protocol,
            verbose: bool = False,
            quiet: bool = False
    ):

        self.protocol_socket = protocol_socket
        self.addr = addr
        self.filename = filename
        self.storage = storage
        self.action = action
        self.protocol = protocol
        self.verbose = verbose
        self.quiet = quiet

        self.queue_data: Queue = Queue()
        self.is_alive: bool = True
        self.thread: Thread | None = None

    def start(self, action) -> None:

        '''
        Spawn the background thread for this client session.
        '''

        self.thread = Thread(target=self.run, args=(action,))
        self.thread.start()

    def stop(self) -> None:

        '''
        Signal the handler to stop and unblock any queue wait.
        '''

        self.is_alive = False
        self.queue_data.put(_SENTINEL)

    def close(self) -> None:

        '''
        Stop the handler and block until its thread finishes.
        '''

        self.stop()
        if self.thread:
            self.thread.join()

    def is_dead(self) -> bool:

        return not self.is_alive

    def push_data(self, data) -> None:

        '''
        Enqueue incoming data for the retransmission timer to consume.
        '''

        self.queue_data.put(data)

    def run(self, action) -> None:

        '''
        Entry point for the background thread — dispatch to upload or download.
        '''

        retransmission_timer = self._make_timer()

        self._log(
            f"Client handler started for file"
            f" {self.filename} with action {action}"
        )

        if Action.UPLOAD in action:

            Receiver(
                self.addr,
                self.filename,
                self.storage,
                retransmission_timer,
                self.verbose,
                self.quiet
            ).receive_file(self.protocol)

        elif Action.DOWNLOAD in action:

            if self._file_exists_or_reject(retransmission_timer):
                self._run_sender(retransmission_timer)

        else:
            print(f"[ClientHandler] Unsupported action: {action}")

        self.stop()

        self._log(
            f"Client handler stopped for file {self.filename}"
            f" with action {action}"
        )

    def _run_sender(self, retransmission_timer: RetransmissionTimer) -> None:

        '''
        Send the initial ACK handshake, then stream the file to the client.
        '''
        ack = create_ack_dto(0)
        handshake_ok = retransmission_timer.timer_send_stop_and_wait(
            ack,
            validate_ack,
            self.verbose
        )

        if not handshake_ok:
            print("[ClientHandler] Failed to receive ACK for ACK download.")
            self.stop()
            return

        Sender(
            self.addr,
            self.filename,
            self.storage,
            retransmission_timer,
            self.verbose,
            self.quiet
        ).send_file(self.protocol)

    def _make_timer(self) -> RetransmissionTimer:

        '''
        Instantiate the retransmission timer for this session.
        '''
        return RetransmissionTimer(
                self.queue_data,
                self.protocol_socket,
                self.addr,
                self.verbose,
                self.quiet
            )

    def _file_exists_or_reject(
            self,
            retransmission_timer: RetransmissionTimer
            ) -> bool:

        '''
        Return True if the requested file exists;
        otherwise send REJECT_SYN and return False.
        '''

        filepath = os.path.join(self.storage, self.filename)
        if os.path.isfile(filepath):
            return True

        print(
            f"[ClientHandler] "
            f"File {self.filename!r} not found for download."
            )
        retransmission_timer.protocol_socket.send_dto(
            create_ack_dto(REJECT_SYN),
            self.addr
        )

        self._log(
            f"Sent REJECT_SYN to {self.addr}"
            f" for file {self.filename}"
        )

        return False

    def _log(self, message: str) -> None:

        '''
        Print only when verbose mode is active.
        '''

        if self.verbose:
            print(f"[ClientHandler] {message}")
