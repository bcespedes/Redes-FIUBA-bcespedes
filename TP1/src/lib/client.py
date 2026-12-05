import os
from queue import Queue
from socket import socket, AF_INET, SOCK_DGRAM

from .dto import Action, init_sync_dto, REJECT_SYN
from .sender import Sender
from .receiver import Receiver
from .receiver_data import ReceiverData
from .retransmission_timer import RetransmissionTimer
from .protocol_socket import ProtocolSocket


class Client:

    '''
    UDP client that manages one file transfer session (upload or download).
    '''

    def __init__(
            self,
            host: str,
            port: int,
            src: str,
            filename: str,
            protocol: str,
            verbose: bool = False,
            quiet: bool = False
    ):

        self.addr = (host, port)
        self.src = src
        self.filename = filename
        self.protocol = protocol
        self.verbose = verbose
        self.quiet = quiet

        self.protocol_socket: ProtocolSocket = self._make_protocol_socket()
        self.is_alive: bool = False
        self.receiver_data: ReceiverData | None = None

    def start(self, action: Action) -> None:

        '''
        Run the transfer, handling interrupts and guaranteed cleanup.
        '''

        self.is_alive = True
        try:
            self.run(action)
        except KeyboardInterrupt:
            print("[Client] Client interrupted by user, shutting down.")
            if action == Action.DOWNLOAD:
                self._delete_incomplete_file()
        finally:
            self.stop()

    def stop(self) -> None:

        '''
        Close the socket and shut down the background receiver thread.
        '''

        self.is_alive = False
        self.protocol_socket.close()

        if self.receiver_data is not None:
            self.receiver_data.stop()

    def run(self, action: Action) -> None:

        '''
        Set up shared state, synchronize with the server, then transfer.
        '''

        queue_data = Queue()
        self.receiver_data = ReceiverData(
            self.protocol_socket,
            self.addr,
            self.is_alive,
            queue_data,
            self.verbose,
            self.quiet
        )
        self.receiver_data.start()

        retransmission_timer = RetransmissionTimer(
            queue_data,
            self.protocol_socket,
            self.addr,
            self.verbose,
            self.quiet
        )

        if not self._synchronize(action, retransmission_timer):
            self.stop()
            return

        self._log(
            f"Synchronized with server for file {self.filename}"
            f" and action {action}"
        )
        self._transfer(action, retransmission_timer)

    def _transfer(
            self,
            action: Action,
            retransmission_timer: RetransmissionTimer
            ) -> None:

        '''
        Dispatch to the appropriate Sender or Receiver for the given action.
        '''

        if action == Action.UPLOAD:
            Sender(
                self.addr,
                self.filename,
                self.src,
                retransmission_timer,
                self.verbose,
                self.quiet
            ).send_file(self.protocol)
        elif action == Action.DOWNLOAD:
            Receiver(
                self.addr,
                self.filename,
                self.src,
                retransmission_timer,
                self.verbose,
                self.quiet
            ).receive_file(self.protocol)
        else:
            print(f"[Client] Unsupported action: {action}")

    def _synchronize(
            self,
            action: Action,
            retransmission_timer: RetransmissionTimer
            ) -> bool:

        '''
        Send SYN to server and validate the response.
        Return True if ready to transfer.
        '''

        syn = init_sync_dto(action, self.filename, protocol=self.protocol)
        response = retransmission_timer.SYNC(syn)
        if not response:
            print(
                "[Client] "
                "Failed to synchronize with the server after"
                " multiple attempts. Stopping client."
            )
            return False
        if response.seq == REJECT_SYN:
            print(
                f"[Client] "
                f"Server rejected the request for file {self.filename}."
                f" Probably the file does not exist for download."
                )
            return False

        return True

    def _make_protocol_socket(self) -> ProtocolSocket:

        '''
        Create and wrap a UDP socket.
        '''

        return ProtocolSocket(socket(AF_INET, SOCK_DGRAM))

    def _delete_incomplete_file(self) -> None:

        '''
        Remove a partially downloaded file left behind
        by an interrupted transfer.
        '''

        filepath = os.path.join(self.src, self.filename)
        try:
            os.remove(filepath)
            self._log(
                f"Deleted incomplete file: {self.filename}",
                force=not self.quiet
            )
        except OSError as e:
            print(
                f"[Client] "
                f"Error deleting file {self.filename}: {e}"
                )

    def _log(self, message: str, *, force: bool = False) -> None:

        '''
        Print when verbose is on, or when force=True
        (used for quiet-mode exceptions).
        '''

        if self.verbose or force:
            print(f"[Client] {message}")
