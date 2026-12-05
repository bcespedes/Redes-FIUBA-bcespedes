from threading import Thread
from queue import Queue

from .protocol_socket import ProtocolSocket

_SENTINEL = None


class ReceiverData:

    '''
    Listens on a protocol socket in a background thread and enqueues
    any packet received from the expected address.

    A sentinel (None) is placed on the queue when the thread exits,
    so consumers can detect the shutdown cleanly.
    '''

    def __init__(
            self,
            protocol_socket: ProtocolSocket,
            addr,
            is_alive: bool,
            queue_data: Queue,
            verbose: bool = False,
            quiet: bool = False
            ):
        self.protocol_socket = protocol_socket
        self.addr = addr
        self.queue_data = queue_data
        self.is_alive = is_alive
        self.verbose = verbose
        self.quiet = quiet

        self.thread: Thread | None = None

    def start(self) -> None:

        '''
        Spawn the background listener thread.
        '''

        self.thread = Thread(target=self._listen)
        self.thread.start()

    def stop(self) -> None:

        '''
        Signal the listener to stop and wait for its thread to finish.
        '''

        self.is_alive = False
        if self.thread is not None:
            self.thread.join()

    def _listen(self) -> None:

        '''
        Main loop: receive packets and enqueue those from the expected address.
        Exits on OSError, placing a sentinel on the queue before returning.
        '''

        while self.is_alive:
            try:
                dto, addr = self.protocol_socket.recv_dto()
                if addr == self.addr:
                    self.queue_data.put(dto)

            except TimeoutError:
                continue

            except OSError as e:
                self._handle_socket_error(e)
                break

        self.queue_data.put(_SENTINEL)

    def _handle_socket_error(self, error: OSError) -> None:

        '''
        Log the socket error, distinguishing expected shutdown
        from real failures.
        '''
        if not self.is_alive:
            self._log("Socket closed during shutdown — stopping listener.")
        else:
            print(f"[ReceiverData] Unexpected socket error: {error}")

    def _log(self, message: str) -> None:

        '''
        Print only when verbose mode is active.
        '''

        if self.verbose:
            print(f"[ReceiverData] {message}")
