import os

from threading import Thread
from socket import socket, AF_INET, SOCK_DGRAM

from .dto import SEQ_SYN
from .client_handler import ClientHandler
from .protocol_socket import ProtocolSocket


class Server:

    '''
    Listens on a UDP socket and routes each packet to
    the correct ClientHandler.
    A new handler is spawned on the first SYN from an
    unknown address; subsequent packets from that address
    are forwarded to the existing handler.
    '''

    def __init__(
            self,
            host: str,
            port: int,
            storage: str,
            verbose: bool = False,
            quiet: bool = False
            ):

        self.storage = storage
        self.verbose = verbose
        self.quiet = quiet

        self.protocol_socket: ProtocolSocket = self._make_protocol_socket(
            host,
            port
            )
        self.thread_dispatcher: Thread | None = None
        self.is_dispatcher_running: bool = False
        self._handlers: dict[tuple, ClientHandler] = {}

    def start(self) -> None:

        '''
        Create the storage directory, start the dispatcher thread,
        then wait for input.
        '''

        try:
            os.makedirs(self.storage, exist_ok=True)
        except OSError as e:
            print(f"[Server] Error creating storage directory: {e}")
            return

        self.is_dispatcher_running = True
        self.thread_dispatcher = Thread(target=self._dispatch_loop)
        self.thread_dispatcher.start()

        self._handle_input()

    def stop(self) -> None:

        '''
        Shut down the dispatcher and all active client handlers.
        '''

        if not self.quiet:
            print("[Server] Stopping server...")

        self.is_dispatcher_running = False
        self.protocol_socket.close()

        if self.thread_dispatcher is not None:
            self.thread_dispatcher.join()

        for addr, handler in self._handlers.items():
            self._log(f"Stopping client handler for {addr}")
            handler.close()

    def _dispatch_loop(self) -> None:

        '''
        Receive packets in a loop and route each one to the right handler.
        '''

        while self.is_dispatcher_running:
            try:
                dto, addr = self.protocol_socket.recv_dto()
                self._route(dto, addr)
            except TimeoutError:
                continue
            except OSError as e:
                self._handle_socket_error(e)
                break

    def run(self):

        while self.is_dispatcher_running:
            try:
                obj, addr = self.protocol_socket.recv_dto()

                self.distribute(obj, addr)
            except TimeoutError:
                continue
            except OSError as error:
                if not self.is_dispatcher_running:
                    if not self.quiet:
                        print(
                            "[Server] "
                            "Server is shutting down, "
                            "stopping dispatcher loop."
                            )
                else:
                    print(f"[Server] Error receiving file: {error}")
                break

    def _route(self, dto, addr) -> None:

        '''
        Send SYN packets to a new handler;
        forward everything else to an existing one.
        '''

        if dto.is_syn and dto.seq == SEQ_SYN:
            self._log(
                f"SYN from {addr} — starting handler for {dto.filename!r}"
                )
            self._reap_dead_handlers()

            if addr in self._handlers:
                self._log(
                    f"Handler for {addr} already exists "
                    f"— ignoring duplicate SYN."
                    )
                return

            self._spawn_handler(addr, dto.filename, dto.action, dto.protocol)

        elif addr in self._handlers:
            self._log(f"Forwarding data from {addr} to its handler")
            self._handlers[addr].push_data(dto)

        else:
            self._log(f"No handler found for {addr} — ignoring packet.")

    def _spawn_handler(self, addr, filename: str, action, protocol) -> None:

        '''
        Instantiate and start a ClientHandler for a new client address.
        '''

        handler = ClientHandler(
            self.protocol_socket, addr, filename,
            self.storage, action, protocol,
            self.verbose, self.quiet
        )
        self._handlers[addr] = handler
        handler.start(action)

    def _reap_dead_handlers(self) -> None:

        '''
        Remove and join handlers that have finished their transfer.
        '''

        for addr, handler in list(self._handlers.items()):
            if handler.is_dead():
                self._log(f"Reaping finished handler for {addr}")
                handler.close()
                del self._handlers[addr]

    def _handle_input(self) -> None:

        '''
        Block until the user types 'exit', stdin closes, or Ctrl-C is pressed.
        '''

        try:
            while input() != "exit":
                print("[Server] Type 'exit' to stop the server.")
        except EOFError:
            self.thread_dispatcher.join()
        except KeyboardInterrupt:
            print("[Server] Server interrupted by user, shutting down.")
        finally:
            self.stop()

    def _make_protocol_socket(self, host: str, port: int) -> ProtocolSocket:

        '''
        Create, bind, and wrap a UDP socket.
        '''

        skt = socket(AF_INET, SOCK_DGRAM)
        skt.bind((host, port))
        return ProtocolSocket(skt)

    def _handle_socket_error(self, error: OSError) -> None:

        '''
        Distinguish expected shutdown errors from real failures.
        '''

        if not self.is_dispatcher_running:
            self._log("Socket closed during shutdown — stopping dispatcher.")
        else:
            print(f"[Server] Unexpected socket error: {error}")

    def _log(self, message: str) -> None:

        '''
        Print only when verbose mode is active.
        '''

        if self.verbose:
            print(f"[Server] {message}")
