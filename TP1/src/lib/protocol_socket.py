import json
import base64
import threading

from .dto import DataTransferDTO, MAX_PACKET_SIZE


class ProtocolSocket:

    '''
    Wraps a raw UDP socket with:
      - JSON serialization/deserialization of DataTransferDTO packets.
      - Base64 decoding of incoming data payloads.
      - Separate send/receive locks for thread-safe concurrent access.
    '''

    _TIMEOUT_SECONDS = 1.0

    def __init__(self, skt):

        self.skt = skt
        self.skt.settimeout(self._TIMEOUT_SECONDS)
        self._recv_lock = threading.Lock()
        self._send_lock = threading.Lock()

    def send_dto(self, dto: DataTransferDTO, addr) -> None:

        '''
        Serialize a DTO to JSON and send it to addr over UDP.
        '''

        payload = json.dumps(dto.__dict__).encode()
        with self._send_lock:
            self.skt.sendto(payload, addr)

    def recv_dto(self) -> tuple[DataTransferDTO, tuple]:

        '''
        Receive a UDP packet, deserialize it into a DataTransferDTO,
        and Base64-decode its data payload if present.

        Returns (dto, addr). Raises OSError on socket failure.
        '''

        with self._recv_lock:
            raw, addr = self.skt.recvfrom(MAX_PACKET_SIZE)

        dto = DataTransferDTO(**json.loads(raw.decode()))

        if dto.data is not None:
            dto.data = base64.b64decode(dto.data)

        return dto, addr

    def close(self) -> None:

        '''
        Close the underlying UDP socket.
        '''

        self.skt.close()
