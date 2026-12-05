import base64

MAX_PACKET_SIZE = 2048

SEQ_SYN = 0
SEQ_SYN_ACK = 1
REJECT_SYN = -1


class Action:

    '''
    alid client actions.
    '''

    UPLOAD = "upload"
    DOWNLOAD = "download"


class Protocol:

    '''
    Supported reliability protocols.
    '''

    STOP_AND_WAIT = "STOP_AND_WAIT"
    GO_BACK_N = "GO_BACK_N"


class DataTransferDTO:

    '''
    Represents a single protocol packet exchanged between client and server.

    Fields:
     is_syn    — True if this packet opens or acknowledges a session.
     is_ack    — True if this packet is an acknowledgement.
     is_fin    — True if this is the final data packet in a transfer.
     protocol  — Reliability protocol in use (SYN packets only).
     action    — Transfer direction (SYN packets only).
     filename  — Target file name (SYN packets only).
     seq       — Sequence number.
     data      — Base64-encoded payload, or empty string for control packets.
    '''

    def __init__(
            self,
            is_syn: bool,
            is_ack: bool,
            is_fin: bool,
            protocol,
            action,
            filename,
            seq: int,
            data: str):

        self.is_syn = is_syn
        self.is_ack = is_ack
        self.is_fin = is_fin
        self.protocol = protocol
        self.action = action
        self.filename = filename
        self.seq = seq
        self.data = data


def init_sync_dto(
        action: str,
        filename: str,
        protocol: str
        ) -> DataTransferDTO:

    '''
    Create a SYN packet to initiate a file-transfer session.
    '''

    return DataTransferDTO(
        is_syn=True,
        is_ack=False,
        is_fin=False,
        protocol=protocol,
        action=action,
        filename=filename,
        seq=SEQ_SYN,
        data=""
    )


def create_ack_dto(seq: int) -> DataTransferDTO:

    '''
    Create an ACK control packet for the given sequence number.
    '''

    return DataTransferDTO(
        is_syn=False,
        is_ack=True,
        is_fin=False,
        protocol=None,
        action=None,
        filename=None,
        seq=seq,
        data=""
    )


def create_data_dto(is_fin: bool, seq: int, data: bytes) -> DataTransferDTO:

    '''
    Create a DATA packet, Base64-encoding the payload if present.
    '''
    return DataTransferDTO(
        is_syn=False,
        is_ack=False,
        is_fin=is_fin,
        protocol=None,
        action=None,
        filename=None,
        seq=seq,
        data=base64.b64encode(data).decode() if data else None
    )
