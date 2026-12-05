import os

from .dto import Protocol, create_ack_dto, SEQ_SYN
from .helper import validate_ack


class Receiver:

    '''
    Writes an incoming file transfer to disk using the configured protocol.
    '''

    def __init__(
            self,
            addr,
            filename: str,
            storage: str,
            retransmission_timer,
            verbose: bool = False,
            quiet: bool = False):

        self.addr = addr
        self.filename = filename
        self.storage = storage
        self.retransmission_timer = retransmission_timer
        self.verbose = verbose
        self.quiet = quiet

        self.is_running: bool = True

    def receive_file(self, protocol: str) -> None:

        '''
        Start receiving the file using the given protocol.
        '''

        if protocol in (Protocol.STOP_AND_WAIT, Protocol.GO_BACK_N):
            self._receive_stop_and_wait()
        else:
            print(f"[Receiver] Unsupported protocol: {protocol}")

    def stop(self) -> None:

        '''
        Abort the ongoing reception.
        '''

        self.is_running = False

    def _receive_stop_and_wait(self) -> None:

        '''
        Request packets sequentially, writing each payload to disk.
        '''

        filepath = os.path.join(self.storage, self.filename)
        completed = False

        with open(filepath, "wb") as file:
            seq = SEQ_SYN

            while self.is_running:
                ack = create_ack_dto(seq)
                packet = self.retransmission_timer.timer_send_stop_and_wait(
                    ack, self._is_expected_packet, None
                )

                if packet is None:
                    print(
                        "[Receiver] "
                        f"Failed to receive data for seq {seq + 1},"
                        f" stopping receiver.")
                    self.stop()
                    break

                seq += 1

                if packet.is_fin:
                    completed = True
                    self._send_final_ack(packet.seq)
                    self._log(
                        "Received FIN, stopping receiver.",
                        force=not self.quiet
                    )
                    break

                file.write(packet.data)

        self._handle_completion(completed, filepath)

    def _send_final_ack(self, seq: int) -> None:

        '''
        Acknowledge the FIN packet to signal the sender we are done.
        '''

        self.retransmission_timer.send_last_ack(
            create_ack_dto(seq), validate_ack, self.verbose
        )

    def _handle_completion(self, completed: bool, filepath: str) -> None:

        '''
        Log the outcome and clean up the partial file if the transfer failed.
        '''

        if completed:
            self._log("File received successfully.", force=not self.quiet)
            return

        print("[Receiver] File reception failed or was interrupted.")
        if os.path.exists(filepath):
            os.remove(filepath)

    def _is_expected_packet(self, received, sent, _args) -> bool:

        '''
        Return True if the received packet is the next expected data packet.
        '''

        expected_seq = sent.seq + 1
        is_expected = not received.is_ack and received.seq == expected_seq
        self._log(f"Received seq {received.seq}, expected {expected_seq}")
        return is_expected

    def _log(self, message: str, *, force: bool = False) -> None:

        '''
        Print when verbose is on, or when force=True.
        '''

        if self.verbose or force:
            print(f"[Receiver] {message}")
