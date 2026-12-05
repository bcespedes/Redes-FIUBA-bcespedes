def validate_ack(obj_recv, obj_data, args):

    verbose = bool(args)

    if obj_recv.is_ack and obj_recv.seq == obj_data.seq:
        if verbose:
            print(f"Received ACK for seq: {obj_recv.seq}")
        return True

    return False
