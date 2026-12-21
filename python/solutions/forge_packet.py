import zlib


def forge(oracle) -> bytes:
    info = oracle.info()
    packet, offset = info["packet"], info["offset"]
    header, encrypted_message, encrypted_icv = packet[:4], packet[4:-4], packet[-4:]
    size = len(encrypted_message)

    # The change: zero everywhere, except where the amount stands.
    # There it is the XOR of the old amount and the new one.
    change = bytes(offset) + xor(info["old"], info["new"])
    change += bytes(size - len(change))

    # RC4 encrypts with XOR. A bit that you flip in the encrypted message
    # is therefore flipped in the message that the receiver decrypts.
    new_message = xor(encrypted_message, change)

    # The CRC-32 of the message changes too, but in a way that you can compute.
    # It depends only on the change and on the length, never on the message.
    # crc32(change) also contains a fixed part that comes from the length alone.
    # The CRC-32 of zero bytes is exactly this fixed part, so XOR removes it.
    correction = zlib.crc32(change) ^ zlib.crc32(bytes(size))

    # The ICV is encrypted with XOR as well, so you can correct it without the key.
    new_icv = xor(encrypted_icv, correction.to_bytes(4, "little"))
    return header + new_message + new_icv
