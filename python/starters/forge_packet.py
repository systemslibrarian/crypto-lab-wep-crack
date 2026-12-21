import zlib


def forge(oracle) -> bytes:
    info = oracle.info()
    packet, offset = info["packet"], info["offset"]
    old, new = info["old"], info["new"]

    # A packet has three parts.
    header = packet[:4]               # the IV and the Key ID, not encrypted
    encrypted_message = packet[4:-4]
    encrypted_icv = packet[-4:]       # the CRC-32 of the message, lowest byte first

    print("change", old, "to", new, "at offset", offset, "of", len(encrypted_message), "message bytes")
    print("encrypted amount:", encrypted_message[offset:offset + 3].hex())
    print("encrypted ICV:   ", encrypted_icv.hex())

    # zlib.crc32 is the same CRC-32 that WEP uses. This writes one as four bytes, lowest byte first.
    print("example CRC-32:  ", zlib.crc32(b"example").to_bytes(4, "little").hex())

    # TODO: change the packet so that the WEP receiver accepts it and reads the new amount.
    # You have no key, and you do not know the account number or the note.
    # For now this returns the packet as it came, so the amount stays the same.
    return header + encrypted_message + encrypted_icv
