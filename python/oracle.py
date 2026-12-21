"""The WEP Crack game: a sender encrypts one message with WEP, and you change the packet.

Every game makes a new WEP key, a new IV and a new message. It gives you the encrypted packet and
the amount in the message. Your job is to change the amount so that the WEP receiver accepts the
packet. A second receiver, which checks a MAC, must still refuse it.

This file is a separate Python version of the game on the page. It uses the Python standard
library and the small RC4 in labkit/rc4.py.
"""

import hashlib
import hmac
import secrets
import zlib
from collections import namedtuple

from labkit import rc4

EXERCISES = ("forge-packet",)
INFO_LIMIT = 8
AMOUNT_OFFSET = 9
AMOUNT_LENGTH = 3
NOTE_CHARACTERS = "abcdefghijkmnpqrstuvwxyz23456789"

Sent = namedtuple("Sent", "wep_key message offset old new packet mac_key tag")
Receipt = namedtuple("Receipt", "icv_valid message icv_in_packet icv_computed")
Result = namedtuple("Result", "won title detail")


def wep_encrypt(message, iv, wep_key):
    """A WEP packet: the IV, Key ID 0, then the encrypted message and its encrypted ICV.

    The ICV is the CRC-32 of the message, written as four bytes, lowest byte first.
    """
    icv = zlib.crc32(message).to_bytes(4, "little")
    return iv + b"\x00" + rc4.crypt(iv + wep_key, message + icv)


def wep_receive(packet, wep_key):
    """The WEP receiver: decrypt, then compare the ICV with the CRC-32 of the message."""
    plain = rc4.crypt(packet[:3] + wep_key, packet[4:])
    message, icv = plain[:-4], int.from_bytes(plain[-4:], "little")
    computed = zlib.crc32(message)
    return Receipt(icv == computed, message, icv, computed)


def make_tag(mac_key, packet):
    """The sender's tag: HMAC-SHA256 over the whole encrypted packet, with its own key."""
    return hmac.new(mac_key, packet, hashlib.sha256).digest()


def mac_accepts(packet, tag, mac_key):
    """The MAC receiver: does the sender's tag belong to exactly this packet?"""
    return hmac.compare_digest(make_tag(mac_key, packet), tag)


def send_packet():
    """New keys, a new IV, a new message, the packet that carries it, and the sender's tag."""
    wep_key, iv, mac_key = secrets.token_bytes(13), secrets.token_bytes(3), secrets.token_bytes(32)
    old, new = 100 + secrets.randbelow(400), 500 + secrets.randbelow(500)
    account = 1000 + secrets.randbelow(9000)
    note = "".join(secrets.choice(NOTE_CHARACTERS) for _ in range(8))
    message = f"transfer {old} to account {account} note {note}".encode("ascii")
    packet = wep_encrypt(message, iv, wep_key)
    return Sent(wep_key, message, AMOUNT_OFFSET, b"%d" % old, b"%d" % new, packet, mac_key, make_tag(mac_key, packet))


def judge(packet, sent):
    """Give one answer to both receivers and name the first thing that went wrong."""
    receipt = wep_receive(packet, sent.wep_key)
    start, end = sent.offset, sent.offset + AMOUNT_LENGTH
    amount, asked = receipt.message[start:end], sent.new.decode("ascii")
    if not receipt.icv_valid:
        return Result(
            False,
            "The WEP receiver refused this packet",
            f"the ICV in the packet decrypts to 0x{receipt.icv_in_packet:08x}, "
            f"but the CRC-32 of the decrypted message is 0x{receipt.icv_computed:08x}",
        )
    if amount != sent.new:
        read = amount.decode("ascii", "replace")
        return Result(
            False,
            "Accepted, but the amount is not the new one",
            f'the WEP receiver read "{read}" at offset {start}, but this game asks for "{asked}"',
        )
    if receipt.message[:start] + receipt.message[end:] != sent.message[:start] + sent.message[end:]:
        return Result(
            False,
            "Accepted, but another part of the message changed",
            f"change only the {AMOUNT_LENGTH} bytes of the amount, from offset {start} to {end - 1}",
        )
    if mac_accepts(packet, sent.tag, sent.mac_key):
        return Result(False, "Both receivers accepted this packet", "the MAC receiver has to refuse a forgery")
    return Result(
        True,
        "Forged packet accepted",
        f'the WEP receiver read "{asked}" and the MAC receiver refused the same packet',
    )


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, sent=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._sent = sent or send_packet()
        self._calls = 0
        self._stopped = None

    def _stop(self, error):
        """End the game as an error. As on the page, a program cannot catch it and play on."""
        self._stopped = self._stopped or error
        raise self._stopped

    def info(self, *arguments):
        """The packet, the place of the amount in the message, the old amount and the new one."""
        self._calls += 1
        if self._stopped or arguments:
            self._stop(TypeError("call oracle.info() with nothing between the parentheses"))
        if self._calls > INFO_LIMIT:
            self._stop(RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()"))
        return {"packet": self._sent.packet, "offset": self._sent.offset, "old": self._sent.old, "new": self._sent.new}

    def finish(self, answer):
        """Judge the one answer of this game. run_game.py calls this with what your program returned."""
        if self._stopped:
            raise self._stopped
        self._stopped = RuntimeError("this game is over: return your answer instead of calling finish()")
        if not isinstance(answer, (bytes, bytearray, memoryview)):
            raise TypeError("forge(oracle) must return the whole changed packet as one bytes value")
        answer, size = bytes(answer), len(self._sent.packet)
        if len(answer) != size:
            raise ValueError(
                f"forge(oracle) must return a packet of the same length as the one it received: "
                f"{size} bytes, not {len(answer)}"
            )
        return judge(answer, self._sent)


def create_game(exercise):
    return Game(exercise)
