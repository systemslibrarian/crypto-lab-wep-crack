"""RC4 in a few lines of Python. For this classroom game only.

RC4 is broken. Never use it, or this file, to protect real data.
The tests of this kit compare it with the test vectors printed in RFC 6229.
"""


def keystream(key, count):
    """The first `count` bytes of the RC4 keystream for this key."""
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) % 256
        state[i], state[j] = state[j], state[i]

    out = bytearray()
    i = j = 0
    for _ in range(count):
        i = (i + 1) % 256
        j = (j + state[i]) % 256
        state[i], state[j] = state[j], state[i]
        out.append(state[(state[i] + state[j]) % 256])
    return bytes(out)


def crypt(key, data):
    """Encrypt or decrypt. RC4 does the same XOR for both."""
    return bytes(a ^ b for a, b in zip(data, keystream(key, len(data))))
