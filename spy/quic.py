"""Read ClientHello pieces from a QUIC v1 Initial packet (RFC 9001: keys are public)."""
import hashlib
import hmac

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


def _expand(secret, label, length):
    full = b"tls13 " + label
    info = length.to_bytes(2) + bytes([len(full)]) + full + b"\x00\x01"
    return hmac.new(secret, info, hashlib.sha256).digest()[:length]


def _varint(data, i):
    size = 1 << (data[i] >> 6)
    return int.from_bytes(data[i:i + size]) & ((1 << (size * 8 - 2)) - 1), i + size


def crypto_frames(packet: bytes) -> dict[int, bytes]:
    """Return {offset: data}, or {} if this is not a readable client Initial."""
    if len(packet) < 50 or packet[0] & 0xF0 != 0xC0 or packet[1:5] != b"\x00\x00\x00\x01":
        return {}
    try:
        dcid = packet[6:6 + packet[5]]
        i = 6 + packet[5]
        i += 1 + packet[i]
        token, i = _varint(packet, i)
        length, i = _varint(packet, i + token)
        secret = _expand(hmac.new(SALT, dcid, hashlib.sha256).digest(), b"client in", 32)
        ecb = Cipher(algorithms.AES(_expand(secret, b"quic hp", 16)), modes.ECB()).encryptor()
        mask = ecb.update(packet[i + 4:i + 20])
        first = packet[0] ^ (mask[0] & 0x0F)
        size = (first & 3) + 1
        number = bytes(a ^ b for a, b in zip(packet[i:i + size], mask[1:]))
        nonce = (int.from_bytes(_expand(secret, b"quic iv", 12)) ^ int.from_bytes(number)).to_bytes(12)
        header = bytes([first]) + packet[1:i] + number
        plain = AESGCM(_expand(secret, b"quic key", 16)).decrypt(nonce, packet[i + size:i + length], header)
        frames, i = {}, 0
        while i < len(plain):
            kind, i = plain[i], i + 1
            if kind in (0, 1):
                continue
            if kind in (2, 3):  # ACK: skip its fields
                fields = []
                for _ in range(4):
                    value, i = _varint(plain, i)
                    fields.append(value)
                for _ in range(fields[2] * 2 + (3 if kind == 3 else 0)):
                    _, i = _varint(plain, i)
                continue
            if kind != 6:
                break
            offset, i = _varint(plain, i)
            count, i = _varint(plain, i)
            frames[offset], i = plain[i:i + count], i + count
        return frames
    except Exception:  # truncated or not decryptable
        return {}
