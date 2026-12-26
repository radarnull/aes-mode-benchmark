"""AES-256 CBC, GCM, and CBC+HMAC (encrypt-then-MAC) experiment.

Packet formats (bytes): CBC = IV || ciphertext; GCM = nonce || ciphertext || tag;
CBC-HMAC = IV || ciphertext || HMAC-SHA256(IV || ciphertext).
Keys are ephemeral and independent from the HMAC key. This is a lab format,
not a production message protocol.
"""
from dataclasses import dataclass
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import padding, hashes, hmac

MODES = ("CBC", "GCM", "CBC-HMAC")
@dataclass(frozen=True)
class Keys:
    aes: bytes
    mac: bytes
    @classmethod
    def generate(cls):
        return cls(os.urandom(32), os.urandom(32))

def cbc_encrypt(key, iv, message):
    p = padding.PKCS7(128).padder()
    padded = p.update(message) + p.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(padded) + enc.finalize()

def cbc_decrypt(key, iv, ciphertext):
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(ciphertext) + dec.finalize()
    u = padding.PKCS7(128).unpadder()
    return u.update(padded) + u.finalize()

def encrypt(mode, keys, message):
    if mode == "GCM":
        nonce = os.urandom(12)
        return nonce + AESGCM(keys.aes).encrypt(nonce, message, None)
    if mode not in ("CBC", "CBC-HMAC"):
        raise ValueError("unknown mode")
    iv = os.urandom(16)
    packet = iv + cbc_encrypt(keys.aes, iv, message)
    if mode == "CBC-HMAC":
        mac = hmac.HMAC(keys.mac, hashes.SHA256())
        mac.update(packet)
        packet += mac.finalize()
    return packet

def decrypt(mode, keys, packet):
    if mode == "GCM":
        if len(packet) < 28:
            raise ValueError("truncated packet")
        return AESGCM(keys.aes).decrypt(packet[:12], packet[12:], None)
    if mode == "CBC-HMAC":
        if len(packet) < 64:
            raise ValueError("truncated packet")
        packet, tag = packet[:-32], packet[-32:]
        mac = hmac.HMAC(keys.mac, hashes.SHA256())
        mac.update(packet)
        mac.verify(tag)  # authenticate IV and ciphertext BEFORE attempting CBC
    elif mode != "CBC":
        raise ValueError("unknown mode")
    if len(packet) < 32 or (len(packet) - 16) % 16:
        raise ValueError("invalid CBC packet length")
    return cbc_decrypt(keys.aes, packet[:16], packet[16:])
