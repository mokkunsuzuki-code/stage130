# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

from dataclasses import dataclass
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os


@dataclass(frozen=True)
class QSP108Ciphertext:
    iv: bytes          # 12 bytes
    ciphertext: bytes  # variable
    tag: bytes         # 16 bytes


def qsp108_encrypt(plaintext: bytes, key: bytes) -> QSP108Ciphertext:
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16/24/32 bytes")
    iv = os.urandom(12)
    aes = AESGCM(key)
    ct_and_tag = aes.encrypt(iv, plaintext, None)  # returns ciphertext||tag
    ciphertext, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    return QSP108Ciphertext(iv=iv, ciphertext=ciphertext, tag=tag)


def qsp108_decrypt(iv: bytes, ciphertext: bytes, tag: bytes, key: bytes) -> bytes:
    if len(iv) != 12:
        raise ValueError("iv must be 12 bytes")
    if len(tag) != 16:
        raise ValueError("tag must be 16 bytes")
    aes = AESGCM(key)
    return aes.decrypt(iv, ciphertext + tag, None)
