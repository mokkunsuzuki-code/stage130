# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import struct
from typing import Tuple

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception as e:  # pragma: no cover
    AESGCM = None  # type: ignore


def require_aesgcm():
    if AESGCM is None:
        raise RuntimeError("cryptography is required. Install: python3 -m pip install -U cryptography")


def make_nonce(epoch: int, seq: int) -> bytes:
    # 12 bytes nonce = epoch(u32) + seq(u64)
    return struct.pack("!IQ", epoch, seq)


def aead_encrypt(key: bytes, epoch: int, seq: int, plaintext: bytes, aad: bytes) -> bytes:
    require_aesgcm()
    nonce = make_nonce(epoch, seq)
    aes = AESGCM(key)
    return aes.encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, epoch: int, seq: int, ciphertext: bytes, aad: bytes) -> bytes:
    require_aesgcm()
    nonce = make_nonce(epoch, seq)
    aes = AESGCM(key)
    return aes.decrypt(nonce, ciphertext, aad)
