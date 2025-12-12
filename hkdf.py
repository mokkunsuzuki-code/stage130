# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import hashlib
import hmac


def hkdf_extract(salt: bytes, ikm: bytes, hashmod=hashlib.sha256) -> bytes:
    return hmac.new(salt, ikm, hashmod).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int, hashmod=hashlib.sha256) -> bytes:
    if length <= 0:
        raise ValueError("length must be > 0")
    hash_len = hashmod().digest_size
    n = (length + hash_len - 1) // hash_len
    if n > 255:
        raise ValueError("length too large for HKDF")
    okm = b""
    t = b""
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashmod).digest()
        okm += t
    return okm[:length]


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hkdf_extract(salt=salt, ikm=ikm)
    return hkdf_expand(prk=prk, info=info, length=length)
