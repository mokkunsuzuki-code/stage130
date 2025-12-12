# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import hmac
import hashlib
import secrets
import struct
from dataclasses import dataclass

from .hkdf import hkdf


def derive_traffic_key(master_secret: bytes, epoch: int) -> bytes:
    info = f"qsp-traffic-{epoch}".encode("utf-8")
    return hkdf(ikm=master_secret, salt=b"traffic", info=info, length=32)


def derive_auth_key(master_secret: bytes, epoch: int) -> bytes:
    info = f"qsp-auth-{epoch}".encode("utf-8")
    return hkdf(ikm=master_secret, salt=b"auth", info=info, length=32)


@dataclass(frozen=True)
class RekeyPayload:
    new_epoch: int
    salt: bytes  # 16 bytes
    tag: bytes   # 32 bytes


def build_rekey_payload(master_secret: bytes, current_epoch: int, new_epoch: int) -> RekeyPayload:
    if new_epoch != current_epoch + 1:
        raise ValueError("new_epoch must be current_epoch + 1")
    salt = secrets.token_bytes(16)
    auth_key = derive_auth_key(master_secret, current_epoch)
    msg = struct.pack("!I", new_epoch) + salt
    tag = hmac.new(auth_key, msg, hashlib.sha256).digest()
    return RekeyPayload(new_epoch=new_epoch, salt=salt, tag=tag)


def encode_rekey_payload(p: RekeyPayload) -> bytes:
    if len(p.salt) != 16:
        raise ValueError("salt must be 16 bytes")
    if len(p.tag) != 32:
        raise ValueError("tag must be 32 bytes")
    return struct.pack("!I", p.new_epoch) + p.salt + p.tag


def decode_rekey_payload(b: bytes) -> RekeyPayload:
    if len(b) != 4 + 16 + 32:
        raise ValueError("invalid rekey payload length")
    new_epoch = struct.unpack("!I", b[:4])[0]
    salt = b[4:20]
    tag = b[20:52]
    return RekeyPayload(new_epoch=new_epoch, salt=salt, tag=tag)


def verify_and_apply_rekey(master_secret: bytes, current_epoch: int, payload: RekeyPayload) -> bool:
    # Only accept strict next epoch
    if payload.new_epoch != current_epoch + 1:
        return False
    auth_key = derive_auth_key(master_secret, current_epoch)
    msg = struct.pack("!I", payload.new_epoch) + payload.salt
    expected = hmac.new(auth_key, msg, hashlib.sha256).digest()
    return hmac.compare_digest(expected, payload.tag)
