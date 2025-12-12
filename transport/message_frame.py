# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Tuple


class QSPFrameType(IntEnum):
    HANDSHAKE = 1
    TEXT = 2
    FILE = 3
    ACK = 4
    NACK = 5
    REKEY = 6
    ERROR = 0xEE


@dataclass(frozen=True)
class QSPFrameHeader:
    version: int
    frame_type: QSPFrameType
    stream_id: int
    seq: int
    epoch: int
    payload_len: int


# version(u8), type(u8), stream(u16), seq(u32), epoch(u32), len(u32)
_HEADER_STRUCT = struct.Struct("!BBHIII")  # 1+1+2+4+4+4 = 16 bytes


def encode_frame(header: QSPFrameHeader, payload: bytes) -> bytes:
    if len(payload) != header.payload_len:
        raise ValueError(f"payload_len mismatch: header={header.payload_len}, actual={len(payload)}")
    head = _HEADER_STRUCT.pack(
        header.version,
        int(header.frame_type),
        header.stream_id,
        header.seq,
        header.epoch,
        header.payload_len,
    )
    return head + payload


def decode_header(data: bytes) -> QSPFrameHeader:
    if len(data) != _HEADER_STRUCT.size:
        raise ValueError("invalid header size")
    v, t, sid, seq, epoch, plen = _HEADER_STRUCT.unpack(data)
    return QSPFrameHeader(
        version=v,
        frame_type=QSPFrameType(t),
        stream_id=sid,
        seq=seq,
        epoch=epoch,
        payload_len=plen,
    )


async def read_exact(reader: asyncio.StreamReader, n: int) -> bytes:
    buf = await reader.readexactly(n)
    return buf


async def read_frame(reader: asyncio.StreamReader) -> Tuple[QSPFrameHeader, bytes]:
    header_bytes = await read_exact(reader, _HEADER_STRUCT.size)
    header = decode_header(header_bytes)
    payload = await read_exact(reader, header.payload_len)
    return header, payload
