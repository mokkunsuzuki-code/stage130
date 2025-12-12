# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import os
import random
import struct

from transport.message_frame import QSPFrameHeader, QSPFrameType, encode_frame


def _rand_bytes(n: int) -> bytes:
    return os.urandom(n)


async def send_random_garbage(host: str, port: int, rounds: int = 50) -> None:
    reader, writer = await asyncio.open_connection(host, port)

    # send a minimal handshake first (plaintext)
    payload = b'{"protocol":"FUZZ","features":{}}'
    hdr = QSPFrameHeader(version=1, frame_type=QSPFrameType.HANDSHAKE, stream_id=0, seq=0, epoch=0, payload_len=len(payload))
    writer.write(encode_frame(hdr, payload))
    await writer.drain()

    modes = ["short_header", "bad_len", "random_bytes", "unknown_type"]

    for i in range(rounds):
        mode = random.choice(modes)
        print(f"[ST130][FUZZ][INFO] [ROUND {i}] mode={mode}")

        if mode == "short_header":
            writer.write(_rand_bytes(random.randint(1, 10)))
            await writer.drain()

        elif mode == "bad_len":
            # valid header but payload_len mismatched
            payload = _rand_bytes(5)
            hdr = QSPFrameHeader(version=1, frame_type=QSPFrameType.TEXT, stream_id=1, seq=i, epoch=1, payload_len=999999)
            # write header only + short payload
            frame = encode_frame(QSPFrameHeader(hdr.version, hdr.frame_type, hdr.stream_id, hdr.seq, hdr.epoch, len(payload)), payload)
            # then corrupt by rewriting header payload_len in bytes
            # simplest: send random bytes instead
            writer.write(_rand_bytes(16) + payload)
            await writer.drain()

        elif mode == "unknown_type":
            payload = _rand_bytes(12)
            # fake frame_type=250
            # manually craft header bytes to bypass enum validation on sender side
            header = struct.pack("!BBHIII", 1, 250, 1, i, 1, len(payload))
            writer.write(header + payload)
            await writer.drain()

        else:
            writer.write(_rand_bytes(random.randint(1, 200)))
            await writer.drain()

        await asyncio.sleep(0.02)

    writer.close()
    await writer.wait_closed()
