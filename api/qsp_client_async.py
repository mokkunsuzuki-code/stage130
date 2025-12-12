# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from typing import Optional, Tuple

from transport.message_frame import (
    QSPFrameType,
    QSPFrameHeader,
    encode_frame,
    read_frame,
)
from qsp_core.key_epoch import (
    derive_traffic_key,
    build_rekey_payload,
    encode_rekey_payload,
)
from qsp_core.crypto_aead import aead_encrypt


@dataclass
class ClientConfig:
    host: str = "127.0.0.1"
    port: int = 9030
    version: int = 1
    ack_timeout: float = 0.6
    max_retry: int = 3
    rekey_after_messages: int = 5  # trigger rekey after N TEXT frames


class QSPClientAsync:
    """
    Stage130: Client with
    - HANDSHAKE (plaintext JSON)
    - TEXT (AES-GCM), waits ACK, retransmit on timeout
    - REKEY control (authenticated) to advance epoch
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 9030):
        self.cfg = ClientConfig(host=host, port=port)
        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None

        self.master_secret = b"QSP_STAGE130_DEMO_MASTER_SECRET__32BYTES!"[:32]

        self.epoch = 1
        self.seq = 0
        self.sent_count = 0

        self._ack_queue: "asyncio.Queue[Tuple[int,int,int]]" = asyncio.Queue()

        self._rx_task: Optional[asyncio.Task] = None

    async def connect(self) -> None:
        self.reader, self.writer = await asyncio.open_connection(self.cfg.host, self.cfg.port)
        self._rx_task = asyncio.create_task(self._rx_loop())

        hs = {
            "protocol": "QSP-130",
            "timestamp": time.time(),
            "features": {"ack": True, "rekey": True, "rekey_after": self.cfg.rekey_after_messages},
        }
        payload = json.dumps(hs).encode("utf-8")
        hdr = QSPFrameHeader(
            version=self.cfg.version,
            frame_type=QSPFrameType.HANDSHAKE,
            stream_id=0,
            seq=0,
            epoch=0,
            payload_len=len(payload),
        )
        self._send_frame(hdr, payload)
        await self._drain()
        print(f"[ST130][CLIENT][INFO] Handshake sent: {hs}")

    async def close(self) -> None:
        if self.writer:
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except Exception:
                pass
        if self._rx_task:
            self._rx_task.cancel()

    def _traffic_key(self) -> bytes:
        return derive_traffic_key(self.master_secret, self.epoch)

    def _aad_from_header(self, h: QSPFrameHeader) -> bytes:
        return f"v={h.version}|t={int(h.frame_type)}|sid={h.stream_id}|seq={h.seq}|epoch={h.epoch}".encode("utf-8")

    async def send_text(self, text: str, stream_id: int = 1) -> None:
        if not self.writer:
            raise RuntimeError("not connected")

        # auto trigger rekey
        if self.sent_count > 0 and (self.sent_count % self.cfg.rekey_after_messages == 0):
            await self.request_rekey()

        pt = text.encode("utf-8")
        seq = self.seq
        epoch = self.epoch

        hdr = QSPFrameHeader(
            version=self.cfg.version,
            frame_type=QSPFrameType.TEXT,
            stream_id=stream_id,
            seq=seq,
            epoch=epoch,
            payload_len=0,  # temp
        )

        aad = self._aad_from_header(hdr)
        ct = aead_encrypt(self._traffic_key(), epoch, seq, pt, aad)

        hdr = QSPFrameHeader(
            version=self.cfg.version,
            frame_type=QSPFrameType.TEXT,
            stream_id=stream_id,
            seq=seq,
            epoch=epoch,
            payload_len=len(ct),
        )

        # send + wait ACK (retransmit)
        for attempt in range(self.cfg.max_retry + 1):
            self._send_frame(hdr, ct)
            await self._drain()
            print(f"[ST130][CLIENT][INFO] TEXT sent sid={stream_id} seq={seq} epoch={epoch} attempt={attempt}")

            ok = await self._wait_ack(stream_id=stream_id, seq=seq, epoch=epoch, timeout=self.cfg.ack_timeout)
            if ok:
                self.seq += 1
                self.sent_count += 1
                return

        raise TimeoutError("ACK timeout (max retries exceeded)")

    async def request_rekey(self) -> None:
        # REKEY is authenticated control: new_epoch = epoch + 1
        if not self.writer:
            raise RuntimeError("not connected")

        new_epoch = self.epoch + 1
        rp = build_rekey_payload(self.master_secret, self.epoch, new_epoch)
        payload = encode_rekey_payload(rp)

        hdr = QSPFrameHeader(
            version=self.cfg.version,
            frame_type=QSPFrameType.REKEY,
            stream_id=0,
            seq=self.seq,     # control uses current seq for logging
            epoch=self.epoch, # current epoch
            payload_len=len(payload),
        )

        self._send_frame(hdr, payload)
        await self._drain()
        print(f"[ST130][CLIENT][INFO] REKEY requested epoch={self.epoch} -> {new_epoch}")

        # Wait ACK for rekey (stream_id=0) and then switch epoch
        ok = await self._wait_ack(stream_id=0, seq=self.seq, epoch=new_epoch, timeout=1.0)
        if ok:
            self.epoch = new_epoch
            print(f"[ST130][CLIENT][INFO] REKEY switched to epoch={self.epoch}")
        else:
            raise TimeoutError("REKEY ACK timeout")

    async def _wait_ack(self, stream_id: int, seq: int, epoch: int, timeout: float) -> bool:
        # Wait until we see matching ACK tuple
        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                return False
            try:
                sid, aseq, aepoch = await asyncio.wait_for(self._ack_queue.get(), timeout=remaining)
            except asyncio.TimeoutError:
                return False
            if (sid, aseq, aepoch) == (stream_id, seq, epoch):
                return True
            # not match -> ignore (or could buffer)

    async def _rx_loop(self) -> None:
        assert self.reader is not None
        try:
            while True:
                h, p = await read_frame(self.reader)

                if h.frame_type == QSPFrameType.ACK:
                    # payload "sid,seq,epoch"
                    try:
                        s = p.decode("utf-8")
                        sid_s, seq_s, ep_s = s.split(",")
                        sid = int(sid_s)
                        seq = int(seq_s)
                        ep = int(ep_s)
                        await self._ack_queue.put((sid, seq, ep))
                        print(f"[ST130][CLIENT][INFO] ACK received sid={sid} seq={seq} epoch={ep}")
                    except Exception:
                        pass
                    continue

                if h.frame_type == QSPFrameType.ERROR:
                    try:
                        err = json.loads(p.decode("utf-8"))
                        print(f"[ST130][CLIENT][ERROR] SERVER ERROR: {err}")
                    except Exception:
                        print(f"[ST130][CLIENT][ERROR] SERVER ERROR (raw)")
                    continue

        except asyncio.IncompleteReadError:
            return

    def _send_frame(self, header: QSPFrameHeader, payload: bytes) -> None:
        assert self.writer is not None
        self.writer.write(encode_frame(header, payload))

    async def _drain(self) -> None:
        assert self.writer is not None
        await self.writer.drain()
