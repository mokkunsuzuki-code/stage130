# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Optional, Dict, Any

from transport.message_frame import (
    QSPFrameType,
    QSPFrameHeader,
    encode_frame,
    read_frame,
)
from qsp_core.key_epoch import (
    derive_traffic_key,
    build_rekey_payload,
    decode_rekey_payload,
    verify_and_apply_rekey,
)
from qsp_core.crypto_aead import aead_decrypt


@dataclass
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 9030
    version: int = 1


class QSPServerAsync:
    """
    Stage130: Server with key epoch (re-key) + ACK
    - HANDSHAKE: plaintext JSON
    - TEXT: AES-GCM encrypted, includes epoch in header
    - REKEY: plaintext control with HMAC tag (auth_key(epoch))
    - ACK: plaintext
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 9030):
        self.cfg = ServerConfig(host=host, port=port)

    async def start(self) -> None:
        server = await asyncio.start_server(self._handle_client, self.cfg.host, self.cfg.port)
        addrs = ", ".join(str(sock.getsockname()) for sock in server.sockets or [])
        print(f"[ST130][SERVER][INFO] Server started on {addrs}")
        async with server:
            await server.serve_forever()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        print(f"[ST130][SERVER][INFO] Client connected from {peer}")

        # Demo master_secret: for learning we derive from fixed PSK.
        # In real integration, this should be fed by QKD / PQC key source.
        master_secret = b"QSP_STAGE130_DEMO_MASTER_SECRET__32BYTES!"[:32]

        current_epoch = 1
        traffic_key = derive_traffic_key(master_secret, current_epoch)

        try:
            # Expect handshake first
            h, p = await read_frame(reader)
            if h.frame_type != QSPFrameType.HANDSHAKE:
                await self._send_error(writer, code=1, msg="expected handshake")
                writer.close()
                await writer.wait_closed()
                return

            hs = json.loads(p.decode("utf-8"))
            print(f"[ST130][SERVER][INFO] Handshake received: {hs}")

            # Main loop
            while True:
                h, p = await read_frame(reader)

                if h.frame_type == QSPFrameType.REKEY:
                    try:
                        rp = decode_rekey_payload(p)
                        ok = verify_and_apply_rekey(master_secret, current_epoch, rp)
                        if ok:
                            current_epoch = rp.new_epoch
                            traffic_key = derive_traffic_key(master_secret, current_epoch)
                            print(f"[ST130][SERVER][INFO] REKEY applied new_epoch={current_epoch}")
                            # ACK rekey using ACK frame (stream_id=0)
                            await self._send_ack(writer, stream_id=0, seq=h.seq, epoch=current_epoch)
                        else:
                            print(f"[ST130][SERVER][ERROR] REKEY verify failed")
                            await self._send_error(writer, code=2, msg="rekey verify failed")
                    except Exception as e:
                        await self._send_error(writer, code=3, msg=f"rekey parse error: {e}")
                    continue

                if h.frame_type == QSPFrameType.TEXT:
                    # decrypt with epoch in header
                    try:
                        aad = self._aad_from_header(h)
                        pt = aead_decrypt(traffic_key, h.epoch, h.seq, p, aad)
                        text = pt.decode("utf-8", errors="replace")
                        print(f"[ST130][SERVER][INFO] TEXT decrypted epoch={h.epoch} sid={h.stream_id} seq={h.seq} text={text}")

                        await self._send_ack(writer, stream_id=h.stream_id, seq=h.seq, epoch=h.epoch)
                    except Exception as e:
                        print(f"[ST130][SERVER][ERROR] Decrypt fail sid={h.stream_id} seq={h.seq}: {e}")
                        await self._send_error(writer, code=4, msg="decrypt failed")
                    continue

                if h.frame_type == QSPFrameType.ACK:
                    # server normally doesn't receive ACK in this minimal demo
                    continue

                # Unknown or unsupported frame
                await self._send_error(writer, code=5, msg=f"unsupported frame_type={int(h.frame_type)}")

        except asyncio.IncompleteReadError:
            print(f"[ST130][SERVER][INFO] Client disconnected normally: {peer}")
        except Exception as e:
            print(f"[ST130][SERVER][ERROR] Exception: {e}")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            print(f"[ST130][SERVER][INFO] Session closed: {peer}")

    def _aad_from_header(self, h: QSPFrameHeader) -> bytes:
        # AAD binds header fields except payload_len
        return f"v={h.version}|t={int(h.frame_type)}|sid={h.stream_id}|seq={h.seq}|epoch={h.epoch}".encode("utf-8")

    async def _send_ack(self, writer: asyncio.StreamWriter, stream_id: int, seq: int, epoch: int) -> None:
        payload = f"{stream_id},{seq},{epoch}".encode("utf-8")
        hdr = QSPFrameHeader(
            version=self.cfg.version,
            frame_type=QSPFrameType.ACK,
            stream_id=stream_id,
            seq=seq,
            epoch=epoch,
            payload_len=len(payload),
        )
        writer.write(encode_frame(hdr, payload))
        await writer.drain()

    async def _send_error(self, writer: asyncio.StreamWriter, code: int, msg: str) -> None:
        payload = json.dumps({"code": code, "message": msg}).encode("utf-8")
        hdr = QSPFrameHeader(
            version=self.cfg.version,
            frame_type=QSPFrameType.ERROR,
            stream_id=0,
            seq=0,
            epoch=0,
            payload_len=len(payload),
        )
        writer.write(encode_frame(hdr, payload))
        await writer.drain()
