# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


@dataclass
class DeliveredMessage:
    stream_id: int
    seq: int
    plaintext: bytes


class ReorderBuffer:
    """
    Stage128: out-of-order を吸収し、streamごとに in-order delivery を実現する。

    - 受信した (stream_id, seq, plaintext) をバッファリング
    - next_expected[stream_id] から連続している分だけ deliver
    """

    def __init__(self, max_buffer_per_stream: int = 1024) -> None:
        self._max = max_buffer_per_stream
        self._next_expected: Dict[int, int] = {}
        self._buf: Dict[int, Dict[int, bytes]] = {}  # stream_id -> {seq: plaintext}

    def push(self, stream_id: int, seq: int, plaintext: bytes) -> List[DeliveredMessage]:
        if stream_id not in self._next_expected:
            self._next_expected[stream_id] = 0
            self._buf[stream_id] = {}

        # 重複は捨てる（すでに受理済み）
        if seq < self._next_expected[stream_id]:
            return []

        b = self._buf[stream_id]
        if len(b) >= self._max and seq not in b:
            # バッファ過多なら「古いものから」ではなく、ここでは単純拒否（学習用）
            # 実運用なら drop/close など
            raise RuntimeError(f"Reorder buffer overflow stream_id={stream_id}")

        b[seq] = plaintext

        delivered: List[DeliveredMessage] = []
        n = self._next_expected[stream_id]

        # 連続している分だけ吐き出す
        while n in b:
            p = b.pop(n)
            delivered.append(DeliveredMessage(stream_id=stream_id, seq=n, plaintext=p))
            n += 1

        self._next_expected[stream_id] = n
        return delivered

    def expected_seq(self, stream_id: int) -> int:
        return self._next_expected.get(stream_id, 0)
