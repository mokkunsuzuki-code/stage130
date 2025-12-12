# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

from collections import deque
from typing import Deque


class QKDKeyPool:
    def __init__(self, source, initial_pool_size: int = 256) -> None:
        self.source = source
        self.pool: Deque[bytes] = deque()
        for _ in range(initial_pool_size):
            self.pool.append(self.source.get_key())

    def consume_key(self) -> bytes:
        if not self.pool:
            # 枯渇したら即補充（学習用）
            self.pool.append(self.source.get_key())
        return self.pool.popleft()

    def refill(self, n: int = 64) -> None:
        for _ in range(n):
            self.pool.append(self.source.get_key())
