# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import os


class QKDKeySourceType(str, Enum):
    SIMULATED = "simulated"


@dataclass
class SimulatedQKDKeySource:
    key_len: int = 32

    def get_key(self) -> bytes:
        return os.urandom(self.key_len)


def create_qkd_source(source_type: QKDKeySourceType, key_len: int = 32):
    if source_type == QKDKeySourceType.SIMULATED:
        return SimulatedQKDKeySource(key_len=key_len)
    raise ValueError(f"Unsupported source_type: {source_type}")
