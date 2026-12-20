from __future__ import annotations

import math
from collections import Counter


def shannon(data: bytes | memoryview) -> float:
    """Shannon entropy in bits per byte (0.0 - 8.0)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def profile(data: bytes, bins: int = 64) -> list[float]:
    """Equal-width bins covering every byte, including the final partial bin."""
    count = min(len(data), bins)
    return [
        round(shannon(data[i * len(data) // count : (i + 1) * len(data) // count]), 3)
        for i in range(count)
    ]
