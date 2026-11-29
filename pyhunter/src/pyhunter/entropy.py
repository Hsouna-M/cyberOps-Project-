"""Shannon entropy, used to flag DNS labels that look like random strings
(DNS tunneling / DGA C2) instead of real words."""

from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(s: str) -> float:
    """Bits of entropy per character. A real word like 'mail' is low
    (repeated, predictable letters); a random string like 'k3p9zqw1mdxa'
    is high (close to log2(alphabet size))."""
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())
