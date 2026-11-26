"""Identifier generation.

Random identifiers are ULIDs (time-sortable, 128-bit) with a type prefix, e.g.
``run_01JD3Z...``. Content identifiers are derived from SHA-256 so the same input
produces the same identifier on every machine, which keeps analyses reproducible.
"""

from __future__ import annotations

import hashlib
import os
import random
import threading
import time
from collections.abc import Callable

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_PREFIX_ALPHABET = frozenset("abcdefghijklmnopqrstuvwxyz")


def _encode_crockford(value: int, length: int) -> str:
    chars = []
    for _ in range(length):
        chars.append(_CROCKFORD[value & 0x1F])
        value >>= 5
    return "".join(reversed(chars))


def _check_prefix(prefix: str) -> None:
    if not prefix or len(prefix) > 8 or not set(prefix) <= _PREFIX_ALPHABET:
        raise ValueError(f"invalid id prefix {prefix!r}: use 1-8 lowercase letters")


class IdGenerator:
    """Generates prefixed ULIDs. Inject a seeded generator for deterministic runs."""

    def __init__(
        self,
        clock: Callable[[], float] = time.time,
        entropy: Callable[[int], bytes] = os.urandom,
    ) -> None:
        self._clock = clock
        self._entropy = entropy
        self._lock = threading.Lock()

    @classmethod
    def deterministic(cls, seed: int, start: float = 1_700_000_000.0) -> IdGenerator:
        rng = random.Random(seed)  # noqa: S311 - reproducibility, not security
        counter = [start]

        def clock() -> float:
            counter[0] += 0.001
            return counter[0]

        return cls(clock=clock, entropy=lambda n: rng.randbytes(n))

    def ulid(self) -> str:
        with self._lock:
            millis = int(self._clock() * 1000) & ((1 << 48) - 1)
            rand = int.from_bytes(self._entropy(10), "big")
        return _encode_crockford((millis << 80) | rand, 26)

    def new(self, prefix: str) -> str:
        _check_prefix(prefix)
        return f"{prefix}_{self.ulid()}"


_default_generator = IdGenerator()


def new_id(prefix: str) -> str:
    return _default_generator.new(prefix)


def content_id(prefix: str, *parts: str) -> str:
    """Deterministic identifier: ``prefix_`` + 26 hex chars of SHA-256 over the parts."""
    _check_prefix(prefix)
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()
    return f"{prefix}_{digest[:26]}"
