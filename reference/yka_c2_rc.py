"""Reference RC-1 coder and C2 integer probability primitives."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Hashable, Sequence


M32 = 0xFFFFFFFF
TOP = 1 << 24
BOT = 1 << 16
SCALE = 32
LIMIT = 65536


class RangeCoderError(ValueError):
    """Invalid RC-1 interval or model operation."""


def _check_interval(cum: int, freq: int, total: int) -> None:
    if not (0 < freq and 0 <= cum and cum + freq <= total <= LIMIT):
        raise RangeCoderError("invalid range interval")


class RangeEncoder:
    """The FIFO, fixed-register RC-1 encoder."""

    def __init__(self) -> None:
        self.low = 0
        self.range = M32
        self.out = bytearray()

    def encode(self, cum: int, freq: int, total: int) -> None:
        _check_interval(cum, freq, total)
        self.range //= total
        self.low = (self.low + cum * self.range) & M32
        self.range = (self.range * freq) & M32
        self.normalize()

    def normalize(self) -> None:
        while True:
            if ((self.low ^ (self.low + self.range)) & M32) < TOP:
                pass
            elif self.range < BOT:
                self.range = (-self.low) & (BOT - 1)
            else:
                break
            self.out.append((self.low >> 24) & 0xFF)
            self.range = (self.range << 8) & M32
            self.low = (self.low << 8) & M32

    def finish(self) -> bytes:
        for _ in range(4):
            self.out.append((self.low >> 24) & 0xFF)
            self.low = (self.low << 8) & M32
        return bytes(self.out)

    def finish_trimmed(self) -> bytes:
        """Format 2 flush: the fewest bytes whose zero-padded value is in range.

        The decoder reads zero after the input ends, so the flush only has to
        name one value V in [low, low + range).  V is the smallest multiple of
        256**(4 - count) that is >= low, for the smallest count in 0..4 where
        V <= low + range - 1; its first ``count`` big-endian bytes are written.
        """

        for count in range(5):
            unit = 1 << (8 * (4 - count))
            value = (self.low + unit - 1) // unit * unit
            if value <= self.low + self.range - 1 and value <= M32:
                return bytes(self.out) + value.to_bytes(4, "big")[:count]
        raise RangeCoderError("range coder state is invalid")


class RangeDecoder:
    """The matching FIFO RC-1 decoder."""

    def __init__(self, buf: bytes | bytearray | memoryview) -> None:
        self.buf = bytes(buf)
        self.low = 0
        self.range = M32
        self.pos = 0
        self.code = 0
        for _ in range(4):
            self.code = ((self.code << 8) | self.next_byte()) & M32

    def next_byte(self) -> int:
        if self.pos < len(self.buf):
            value = self.buf[self.pos]
            self.pos += 1
            return value
        return 0

    def get_freq(self, total: int) -> int:
        if not 0 < total <= LIMIT:
            raise RangeCoderError("invalid range total")
        self.range //= total
        value = ((self.code - self.low) & M32) // self.range
        return min(value, total - 1)

    def decode(self, cum: int, freq: int) -> None:
        if not (0 < freq and 0 <= cum and cum + freq <= LIMIT):
            raise RangeCoderError("invalid range interval")
        self.low = (self.low + cum * self.range) & M32
        self.range = (self.range * freq) & M32
        self.normalize_dec()

    def normalize_dec(self) -> None:
        while True:
            if ((self.low ^ (self.low + self.range)) & M32) < TOP:
                pass
            elif self.range < BOT:
                self.range = (-self.low) & (BOT - 1)
            else:
                break
            self.code = ((self.code << 8) | self.next_byte()) & M32
            self.range = (self.range << 8) & M32
            self.low = (self.low << 8) & M32


def encode_uniform(coder: RangeEncoder, value: int, total: int) -> None:
    if not 0 <= value < total:
        raise RangeCoderError("uniform value is out of range")
    coder.encode(value, 1, total)


def decode_uniform(coder: RangeDecoder, total: int) -> int:
    value = coder.get_freq(total)
    coder.decode(value, 1)
    return value


def half_up(num: int, den: int) -> int:
    """Integer half-up rounding, not the host language's ``round``."""

    return (2 * num + den) // (2 * den)


def default_pseudocount(alphabet_size: int, kind: str) -> int:
    if kind == "KT":
        return 16
    if kind == "Perks":
        return max(1, half_up(SCALE, alphabet_size))
    raise RangeCoderError("unknown prior kind")


@dataclass
class _Counts:
    n: list[int]

    @classmethod
    def empty(cls, alphabet_size: int) -> "_Counts":
        return cls([0] * alphabet_size)


class Counts:
    """Per-message counts indexed independently from each call's prior vector."""

    def __init__(self) -> None:
        self._tables: dict[tuple[object, object], _Counts] = {}

    def _table(self, field_id: object, context_key: object, alphabet_size: int) -> _Counts:
        key = (field_id, context_key)
        table = self._tables.get(key)
        if table is None:
            table = _Counts.empty(alphabet_size)
            self._tables[key] = table
        elif len(table.n) != alphabet_size:
            raise RangeCoderError("context alphabet size changed")
        return table

    @staticmethod
    def _frequencies(a: Sequence[int], table: _Counts) -> list[int]:
        if not a or len(a) != len(table.n) or any(
            isinstance(value, bool) or not isinstance(value, int) or value < 1
            for value in a
        ):
            raise RangeCoderError("prior vector is invalid")
        return [base + SCALE * count for base, count in zip(a, table.n)]

    def encode_sym(
        self,
        coder: RangeEncoder,
        field_id: object,
        context_key: object,
        a: Sequence[int],
        symbol: int,
    ) -> None:
        table = self._table(field_id, context_key, len(a))
        frequencies = self._frequencies(a, table)
        if not 0 <= symbol < len(frequencies):
            raise RangeCoderError("adaptive symbol is out of range")
        cumulative = sum(frequencies[:symbol])
        coder.encode(cumulative, frequencies[symbol], sum(frequencies))
        self._update(a, table, symbol)

    def decode_sym(
        self,
        coder: RangeDecoder,
        field_id: object,
        context_key: object,
        a: Sequence[int],
    ) -> int:
        table = self._table(field_id, context_key, len(a))
        frequencies = self._frequencies(a, table)
        total = sum(frequencies)
        value = coder.get_freq(total)
        cumulative = 0
        for symbol, frequency in enumerate(frequencies):
            if value < cumulative + frequency:
                coder.decode(cumulative, frequency)
                self._update(a, table, symbol)
                return symbol
            cumulative += frequency
        raise RangeCoderError("adaptive symbol is out of range")

    @staticmethod
    def _update(a: Sequence[int], table: _Counts, symbol: int) -> None:
        table.n[symbol] += 1
        if sum(a) + SCALE * sum(table.n) > LIMIT:
            table.n = [count >> 1 for count in table.n]


class AdaptiveModel:
    """Standalone adaptive model used by golden-vector generation."""

    def __init__(self, prior: Sequence[int]) -> None:
        if not prior or any(
            isinstance(value, bool) or not isinstance(value, int) or value < 1
            for value in prior
        ):
            raise RangeCoderError("prior vector is invalid")
        self.prior = list(prior)
        self.n = [0] * len(prior)

    @classmethod
    def scalar(cls, alphabet_size: int, kind: str) -> "AdaptiveModel":
        return cls([default_pseudocount(alphabet_size, kind)] * alphabet_size)

    def encode_sym(self, coder: RangeEncoder, symbol: int) -> None:
        frequencies = [base + SCALE * count for base, count in zip(self.prior, self.n)]
        if not 0 <= symbol < len(frequencies):
            raise RangeCoderError("adaptive symbol is out of range")
        cumulative = sum(frequencies[:symbol])
        coder.encode(cumulative, frequencies[symbol], sum(frequencies))
        self._update(symbol)

    def decode_sym(self, coder: RangeDecoder) -> int:
        frequencies = [base + SCALE * count for base, count in zip(self.prior, self.n)]
        total = sum(frequencies)
        value = coder.get_freq(total)
        cumulative = 0
        for symbol, frequency in enumerate(frequencies):
            if value < cumulative + frequency:
                coder.decode(cumulative, frequency)
                self._update(symbol)
                return symbol
            cumulative += frequency
        raise RangeCoderError("adaptive symbol is out of range")

    def _update(self, symbol: int) -> None:
        self.n[symbol] += 1
        if sum(self.prior) + SCALE * sum(self.n) > LIMIT:
            self.n = [count >> 1 for count in self.n]


def gamma_bits(value: int) -> int:
    if value < 1:
        raise RangeCoderError("gamma value is out of range")
    return 2 * (value.bit_length() - 1) + 1


__all__ = [
    "AdaptiveModel",
    "BOT",
    "Counts",
    "LIMIT",
    "M32",
    "RangeCoderError",
    "RangeDecoder",
    "RangeEncoder",
    "SCALE",
    "TOP",
    "decode_uniform",
    "default_pseudocount",
    "encode_uniform",
    "gamma_bits",
    "half_up",
]
