"""Reference implementation of C2 wire format 2.

Format 2 carries the same rows as format 1 for the same catalog-v2 catalogs.
It keeps RC-1 arithmetic, the subset chain, the alphabet coding and the
surjective value model, and changes the envelope, the flush, the field order
and the probability contexts.  It does not read catalog ``priors``.
"""
from __future__ import annotations

import json
from typing import Any, Sequence
import zlib

try:
    import yka_c2_codec as v1
    from yka_c2_rc import (
        RangeCoderError,
        RangeDecoder,
        RangeEncoder,
        decode_uniform,
        encode_uniform,
    )
except ImportError:  # pragma: no cover
    from . import yka_c2_codec as v1
    from .yka_c2_rc import (
        RangeCoderError,
        RangeDecoder,
        RangeEncoder,
        decode_uniform,
        encode_uniform,
    )


CodecError = v1.CodecError

FORMAT_VERSION = 2
HEADER_DOMAIN = b"YSLZM-WIRE-3"
MIN_WIRE_BYTES = 5
CHECK_BYTES = 3
MAX_WIRE_BYTES = v1.MAX_WIRE_BYTES

# Catalog limits of format 2.  They keep every range-coder total within 65536.
MAX_ORDINARY = 2048
MAX_N = 16384

SCALE = 32
HALVE_ABOVE = 1024

DRAW_BOUNDS = (1, 16, 32, 64, 128)
PAIR_PRIOR_NO_SLOTS = (29, 1, 1, 1)
PAIR_PRIOR_SLOTS = (4, 1, 1, 28)
PAIR_PRIOR_OTHER = (8, 8, 8, 8)
FLAG_PRIOR = (16, 16)
VALUE_PRIOR = 16
# Rows are draw buckets 0..5, columns are NONE, ALL, MIXED.
MODE_PRIOR = (
    (56, 6, 2),
    (16, 1, 47),
    (2, 1, 61),
    (1, 3, 60),
    (1, 24, 39),
    (1, 58, 5),
)
K_PEAK = 32
K_MAX_SHIFT = 5
KEY_SLOT = 1


def draw_bucket(draw: int) -> int:
    return sum(draw >= bound for bound in DRAW_BOUNDS)


def pair_prior(first_n: int, second_n: int) -> tuple[int, ...]:
    if first_n == 0 and second_n == 0:
        return PAIR_PRIOR_NO_SLOTS
    if first_n > 0 and second_n > 0:
        return PAIR_PRIOR_SLOTS
    return PAIR_PRIOR_OTHER


def k_prior(draw: int, n: int) -> list[int]:
    """Prior for symbol ``k - 1`` of a MIXED pool with ``n > 2`` slots."""

    expected = 1 if draw == 0 else min(n - 1, max(1, (draw + 8) // 16))
    return [
        K_PEAK >> min(abs(symbol - (expected - 1)), K_MAX_SHIFT)
        for symbol in range(n - 1)
    ]


def status_context(status_count: int, mode: int, previous_na: int, key_owned: bool) -> int:
    if mode == v1.MODE_NA:
        return previous_na
    if mode == v1.MODE_NONE:
        return status_count
    if mode == v1.MODE_MIXED:
        return status_count + (2 if key_owned else 1)
    return status_count + 3


def status_prior(status_count: int, mode: int, previous_na: int, key_owned: bool) -> list[int]:
    if mode == v1.MODE_NA:
        prior = [2] * status_count
        prior[previous_na] = 32
    elif mode == v1.MODE_NONE or (mode == v1.MODE_MIXED and not key_owned):
        prior = [1] * status_count
        prior[0] = 64
    elif mode == v1.MODE_MIXED:
        prior = [1] * status_count
        prior[0] = 4
        prior[1] = 32
    else:
        prior = [2] * status_count
        prior[min(2, status_count - 1)] = 32
    return prior


class _Counts:
    """Per-message adaptive counts of format 2.

    ``f[i] = a[i] + 32 * n[i]`` over the first ``len(a)`` symbols of the
    table.  After an update the whole table is halved when ``sum(n)`` exceeds
    1024, whatever the prior was.
    """

    def __init__(self) -> None:
        self._tables: dict[tuple[str, object], list[int]] = {}

    def _table(self, field: str, context: object, size: int) -> list[int]:
        key = (field, context)
        table = self._tables.get(key)
        if table is None:
            table = [0] * size
            self._tables[key] = table
        elif len(table) != size:
            raise CodecError("context alphabet size changed")
        return table

    @staticmethod
    def _update(table: list[int], symbol: int) -> None:
        table[symbol] += 1
        if sum(table) > HALVE_ABOVE:
            table[:] = [count >> 1 for count in table]

    def encode(self, coder: RangeEncoder, field: str, context: object,
               prior: Sequence[int], symbol: int, size: int | None = None) -> None:
        table = self._table(field, context, len(prior) if size is None else size)
        if not 0 <= symbol < len(prior) <= len(table):
            raise CodecError("adaptive symbol is out of range")
        frequencies = [base + SCALE * count for base, count in zip(prior, table)]
        coder.encode(sum(frequencies[:symbol]), frequencies[symbol], sum(frequencies))
        self._update(table, symbol)

    def decode(self, coder: RangeDecoder, field: str, context: object,
               prior: Sequence[int], size: int | None = None) -> int:
        table = self._table(field, context, len(prior) if size is None else size)
        if not 0 < len(prior) <= len(table):
            raise CodecError("adaptive alphabet is invalid")
        frequencies = [base + SCALE * count for base, count in zip(prior, table)]
        value = coder.get_freq(sum(frequencies))
        cumulative = 0
        for symbol, frequency in enumerate(frequencies):
            if value < cumulative + frequency:
                coder.decode(cumulative, frequency)
                self._update(table, symbol)
                return symbol
            cumulative += frequency
        raise CodecError("adaptive symbol is out of range")


class _Values:
    """Surjective draw-value model with one context."""

    def __init__(self, t: int) -> None:
        self.seen = [False] * t
        self.nseen = 0
        self.flags = [0, 0]
        self.counts = [0] * t

    def _flag_frequencies(self) -> list[int]:
        return [base + SCALE * count for base, count in zip(FLAG_PRIOR, self.flags)]

    def _after_flag(self, novel: int) -> None:
        self.flags[novel] += 1
        if sum(self.flags) > HALVE_ABOVE:
            self.flags = [count >> 1 for count in self.flags]

    def _after_value(self, symbol: int) -> None:
        self.counts[symbol] += 1
        if sum(self.counts) > HALVE_ABOVE:
            self.counts = [count >> 1 for count in self.counts]

    def _old_frequencies(self) -> list[int]:
        return [
            VALUE_PRIOR + SCALE * count if present else 0
            for present, count in zip(self.seen, self.counts)
        ]

    def encode(self, coder: RangeEncoder, symbol: int, remaining: int) -> None:
        unseen = len(self.seen) - self.nseen
        if remaining < unseen:
            raise CodecError("value rem cannot cover unseen symbols")
        novel = not self.seen[symbol]
        if remaining == unseen:
            if not novel:
                raise CodecError("forced novel value was already seen")
        elif unseen != 0:
            frequencies = self._flag_frequencies()
            coder.encode(frequencies[0] if novel else 0, frequencies[int(novel)], sum(frequencies))
            self._after_flag(int(novel))
        if novel:
            unshown = [index for index, present in enumerate(self.seen) if not present]
            encode_uniform(coder, unshown.index(symbol), len(unshown))
            self.seen[symbol] = True
            self.nseen += 1
        else:
            frequencies = self._old_frequencies()
            coder.encode(sum(frequencies[:symbol]), frequencies[symbol], sum(frequencies))
        self._after_value(symbol)

    def decode(self, coder: RangeDecoder, remaining: int) -> int:
        unseen = len(self.seen) - self.nseen
        if remaining < unseen:
            raise CodecError("value rem cannot cover unseen symbols")
        if remaining == unseen:
            novel = True
        elif unseen == 0:
            novel = False
        else:
            frequencies = self._flag_frequencies()
            novel = coder.get_freq(sum(frequencies)) >= frequencies[0]
            coder.decode(frequencies[0] if novel else 0, frequencies[int(novel)])
            self._after_flag(int(novel))
        if novel:
            unshown = [index for index, present in enumerate(self.seen) if not present]
            symbol = unshown[decode_uniform(coder, len(unshown))]
            self.seen[symbol] = True
            self.nseen += 1
        else:
            frequencies = self._old_frequencies()
            value = coder.get_freq(sum(frequencies))
            cumulative = 0
            for symbol, frequency in enumerate(frequencies):
                if value < cumulative + frequency:
                    coder.decode(cumulative, frequency)
                    break
                cumulative += frequency
            else:
                raise CodecError("value symbol is out of range")
        self._after_value(symbol)
        return symbol


def _view(catalog: dict[str, Any]) -> Any:
    view = v1._catalog(catalog)
    if len(view.ordinary) > MAX_ORDINARY or view.params["max_n"] > MAX_N:
        raise CodecError("catalog exceeds format 2 limits")
    return view


def _write_varint(value: int) -> bytes:
    output = bytearray()
    while value >= 0x80:
        output.append(0x80 | (value & 0x7F))
        value >>= 7
    output.append(value)
    return bytes(output)


def _read_header(raw: bytes) -> tuple[int, int]:
    """Return ``(catalog_id, header_length)``; the check field is included."""

    if len(raw) < MIN_WIRE_BYTES or raw[0] != FORMAT_VERSION:
        raise CodecError("wire format version is unsupported")
    value = 0
    for index in range(3):
        position = 1 + index
        if position >= len(raw):
            raise CodecError("wire header is truncated")
        byte = raw[position]
        value |= (byte & 0x7F) << (7 * index)
        if byte < 0x80:
            if (index > 0 and byte == 0) or not 1 <= value <= 0xFFFF:
                raise CodecError("wire catalog id is invalid")
            if len(raw) < position + 1 + CHECK_BYTES:
                raise CodecError("wire header is truncated")
            return value, position + 1 + CHECK_BYTES
    raise CodecError("wire catalog id is invalid")


def wire_catalog_id(wire: bytes) -> int:
    return _read_header(bytes(wire))[0]


def _check(prefix: bytes, payload: bytes) -> bytes:
    """The low 24 bits of the IEEE CRC-32, big endian."""

    return (zlib.crc32(HEADER_DOMAIN + prefix + payload) & 0xFFFFFF).to_bytes(CHECK_BYTES, "big")


def _write_payload(view: Any, width: int, statuses: list[int], draws: list[int],
                   subsets: list[list[int]], backgrounds: list[int] | None) -> tuple[bytes, dict[str, Any]]:
    coder = RangeEncoder()
    counts = _Counts()
    trace: dict[str, Any] = {}
    ordinary = view.ordinary
    count = len(ordinary)
    modes = v1._slot_modes(view, subsets)

    # P0 width
    if width == view.default_width:
        encode_uniform(coder, 0, 2)
    else:
        encode_uniform(coder, 1, 2)
        for shift in range(10, -1, -1):
            encode_uniform(coder, (width - v1.MIN_WIDTH) >> shift & 1, 2)

    # P1 draw_present
    nonzero = [index for index, value in enumerate(draws) if value]
    encode_uniform(coder, int(bool(nonzero)), 2)
    if nonzero:
        # P2 pair states
        states = [((draws[first] != 0) << 1) | (draws[first + 1] != 0)
                  for first in range(0, count - 1, 2)]
        previous = 0
        for pair, state in enumerate(states):
            first_n, second_n = ordinary[pair * 2]["n"], ordinary[pair * 2 + 1]["n"]
            shape = (int(first_n > 0) << 1) | int(second_n > 0)
            counts.encode(coder, "P2", (shape, previous), pair_prior(first_n, second_n), state)
            previous = state
        # P3 singleton
        if count % 2:
            encode_uniform(coder, int(bool(draws[-1])), 2)
        # P4 alphabet size, P5 alphabet
        alphabet = sorted(set(draws[index] for index in nonzero))
        t = len(alphabet)
        encode_uniform(coder, t - 1, len(nonzero))
        maximum = alphabet[-1]
        if maximum > v1.ALPHABET_MAX_BOUND:
            raise CodecError("alphabet maximum exceeds the hard bound")
        combination_length = (v1._path_length(alphabet, 0, None)
                              if maximum <= view.params["alphabet_max_bound"] else None)
        delta_length = v1._path_length(alphabet, 1, None)
        path = 0 if combination_length is not None and combination_length <= delta_length else 1
        trace["alphabet_path"] = "combination" if path == 0 else "delta"
        encode_uniform(coder, path, 2)
        v1._encode_alphabet_path(coder, alphabet, path, None)
        index_of = {value: index for index, value in enumerate(alphabet)}
        # P6 override flags
        eligible = [pair for pair, state in enumerate(states) if state == 3]
        override = [pair for pair in eligible if draws[pair * 2] != draws[pair * 2 + 1]]
        previous = 0
        for pair in eligible:
            flag = int(draws[pair * 2] != draws[pair * 2 + 1])
            counts.encode(coder, "P6", previous, FLAG_PRIOR, flag)
            previous = flag
        # P7 values: anchors in pair order, the singleton, then overrides
        items: list[int] = []
        for pair, state in enumerate(states):
            if state & 2:
                items.append(pair * 2)
            elif state & 1:
                items.append(pair * 2 + 1)
        if count % 2 and draws[-1]:
            items.append(count - 1)
        items.extend(pair * 2 + 1 for pair in override)
        values = _Values(t)
        for position, index in enumerate(items):
            values.encode(coder, index_of[draws[index]], len(items) - position)

    # P8 mode
    for pool, draw, mode in zip(ordinary, draws, modes):
        if pool["n"]:
            counts.encode(coder, "P8", draw_bucket(draw), MODE_PRIOR[draw_bucket(draw)], mode)
    # P9 k
    size = view.params["max_n"] - 1
    for pool, draw, mode, selected in zip(ordinary, draws, modes, subsets):
        if mode == v1.MODE_MIXED and pool["n"] > 2:
            counts.encode(coder, "P9", draw_bucket(draw), k_prior(draw, pool["n"]),
                          len(selected) - 1, size)
    # P10 slot subsets
    for pool, mode, selected in zip(ordinary, modes, subsets):
        if mode == v1.MODE_MIXED:
            v1._encode_subset(coder, pool["n"], selected, None)
    # P11 status
    previous_na = 0
    for mode, selected, status in zip(modes, subsets, statuses):
        key_owned = KEY_SLOT in selected
        counts.encode(coder, "P11",
                      status_context(view.status_count, mode, previous_na, key_owned),
                      status_prior(view.status_count, mode, previous_na, key_owned), status)
        if mode == v1.MODE_NA:
            previous_na = status
    # P12 background
    if backgrounds is None:
        state = 0
    elif not any(backgrounds):
        state = 1
    elif all(backgrounds):
        state = 2
    else:
        state = 3
    encode_uniform(coder, state >> 1, 2)
    encode_uniform(coder, state & 1, 2)
    if state == 3:
        selected = [index for index, value in enumerate(backgrounds or []) if value]
        encode_uniform(coder, len(selected) - 1, len(view.background) - 1)
        v1._encode_subset(coder, len(view.background), selected, None)
    trace["background_state"] = state
    return coder.finish_trimmed(), trace


def encode_with_trace(code: str | list[Any], catalog: dict[str, Any], *,
                      target_width: int | None = None) -> tuple[bytes, dict[str, Any]]:
    view = _view(catalog)
    width = view.default_width if target_width is None else target_width
    if isinstance(width, bool) or not isinstance(width, int) or not v1.MIN_WIDTH <= width <= v1.MAX_WIDTH:
        raise CodecError("width is invalid")
    statuses, draws, subsets, backgrounds = v1._parse_rows(code, view, width)
    try:
        payload, trace = _write_payload(view, width, statuses, draws, subsets, backgrounds)
    except RangeCoderError as error:
        raise CodecError("rows cannot be encoded") from error
    prefix = bytes((FORMAT_VERSION,)) + _write_varint(view.catalog_id)
    wire = prefix + _check(prefix, payload) + payload
    if len(wire) > MAX_WIRE_BYTES:
        raise CodecError("wire exceeds resource limit")
    return wire, trace


def encode(code: str | list[Any], catalog: dict[str, Any], *, target_width: int | None = None) -> bytes:
    return encode_with_trace(code, catalog, target_width=target_width)[0]


def _read_payload(payload: bytes, view: Any) -> tuple[int, list[int], list[int], list[list[int]], list[int] | None]:
    coder = RangeDecoder(payload)
    counts = _Counts()
    ordinary = view.ordinary
    count = len(ordinary)

    width_override = decode_uniform(coder, 2)
    width = view.default_width
    if width_override:
        width = v1.MIN_WIDTH + sum(decode_uniform(coder, 2) << shift for shift in range(10, -1, -1))
        if not v1.MIN_WIDTH <= width <= v1.MAX_WIDTH or width == view.default_width:
            raise CodecError("width override is invalid")

    draws = [0] * count
    if decode_uniform(coder, 2):
        states: list[int] = []
        previous = 0
        for pair in range(count // 2):
            first_n, second_n = ordinary[pair * 2]["n"], ordinary[pair * 2 + 1]["n"]
            shape = (int(first_n > 0) << 1) | int(second_n > 0)
            previous = counts.decode(coder, "P2", (shape, previous), pair_prior(first_n, second_n))
            states.append(previous)
        singleton = decode_uniform(coder, 2) if count % 2 else 0
        nonzero_count = sum((state >> 1) + (state & 1) for state in states) + singleton
        if not nonzero_count:
            raise CodecError("draw_present encodes no draw")
        t = decode_uniform(coder, nonzero_count) + 1
        if decode_uniform(coder, 2) == 0:
            maximum = v1._read_gamma(coder)
            if maximum > view.params["alphabet_max_bound"] or t > maximum:
                raise CodecError("alphabet maximum is invalid")
            selected = v1._decode_subset(coder, maximum - 1, t - 1, None)
            alphabet = [value + 1 for value in selected] + [maximum]
        else:
            alphabet = []
            running = 0
            for _ in range(t):
                running += v1._read_gamma(coder)
                if running > v1.ALPHABET_MAX_BOUND:
                    raise CodecError("alphabet maximum exceeds the hard bound")
                alphabet.append(running)
        if len(alphabet) != t or alphabet[-1] > v1.ALPHABET_MAX_BOUND:
            raise CodecError("alphabet is invalid")
        eligible = [pair for pair, state in enumerate(states) if state == 3]
        override: list[int] = []
        previous = 0
        for pair in eligible:
            previous = counts.decode(coder, "P6", previous, FLAG_PRIOR)
            if previous:
                override.append(pair)
        items: list[int] = []
        for pair, state in enumerate(states):
            if state & 2:
                items.append(pair * 2)
            elif state & 1:
                items.append(pair * 2 + 1)
        if singleton:
            items.append(count - 1)
        anchors = len(items)
        items.extend(pair * 2 + 1 for pair in override)
        values = _Values(t)
        symbols = [values.decode(coder, len(items) - position) for position in range(len(items))]
        for index, symbol in zip(items[:anchors], symbols):
            draws[index] = alphabet[symbol]
        for pair in eligible:
            draws[pair * 2 + 1] = draws[pair * 2]
        for index, symbol in zip(items[anchors:], symbols[anchors:]):
            if alphabet[symbol] == draws[index - 1]:
                raise CodecError("draw override must differ from anchor")
            draws[index] = alphabet[symbol]

    modes: list[int] = []
    for pool, draw in zip(ordinary, draws):
        if pool["n"] == 0:
            modes.append(v1.MODE_NA)
            continue
        mode = counts.decode(coder, "P8", draw_bucket(draw), MODE_PRIOR[draw_bucket(draw)])
        if mode == v1.MODE_MIXED and pool["n"] <= 1:
            raise CodecError("one-slot pool cannot be MIXED")
        modes.append(mode)
    size = view.params["max_n"] - 1
    sizes: list[int] = []
    for pool, draw, mode in zip(ordinary, draws, modes):
        if mode != v1.MODE_MIXED:
            sizes.append(pool["n"] if mode == v1.MODE_ALL else 0)
        elif pool["n"] == 2:
            sizes.append(1)
        else:
            sizes.append(1 + counts.decode(coder, "P9", draw_bucket(draw),
                                           k_prior(draw, pool["n"]), size))
    subsets: list[list[int]] = []
    for pool, mode, k in zip(ordinary, modes, sizes):
        if mode == v1.MODE_MIXED:
            subsets.append(v1._decode_subset(coder, pool["n"], k, None))
        else:
            subsets.append(list(range(k)))
    statuses: list[int] = []
    previous_na = 0
    for mode, selected in zip(modes, subsets):
        key_owned = KEY_SLOT in selected
        status = counts.decode(coder, "P11",
                               status_context(view.status_count, mode, previous_na, key_owned),
                               status_prior(view.status_count, mode, previous_na, key_owned))
        statuses.append(status)
        if mode == v1.MODE_NA:
            previous_na = status
    background_state = (decode_uniform(coder, 2) << 1) | decode_uniform(coder, 2)
    if background_state == 0:
        backgrounds = None
    elif background_state == 1:
        backgrounds = [0] * len(view.background)
    elif background_state == 2:
        backgrounds = [1] * len(view.background)
    else:
        total = len(view.background)
        if total < 2:
            raise CodecError("mixed background is not mixed")
        k = decode_uniform(coder, total - 1) + 1
        chosen = set(v1._decode_subset(coder, total, k, None))
        backgrounds = [int(index in chosen) for index in range(total)]
    return width, statuses, draws, subsets, backgrounds


def decode(wire: bytes | bytearray | memoryview, catalog: dict[str, Any]) -> str:
    if not isinstance(wire, (bytes, bytearray, memoryview)):
        raise TypeError("wire must be bytes")
    raw = bytes(wire)
    if not MIN_WIRE_BYTES <= len(raw) <= MAX_WIRE_BYTES:
        raise CodecError("wire length is invalid")
    catalog_id, header = _read_header(raw)
    payload = raw[header:]
    if raw[header - CHECK_BYTES:header] != _check(raw[:header - CHECK_BYTES], payload):
        raise CodecError("wire check does not match")
    view = _view(catalog)
    if catalog_id != view.catalog_id:
        raise CodecError("wire catalog does not match")
    try:
        width, statuses, draws, subsets, backgrounds = _read_payload(payload, view)
    except RangeCoderError as error:
        raise CodecError("wire payload is invalid") from error
    rows: list[list[Any]] = []
    for index, pool in enumerate(view.ordinary):
        row: list[Any] = [pool["key"], draws[index], statuses[index]]
        if subsets[index]:
            points = v1._slot_points(pool, width, view.scale)
            row.extend(("", [coordinate for slot in subsets[index] for coordinate in points[slot]]))
        rows.append(row)
    if backgrounds is not None:
        rows.extend([[pool["key"], value] for pool, value in zip(view.background, backgrounds)])
    code = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
    try:
        canonical = encode(code, catalog, target_width=width)
    except CodecError as error:
        raise CodecError("wire is not canonical C2") from error
    if canonical != raw:
        raise CodecError("wire is not canonical C2")
    return code


__all__ = [
    "CodecError",
    "DRAW_BOUNDS",
    "FORMAT_VERSION",
    "HEADER_DOMAIN",
    "MAX_N",
    "MAX_ORDINARY",
    "decode",
    "encode",
    "encode_with_trace",
    "wire_catalog_id",
]
