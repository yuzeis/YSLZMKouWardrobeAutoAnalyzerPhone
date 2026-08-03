"""Bit-exact reference oracle for the frozen C1-D2-OE-v1 codec 4.

This module deliberately has no Android dependency.  It accepts only the
canonical import JSON shape and rejects a wire unless re-encoding produces the
same bytes.
"""
from __future__ import annotations

import hashlib
import json
import re
import zlib
from dataclasses import dataclass
from math import comb, factorial
from pathlib import Path
from typing import Any, Sequence


HEADER_DOMAIN = b"YSLZM-WIRE-H1"
CODEC_ID = 4
MAX_SAFE_INTEGER = 9_007_199_254_740_991
MIN_WIDTH = 120
MAX_WIDTH = 1200
MAX_WIRE_BYTES = 16 * 1024 * 1024


class CodecError(ValueError):
    pass


class _BitWriter:
    def __init__(self) -> None:
        self.bits: list[int] = []

    @property
    def position(self) -> int:
        return len(self.bits)

    def write(self, value: int, width: int) -> None:
        if not isinstance(value, int) or isinstance(value, bool) or width < 0:
            raise CodecError("invalid bit field")
        if value < 0 or value.bit_length() > width:
            raise CodecError("bit field is out of range")
        self.bits.extend((value >> shift) & 1 for shift in range(width - 1, -1, -1))

    def finish(self) -> tuple[bytes, int]:
        padding = (-len(self.bits)) % 8
        self.bits.extend([0] * padding)
        return (
            bytes(sum(self.bits[i + bit] << (7 - bit) for bit in range(8))
                  for i in range(0, len(self.bits), 8)),
            padding,
        )


class _BitReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.position = 0

    def read(self, width: int) -> int:
        if width < 0 or self.position + width > len(self.data) * 8:
            raise CodecError("payload ended early")
        value = 0
        for _ in range(width):
            value = (value << 1) | ((self.data[self.position // 8] >>
                                     (7 - self.position % 8)) & 1)
            self.position += 1
        return value

    def require_zero_padding(self) -> None:
        remaining = len(self.data) * 8 - self.position
        if remaining >= 8 or self.read(remaining) != 0:
            raise CodecError("payload has non-canonical trailing bits")


def _write_truncated(writer: _BitWriter, value: int, count: int) -> None:
    if count <= 0 or not 0 <= value < count:
        raise CodecError("truncated value is out of range")
    if count == 1:
        return
    width = count.bit_length() - 1
    threshold = (1 << (width + 1)) - count
    writer.write(value if value < threshold else value + threshold,
                 width if value < threshold else width + 1)


def _read_truncated(reader: _BitReader, count: int) -> int:
    if count <= 0:
        raise CodecError("invalid truncated range")
    if count == 1:
        return 0
    width = count.bit_length() - 1
    threshold = (1 << (width + 1)) - count
    prefix = reader.read(width)
    return prefix if prefix < threshold else ((prefix << 1) | reader.read(1)) - threshold


def _truncated_length(value: int, count: int) -> int:
    if count <= 0 or not 0 <= value < count:
        raise CodecError("truncated value is out of range")
    if count == 1:
        return 0
    width = count.bit_length() - 1
    return width if value < (1 << (width + 1)) - count else width + 1


def _rank_combination(n: int, k: int, selected: Sequence[int]) -> int:
    if not 0 <= k <= n or len(selected) != k or list(selected) != sorted(set(selected)):
        raise CodecError("invalid combination")
    rank, previous = 0, -1
    for position, current in enumerate(selected):
        if not previous < current < n:
            raise CodecError("invalid combination")
        remaining = k - position
        # Hockey-stick identity: skip the whole gap without iterating to `current`.
        rank += comb(n - previous - 1, remaining) - comb(n - current, remaining)
        previous = current
    return rank


def _unrank_combination(n: int, k: int, rank: int) -> list[int]:
    total = comb(n, k) if 0 <= k <= n else 0
    if not 0 <= rank < total:
        raise CodecError("combination rank is out of range")
    selected: list[int] = []
    previous = -1
    for position in range(k):
        remaining = k - position
        base = comb(n - previous - 1, remaining)
        low, high = previous + 1, n - remaining
        # Find the greatest candidate whose preceding block sum is <= rank.
        while low <= high:
            middle = (low + high) // 2
            skipped = base - comb(n - middle, remaining)
            if skipped <= rank:
                candidate = middle
                low = middle + 1
            else:
                high = middle - 1
        skipped = base - comb(n - candidate, remaining)
        rank -= skipped
        selected.append(candidate)
        previous = candidate
    if rank != 0:
        raise CodecError("combination rank has a remainder")
    return selected


def _write_gamma(writer: _BitWriter, value: int) -> None:
    if not 1 <= value <= MAX_SAFE_INTEGER:
        raise CodecError("draw count exceeds safe integer range")
    width = value.bit_length() - 1
    writer.write(0, width)
    writer.write(value, width + 1)


def _read_gamma(reader: _BitReader) -> int:
    zeros = 0
    while reader.read(1) == 0:
        zeros += 1
        if zeros > 52:
            raise CodecError("gamma value exceeds safe integer range")
    value = (1 << zeros) | reader.read(zeros)
    if value > MAX_SAFE_INTEGER:
        raise CodecError("draw count exceeds safe integer range")
    return value


def _write_subset(writer: _BitWriter, n: int, selected: Sequence[int]) -> None:
    k = len(selected)
    _rank_combination(n, k, selected)
    if n == 0:
        return
    if k == 0:
        writer.write(0, 2)
        return
    if k == n:
        writer.write(1, 2)
        return
    writer.write(1, 1)
    rank, count = _rank_combination(n, k, selected), comb(n, k)
    compact = _truncated_length(k - 1, n - 1) + _truncated_length(rank, count)
    if compact <= n:
        writer.write(0, 1)
        _write_truncated(writer, k - 1, n - 1)
        _write_truncated(writer, rank, count)
    else:
        writer.write(1, 1)
        bitmap = sum(1 << (n - index - 1) for index in selected)
        writer.write(bitmap, n)


def _read_subset(reader: _BitReader, n: int) -> list[int]:
    if n == 0:
        return []
    if reader.read(1) == 0:
        return [] if reader.read(1) == 0 else list(range(n))
    if reader.read(1) == 0:
        k = _read_truncated(reader, n - 1) + 1
        return _unrank_combination(n, k, _read_truncated(reader, comb(n, k)))
    bitmap = reader.read(n)
    selected = [i for i in range(n) if bitmap & (1 << (n - i - 1))]
    if not selected or len(selected) == n:
        raise CodecError("raw subset bitmap encodes NONE or ALL")
    return selected


def _rank_histogram(counts: Sequence[int], pool_count: int, status_count: int) -> int:
    if len(counts) != status_count or sum(counts) != pool_count or any(v < 0 for v in counts):
        raise CodecError("invalid status histogram")
    rank, remaining = 0, pool_count
    for status in range(status_count - 1):
        for value in range(counts[status]):
            rank += comb(remaining - value + status_count - status - 2,
                         status_count - status - 2)
        remaining -= counts[status]
    return rank


def _unrank_histogram(pool_count: int, status_count: int, rank: int) -> list[int]:
    if not 0 <= rank < comb(pool_count + status_count - 1, status_count - 1):
        raise CodecError("status histogram rank is out of range")
    counts, remaining = [], pool_count
    for status in range(status_count - 1):
        for value in range(remaining + 1):
            block = comb(remaining - value + status_count - status - 2,
                         status_count - status - 2)
            if rank < block:
                counts.append(value)
                remaining -= value
                break
            rank -= block
    counts.append(remaining)
    if rank:
        raise CodecError("status histogram rank has a remainder")
    return counts


def _permutations(counts: Sequence[int]) -> int:
    value = factorial(sum(counts))
    for count in counts:
        value //= factorial(count)
    return value


def _rank_sequence(statuses: Sequence[int], counts: Sequence[int]) -> int:
    remaining, rank = list(counts), 0
    for status in statuses:
        if not 0 <= status < len(remaining) or remaining[status] <= 0:
            raise CodecError("status sequence disagrees with histogram")
        for candidate in range(status):
            if remaining[candidate]:
                remaining[candidate] -= 1
                rank += _permutations(remaining)
                remaining[candidate] += 1
        remaining[status] -= 1
    if any(remaining):
        raise CodecError("status sequence did not consume histogram")
    return rank


def _unrank_sequence(counts: Sequence[int], rank: int) -> list[int]:
    if not 0 <= rank < _permutations(counts):
        raise CodecError("status sequence rank is out of range")
    remaining, output = list(counts), []
    for _ in range(sum(counts)):
        for candidate, count in enumerate(remaining):
            if not count:
                continue
            remaining[candidate] -= 1
            block = _permutations(remaining)
            if rank < block:
                output.append(candidate)
                break
            rank -= block
            remaining[candidate] += 1
        else:
            raise CodecError("status sequence cannot be restored")
    if rank or any(remaining):
        raise CodecError("status sequence has a remainder")
    return output


@dataclass(frozen=True)
class _Catalog:
    catalog_id: str
    default_width: int
    status_count: int
    scale: int
    ordinary: tuple[dict[str, Any], ...]
    background: tuple[dict[str, Any], ...]


def _content_hash(catalog: dict[str, Any]) -> str:
    copy = dict(catalog)
    copy["content_sha256"] = ""
    return hashlib.sha256(json.dumps(copy, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def _catalog(catalog: dict[str, Any]) -> _Catalog:
    if not isinstance(catalog, dict):
        raise CodecError("catalog root is invalid")
    catalog_id = catalog.get("catalog_id")
    if not isinstance(catalog_id, str) or re.fullmatch(r"[0-9]{8}", catalog_id) is None:
        raise CodecError("catalog_id is invalid")
    values = (catalog.get("default_width"), catalog.get("status_count"), catalog.get("scale"))
    if any(isinstance(v, bool) or not isinstance(v, int) for v in values):
        raise CodecError("catalog scalar is invalid")
    width, status_count, scale = values
    if not MIN_WIDTH <= width <= MAX_WIDTH or status_count <= 0 or scale <= 0:
        raise CodecError("catalog scalar is out of range")
    ordinary, background = catalog.get("ordinary"), catalog.get("background")
    if not isinstance(ordinary, list) or not isinstance(background, list):
        raise CodecError("catalog pool lists are invalid")
    keys: set[str] = set()
    for pool in ordinary:
        if not isinstance(pool, dict) or not isinstance(pool.get("key"), str) or pool["key"] in keys:
            raise CodecError("ordinary pool key is invalid")
        keys.add(pool["key"])
        if (not isinstance(pool.get("n"), int) or isinstance(pool["n"], bool)
                or pool["n"] < 0 or not isinstance(pool.get("source"), list)
                or len(pool["source"]) != 2 or not isinstance(pool.get("center_integer_pairs"), list)
                or len(pool["center_integer_pairs"]) != pool["n"]):
            raise CodecError("ordinary pool is invalid")
        if (any(isinstance(value, bool) or not isinstance(value, int) or value < 0
                for value in pool["source"])
                or any(not isinstance(center, list) or len(center) != 2
                       or any(isinstance(value, bool) or not isinstance(value, int)
                              or not 0 <= value <= scale for value in center)
                       for center in pool["center_integer_pairs"])):
            raise CodecError("ordinary pool coordinates are invalid")
    for pool in background:
        if not isinstance(pool, dict) or not isinstance(pool.get("key"), str) or pool["key"] in keys:
            raise CodecError("background pool key is invalid")
        keys.add(pool["key"])
    if catalog.get("content_sha256") != _content_hash(catalog):
        raise CodecError("catalog hash does not match")
    return _Catalog(catalog_id, width, status_count, scale, tuple(ordinary), tuple(background))


def load_catalog(path: Path | dict[str, Any]) -> dict[str, Any]:
    try:
        catalog = json.loads(path.read_text(encoding="utf-8")) if isinstance(path, Path) else json.loads(json.dumps(path))
    except (OSError, json.JSONDecodeError, TypeError) as error:
        raise CodecError("cannot read catalog") from error
    _catalog(catalog)
    return catalog


def _slot_points(pool: dict[str, Any], width: int, scale: int) -> list[tuple[int, int]]:
    source_width, source_height = pool["source"]
    if (isinstance(source_width, bool) or isinstance(source_height, bool)
            or not isinstance(source_width, int) or not isinstance(source_height, int)
            or source_width < 0 or source_height < 0):
        raise CodecError("pool source is invalid")
    marker = source_width // 20
    points = [
        ((2 * center[0] * width - marker * scale + scale) // (2 * scale),
         (2 * center[1] * source_height * width - marker * scale * source_width
          + scale * source_width) // (2 * scale * source_width))
        for center in pool["center_integer_pairs"]
    ] if source_width else ([] if not pool["center_integer_pairs"] else (_ for _ in ()).throw(CodecError("zero source width")))
    if len(points) != len(set(points)):
        raise CodecError("slot points are not unique")
    return points


def _parse_rows(code: str | list[Any], catalog: _Catalog, width: int) -> tuple[list[int], list[int], list[list[int]], list[int] | None]:
    if isinstance(code, str):
        try:
            rows = json.loads(code, parse_constant=lambda _: (_ for _ in ()).throw(CodecError("invalid number")))
        except (json.JSONDecodeError, CodecError) as error:
            raise CodecError("input JSON is invalid") from error
        if json.dumps(rows, ensure_ascii=False, separators=(",", ":")) != code:
            raise CodecError("input JSON is not canonical")
    else:
        rows = code
    if not isinstance(rows, list) or len(rows) not in (len(catalog.ordinary), len(catalog.ordinary) + len(catalog.background)):
        raise CodecError("input row count is invalid")
    statuses: list[int] = []
    draws: list[int] = []
    subsets: list[list[int]] = []
    for pool, row in zip(catalog.ordinary, rows):
        if not isinstance(row, list) or len(row) not in (3, 5) or row[0] != pool["key"]:
            raise CodecError("ordinary row is invalid")
        draw, status = row[1], row[2]
        if (isinstance(draw, bool) or not isinstance(draw, int) or not 0 <= draw <= MAX_SAFE_INTEGER
                or isinstance(status, bool) or not isinstance(status, int) or not 0 <= status < catalog.status_count):
            raise CodecError("ordinary values are invalid")
        points = _slot_points(pool, width, catalog.scale)
        selected: list[int] = []
        if len(row) == 5:
            if row[3] != "" or not isinstance(row[4], list) or not row[4] or len(row[4]) % 2:
                raise CodecError("coordinates are invalid")
            coords = [tuple(row[4][i:i + 2]) for i in range(0, len(row[4]), 2)]
            if any(any(isinstance(v, bool) or not isinstance(v, int) for v in p) for p in coords):
                raise CodecError("coordinates are invalid")
            try:
                selected = [points.index(point) for point in coords]
            except ValueError as error:
                raise CodecError("coordinate is not a catalog slot") from error
            if selected != sorted(set(selected)):
                raise CodecError("coordinates are not canonical")
        statuses.append(status)
        draws.append(draw)
        subsets.append(selected)
    backgrounds: list[int] | None = None
    if len(rows) != len(catalog.ordinary):
        backgrounds = []
        for pool, row in zip(catalog.background, rows[len(catalog.ordinary):]):
            if (not isinstance(row, list) or len(row) != 2 or row[0] != pool["key"]
                    or isinstance(row[1], bool) or row[1] not in (0, 1)):
                raise CodecError("background row is invalid")
            backgrounds.append(row[1])
    return statuses, draws, subsets, backgrounds


def _bcd(catalog_id: str) -> bytes:
    return bytes((int(catalog_id[i]) << 4) | int(catalog_id[i + 1]) for i in range(0, 8, 2))


def _decode_bcd(data: bytes) -> str:
    if len(data) != 4 or any((value >> 4) > 9 or (value & 15) > 9 for value in data):
        raise CodecError("catalog BCD is invalid")
    return "".join(str(nibble) for value in data for nibble in (value >> 4, value & 15))


def _mark(ledger: list[dict[str, int | str]], writer: _BitWriter, name: str, action: Any) -> None:
    start = writer.position
    action()
    ledger.append({"name": name, "start_bit": start, "end_bit": writer.position,
                   "bits": writer.position - start})


MODE_NONE = 0
MODE_ALL = 1
MODE_MIXED = 2
MODE_NA = 3


def _slot_modes(view: _Catalog, subsets: Sequence[Sequence[int]]) -> list[int]:
    modes: list[int] = []
    for pool, selected in zip(view.ordinary, subsets):
        n, k = pool["n"], len(selected)
        if n == 0:
            if selected:
                raise CodecError("zero-slot pool has an ownership subset")
            modes.append(MODE_NA)
        elif k == 0:
            modes.append(MODE_NONE)
        elif k == n:
            modes.append(MODE_ALL)
        elif n > 1:
            modes.append(MODE_MIXED)
        else:
            raise CodecError("one-slot pool cannot be MIXED")
    return modes


def _pair_buckets(modes: Sequence[int]) -> dict[tuple[int, int], list[int]]:
    buckets: dict[tuple[int, int], list[int]] = {}
    for pair, first in enumerate(range(0, len(modes) - 1, 2)):
        buckets.setdefault((modes[first], modes[first + 1]), []).append(pair)
    return {context: buckets[context] for context in sorted(buckets)}


def _mixed_subset_uses_compact(n: int, k: int, rank: int) -> bool:
    return _truncated_length(rank, comb(n, k)) <= n


def _write_statuses(writer: _BitWriter, ledger: list[dict[str, int | str]],
                    statuses: Sequence[int], status_count: int) -> None:
    pool_count = len(statuses)
    used = sorted(set(statuses))
    upper = min(pool_count, status_count)
    if (pool_count and not used) or len(used) > upper:
        raise CodecError("status alphabet is invalid")
    _mark(ledger, writer, "status_alphabet_size",
          lambda: _write_truncated(writer, len(used), upper + 1))
    _mark(ledger, writer, "status_alphabet_combination",
          lambda: _write_truncated(writer, _rank_combination(status_count, len(used), used),
                                    comb(status_count, len(used))))
    if not used:
        return
    counts = [statuses.count(status) for status in used]
    positive_count = comb(pool_count - 1, len(used) - 1)
    symbols = [used.index(status) for status in statuses]
    histogram_rank = _rank_histogram([count - 1 for count in counts],
                                     pool_count - len(used), len(used))
    sequence_rank = _rank_sequence(symbols, counts)
    direct_bits = sum(_truncated_length(symbol, len(used)) for symbol in symbols)
    ranked_bits = (_truncated_length(histogram_rank, positive_count)
                   + _truncated_length(sequence_rank, _permutations(counts)))
    use_direct = direct_bits <= ranked_bits  # Tie is direct.
    _mark(ledger, writer, "status_selector", lambda: writer.write(0 if use_direct else 1, 1))
    if use_direct:
        _mark(ledger, writer, "status_direct",
              lambda: [_write_truncated(writer, symbol, len(used)) for symbol in symbols])
    else:
        _mark(ledger, writer, "status_positive_histogram",
              lambda: _write_truncated(writer, histogram_rank, positive_count))
        _mark(ledger, writer, "status_multiset",
              lambda: _write_truncated(writer, sequence_rank, _permutations(counts)))


def _read_statuses(reader: _BitReader, pool_count: int, status_count: int) -> list[int]:
    upper = min(pool_count, status_count)
    used_count = _read_truncated(reader, upper + 1)
    if (pool_count and not used_count) or used_count > upper:
        raise CodecError("status alphabet size is invalid")
    used = _unrank_combination(status_count, used_count,
                               _read_truncated(reader, comb(status_count, used_count)))
    if not used:
        return []
    if reader.read(1) == 0:
        symbols = [_read_truncated(reader, used_count) for _ in range(pool_count)]
    else:
        counts = [value + 1 for value in _unrank_histogram(
            pool_count - used_count, used_count,
            _read_truncated(reader, comb(pool_count - 1, used_count - 1)))]
        symbols = _unrank_sequence(counts, _read_truncated(reader, _permutations(counts)))
    return [used[symbol] for symbol in symbols]


def _write_slots(writer: _BitWriter, ledger: list[dict[str, int | str]], view: _Catalog,
                 statuses: Sequence[int], subsets: Sequence[Sequence[int]]) -> list[int]:
    modes = _slot_modes(view, subsets)
    for status in range(view.status_count):
        indices = [index for index, pool in enumerate(view.ordinary)
                   if pool["n"] and statuses[index] == status]
        if not indices:
            continue
        values = [modes[index] for index in indices]
        counts = [values.count(mode) for mode in range(3)]
        _mark(ledger, writer, f"slot_mode_status_{status}",
              lambda counts=counts, values=values, q=len(indices): (
                  _write_truncated(writer, _rank_histogram(counts, q, 3), comb(q + 2, 2)),
                  _write_truncated(writer, _rank_sequence(values, counts), _permutations(counts))))
    for n in sorted({pool["n"] for pool in view.ordinary if pool["n"] > 1}):
        indices = [index for index, pool in enumerate(view.ordinary)
                   if pool["n"] == n and modes[index] == MODE_MIXED]
        if not indices:
            continue
        values = [len(subsets[index]) - 1 for index in indices]
        counts = [values.count(value) for value in range(n - 1)]
        _mark(ledger, writer, f"slot_mixed_k_n_{n}",
              lambda counts=counts, values=values, q=len(indices), n=n: (
                  _write_truncated(writer, _rank_histogram(counts, q, n - 1), comb(q + n - 2, n - 2)),
                  _write_truncated(writer, _rank_sequence(values, counts), _permutations(counts))))
        def write_ranks(indices: list[int] = indices, n: int = n) -> None:
            for index in indices:
                selected = subsets[index]
                k, rank, count = len(selected), _rank_combination(n, len(selected), selected), comb(n, len(selected))
                use_compact = _mixed_subset_uses_compact(n, k, rank)  # Tie is compact.
                writer.write(0 if use_compact else 1, 1)
                if use_compact:
                    _write_truncated(writer, rank, count)
                else:
                    writer.write(sum(1 << (n - slot - 1) for slot in selected), n)
        _mark(ledger, writer, f"slot_mixed_subsets_n_{n}", write_ranks)
    return modes


def _read_slots(reader: _BitReader, view: _Catalog, statuses: Sequence[int]) -> tuple[list[list[int]], list[int]]:
    subsets = [[] for _ in view.ordinary]
    modes = [MODE_NA if pool["n"] == 0 else MODE_NONE for pool in view.ordinary]
    for status in range(view.status_count):
        indices = [index for index, pool in enumerate(view.ordinary)
                   if pool["n"] and statuses[index] == status]
        if not indices:
            continue
        q = len(indices)
        counts = _unrank_histogram(q, 3, _read_truncated(reader, comb(q + 2, 2)))
        values = _unrank_sequence(counts, _read_truncated(reader, _permutations(counts)))
        for index, mode in zip(indices, values):
            if mode == MODE_MIXED and view.ordinary[index]["n"] <= 1:
                raise CodecError("one-slot pool cannot be MIXED")
            modes[index] = mode
            if mode == MODE_ALL:
                subsets[index] = list(range(view.ordinary[index]["n"]))
    for n in sorted({pool["n"] for pool in view.ordinary if pool["n"] > 1}):
        indices = [index for index, pool in enumerate(view.ordinary)
                   if pool["n"] == n and modes[index] == MODE_MIXED]
        if not indices:
            continue
        q = len(indices)
        counts = _unrank_histogram(q, n - 1, _read_truncated(reader, comb(q + n - 2, n - 2)))
        ks = [value + 1 for value in _unrank_sequence(counts, _read_truncated(reader, _permutations(counts)))]
        for index, k in zip(indices, ks):
            count = comb(n, k)
            if reader.read(1) == 0:
                selected = _unrank_combination(n, k, _read_truncated(reader, count))
            else:
                bitmap = reader.read(n)
                selected = [slot for slot in range(n) if bitmap & (1 << (n - slot - 1))]
                if len(selected) != k:
                    raise CodecError("raw MIXED subset disagrees with k")
            subsets[index] = selected
    return subsets, modes


def _encode_payload(view: _Catalog, width: int, statuses: list[int], draws: list[int],
                    subsets: list[list[int]], backgrounds: list[int] | None) -> tuple[bytes, list[dict[str, int | str]]]:
    writer, ledger = _BitWriter(), []
    _mark(ledger, writer, "width", lambda: (writer.write(0, 1) if width == view.default_width else (writer.write(1, 1), writer.write(width - MIN_WIDTH, 11))))
    _write_statuses(writer, ledger, statuses, view.status_count)
    modes = _write_slots(writer, ledger, view, statuses, subsets)
    nonzero = [index for index, value in enumerate(draws) if value]
    _mark(ledger, writer, "draw_present", lambda: writer.write(1 if nonzero else 0, 1))
    if nonzero:
        states = [(1 if draws[first] else 0) << 1 | (1 if draws[first + 1] else 0)
                  for first in range(0, len(draws) - 1, 2)]
        for context, pairs in _pair_buckets(modes).items():
            values = [states[pair] for pair in pairs]
            counts = [values.count(state) for state in range(4)]
            _mark(ledger, writer, f"draw_zero_pattern_context_{context[0]}_{context[1]}",
                  lambda values=values, counts=counts, q=len(pairs): (
                      _write_truncated(writer, _rank_histogram(counts, q, 4), comb(q + 3, 3)),
                      _write_truncated(writer, _rank_sequence(values, counts), _permutations(counts))))
        singleton = len(draws) % 2
        _mark(ledger, writer, "draw_singleton", lambda: writer.write(1 if singleton and draws[-1] else 0, singleton))
        alphabet = sorted(set(draws[index] for index in nonzero))
        t = len(alphabet)
        _mark(ledger, writer, "draw_alphabet_size", lambda: _write_truncated(writer, t - 1, len(nonzero)))
        deltas = [alphabet[0], *[b - a for a, b in zip(alphabet, alphabet[1:])]]
        delta_bits = sum(2 * value.bit_length() - 1 for value in deltas)
        maximum = alphabet[-1]
        rank = _rank_combination(maximum - 1, t - 1, [value - 1 for value in alphabet[:-1]])
        combo_bits = 2 * maximum.bit_length() - 1 + _truncated_length(rank, comb(maximum - 1, t - 1))
        bounded = combo_bits <= delta_bits
        _mark(ledger, writer, "draw_alphabet_selector", lambda: writer.write(1 if bounded else 0, 1))
        if bounded:
            _mark(ledger, writer, "draw_alphabet_combination", lambda: (_write_gamma(writer, maximum), _write_truncated(writer, rank, comb(maximum - 1, t - 1))))
        else:
            _mark(ledger, writer, "draw_alphabet_delta_gamma", lambda: [_write_gamma(writer, value) for value in deltas])
        index_of = {value: index for index, value in enumerate(alphabet)}
        anchors: list[int] = []
        eligible: list[int] = []
        for pair, state in enumerate(states):
            first = pair * 2
            if state & 2:
                anchors.append(index_of[draws[first]])
            elif state & 1:
                anchors.append(index_of[draws[first + 1]])
            if state == 3:
                eligible.append(pair)
        if singleton and draws[-1]:
            anchors.append(index_of[draws[-1]])
        anchor_counts = [anchors.count(symbol) for symbol in range(t)]
        histogram_rank = _rank_histogram(anchor_counts, len(anchors), t)
        sequence_rank = _rank_sequence(anchors, anchor_counts)
        direct_bits = sum(_truncated_length(symbol, t) for symbol in anchors)
        ranked_bits = (_truncated_length(histogram_rank, comb(len(anchors) + t - 1, t - 1))
                       + _truncated_length(sequence_rank, _permutations(anchor_counts)))
        use_direct = direct_bits <= ranked_bits  # Tie is direct.
        _mark(ledger, writer, "draw_anchor_selector", lambda: writer.write(0 if use_direct else 1, 1))
        if use_direct:
            _mark(ledger, writer, "draw_anchor_direct", lambda: [_write_truncated(writer, symbol, t) for symbol in anchors])
        else:
            _mark(ledger, writer, "draw_anchor_histogram", lambda: _write_truncated(
                writer, histogram_rank, comb(len(anchors) + t - 1, t - 1)))
            _mark(ledger, writer, "draw_anchor_multiset", lambda: _write_truncated(
                writer, sequence_rank, _permutations(anchor_counts)))
        overrides = [pair for pair in eligible if draws[pair * 2] != draws[pair * 2 + 1]]
        _mark(ledger, writer, "draw_override_count", lambda: _write_truncated(writer, len(overrides), len(eligible) + 1))
        _mark(ledger, writer, "draw_override_rank", lambda: _write_truncated(writer, _rank_combination(len(eligible), len(overrides), [eligible.index(pair) for pair in overrides]), comb(len(eligible), len(overrides))))
        _mark(ledger, writer, "draw_override_symbols", lambda: [_write_truncated(writer, index_of[draws[pair * 2 + 1]], t) for pair in overrides])
    if backgrounds is None:
        _mark(ledger, writer, "background_state", lambda: writer.write(0, 2))
    elif not any(backgrounds):
        _mark(ledger, writer, "background_state", lambda: writer.write(1, 2))
    elif all(backgrounds):
        _mark(ledger, writer, "background_state", lambda: writer.write(2, 2))
    else:
        _mark(ledger, writer, "background_state", lambda: writer.write(3, 2))
        selected = [index for index, value in enumerate(backgrounds) if value]
        sparse_bits = (_truncated_length(len(selected) - 1, len(backgrounds) - 1)
                       + _truncated_length(
                           _rank_combination(len(backgrounds), len(selected), selected),
                           comb(len(backgrounds), len(selected))))
        raw = len(backgrounds)
        use_raw = raw <= sparse_bits  # Tie is raw by contract.
        _mark(ledger, writer, "background_mixed_selector", lambda: writer.write(0 if use_raw else 1, 1))
        if use_raw:
            _mark(ledger, writer, "background_mixed_raw", lambda: [writer.write(value, 1) for value in backgrounds])
        else:
            _mark(ledger, writer, "background_mixed_sparse", lambda: (_write_truncated(writer, len(selected) - 1, len(backgrounds) - 1), _write_truncated(writer, _rank_combination(len(backgrounds), len(selected), selected), comb(len(backgrounds), len(selected)))))
    payload, padding = writer.finish()
    ledger.append({"name": "zero_padding", "start_bit": writer.position - padding,
                   "end_bit": writer.position, "bits": padding})
    return payload, ledger


def encode_with_ledger(code: str | list[Any], catalog: dict[str, Any], *, target_width: int | None = None) -> tuple[bytes, list[dict[str, int | str]]]:
    view = _catalog(catalog)
    width = view.default_width if target_width is None else target_width
    if isinstance(width, bool) or not isinstance(width, int) or not MIN_WIDTH <= width <= MAX_WIDTH:
        raise CodecError("width is invalid")
    statuses, draws, subsets, backgrounds = _parse_rows(code, view, width)
    payload, ledger = _encode_payload(view, width, statuses, draws, subsets, backgrounds)
    prefix = _bcd(view.catalog_id) + bytes((CODEC_ID,))
    crc = zlib.crc32(HEADER_DOMAIN + prefix + payload) & 0xffffffff
    wire = prefix + crc.to_bytes(4, "big") + payload
    if len(wire) > MAX_WIRE_BYTES:
        raise CodecError("wire exceeds resource limit")
    return wire, ledger


def encode(code: str | list[Any], catalog: dict[str, Any], *, target_width: int | None = None) -> bytes:
    return encode_with_ledger(code, catalog, target_width=target_width)[0]


def decode(wire: bytes | bytearray | memoryview, catalog: dict[str, Any]) -> str:
    if not isinstance(wire, (bytes, bytearray, memoryview)):
        raise TypeError("wire must be bytes")
    raw = bytes(wire)
    if not 9 <= len(raw) <= MAX_WIRE_BYTES:
        raise CodecError("wire length is invalid")
    if raw[4] != CODEC_ID:
        raise CodecError("wire codec is not codec4")
    if int.from_bytes(raw[5:9], "big") != zlib.crc32(HEADER_DOMAIN + raw[:5] + raw[9:]) & 0xffffffff:
        raise CodecError("wire CRC does not match")
    view = _catalog(catalog)
    if _decode_bcd(raw[:4]) != view.catalog_id:
        raise CodecError("wire catalog does not match")
    reader = _BitReader(raw[9:])
    width = view.default_width
    if reader.read(1):
        width = MIN_WIDTH + reader.read(11)
        if width > MAX_WIDTH or width == view.default_width:
            raise CodecError("width override is invalid")
    statuses = _read_statuses(reader, len(view.ordinary), view.status_count)
    subsets, modes = _read_slots(reader, view, statuses)
    draws = [0] * len(view.ordinary)
    if reader.read(1):
        states = [0] * (len(draws) // 2)
        for context, pairs in _pair_buckets(modes).items():
            q = len(pairs)
            counts = _unrank_histogram(q, 4, _read_truncated(reader, comb(q + 3, 3)))
            values = _unrank_sequence(counts, _read_truncated(reader, _permutations(counts)))
            for pair, state in zip(pairs, values):
                states[pair] = state
        singleton = reader.read(1) if len(draws) % 2 else 0
        nonzero_count = sum((state >> 1) + (state & 1) for state in states) + singleton
        if not nonzero_count:
            raise CodecError("D=1 encodes no draw")
        t = _read_truncated(reader, nonzero_count) + 1
        bounded = reader.read(1)
        if bounded:
            maximum = _read_gamma(reader)
            if maximum < t:
                raise CodecError("draw alphabet maximum is too small")
            alphabet = [value + 1 for value in _unrank_combination(
                maximum - 1, t - 1,
                _read_truncated(reader, comb(maximum - 1, t - 1)))] + [maximum]
        else:
            alphabet = []
            previous = 0
            for _ in range(t):
                previous += _read_gamma(reader)
                if previous > MAX_SAFE_INTEGER:
                    raise CodecError("draw alphabet exceeds safe integer range")
                alphabet.append(previous)
        if len(alphabet) != t or alphabet != sorted(set(alphabet)):
            raise CodecError("draw alphabet is invalid")
        anchor_positions: list[int] = []
        eligible: list[int] = []
        for pair, state in enumerate(states):
            first = pair * 2
            if state & 2:
                anchor_positions.append(first)
            elif state & 1:
                anchor_positions.append(first + 1)
            if state == 3:
                eligible.append(pair)
        if singleton:
            anchor_positions.append(len(draws) - 1)
        if reader.read(1) == 0:
            anchors = [_read_truncated(reader, t) for _ in anchor_positions]
        else:
            anchor_counts = _unrank_histogram(len(anchor_positions), t, _read_truncated(
                reader, comb(len(anchor_positions) + t - 1, t - 1)))
            anchors = _unrank_sequence(anchor_counts, _read_truncated(reader, _permutations(anchor_counts)))
        for index, symbol in zip(anchor_positions, anchors):
            draws[index] = alphabet[symbol]
        for pair in eligible:
            draws[pair * 2 + 1] = draws[pair * 2]
        override_count = _read_truncated(reader, len(eligible) + 1)
        override_positions = _unrank_combination(len(eligible), override_count, _read_truncated(reader, comb(len(eligible), override_count)))
        for position in override_positions:
            pair = eligible[position]
            symbol = _read_truncated(reader, t)
            if alphabet[symbol] == draws[pair * 2]:
                raise CodecError("draw override must differ from its anchor")
            draws[pair * 2 + 1] = alphabet[symbol]
    background_state = reader.read(2)
    backgrounds: list[int] | None
    if background_state == 0:
        backgrounds = None
    elif background_state == 1:
        backgrounds = [0] * len(view.background)
    elif background_state == 2:
        backgrounds = [1] * len(view.background)
    else:
        if not view.background:
            raise CodecError("MIXED background requires a non-empty catalog")
        if reader.read(1) == 0:
            backgrounds = [reader.read(1) for _ in view.background]
        else:
            k = _read_truncated(reader, len(view.background) - 1) + 1
            selected = _unrank_combination(len(view.background), k, _read_truncated(reader, comb(len(view.background), k)))
            backgrounds = [1 if index in set(selected) else 0 for index in range(len(view.background))]
        if not any(backgrounds) or all(backgrounds):
            raise CodecError("MIXED background is not mixed")
    reader.require_zero_padding()
    rows: list[list[Any]] = []
    for index, pool in enumerate(view.ordinary):
        row: list[Any] = [pool["key"], draws[index], statuses[index]]
        points = _slot_points(pool, width, view.scale)
        if subsets[index]:
            row.extend(("", [coordinate for slot in subsets[index] for coordinate in points[slot]]))
        rows.append(row)
    if backgrounds is not None:
        rows.extend([[pool["key"], value] for pool, value in zip(view.background, backgrounds)])
    code = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
    if encode(code, catalog, target_width=width) != raw:
        raise CodecError("wire is not canonical codec4")
    return code
