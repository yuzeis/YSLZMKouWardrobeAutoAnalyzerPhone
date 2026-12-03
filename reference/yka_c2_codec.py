"""Reference implementation of the C2 wire codec from C2-FREEZE v2."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence
import zlib

try:
    from yka_c2_rc import (
        Counts,
        LIMIT,
        RangeCoderError,
        RangeDecoder,
        RangeEncoder,
        default_pseudocount,
        decode_uniform,
        encode_uniform,
    )
except ImportError:  # pragma: no cover
    from .yka_c2_rc import (
        Counts,
        LIMIT,
        RangeCoderError,
        RangeDecoder,
        RangeEncoder,
        default_pseudocount,
        decode_uniform,
        encode_uniform,
    )


HEADER_DOMAIN = b"YSLZM-WIRE-2"
FORMAT_VERSION = 1
MIN_WIRE_BYTES = 11
MAX_SAFE_INTEGER = 9_007_199_254_740_991
MIN_WIDTH = 120
MAX_WIDTH = 1200
MAX_WIRE_BYTES = 16 * 1024 * 1024
ALPHABET_MAX_BOUND = 65537
MAX_GAMMA_PREFIX = 17
DEFAULT_ANCHOR_K_BUCKETS = (1, 2, 4, 8)

MODE_NONE = 0
MODE_ALL = 1
MODE_MIXED = 2
MODE_NA = 3


class CodecError(ValueError):
    pass


@dataclass(frozen=True)
class _Catalog:
    catalog_id: int
    default_width: int
    status_count: int
    scale: int
    ordinary: tuple[dict[str, Any], ...]
    background: tuple[dict[str, Any], ...]
    params: dict[str, Any]
    priors: dict[str, Any]


def _ordered_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _content_hash(catalog: dict[str, Any]) -> str:
    value = dict(catalog)
    value["content_sha256"] = ""
    return hashlib.sha256(_ordered_bytes(value)).hexdigest()


def _positive_vector(value: Any, length: int | None, name: str) -> None:
    if not isinstance(value, list):
        raise CodecError(f"{name} is invalid")
    if (not value if length is None else len(value) != length) or any(
        isinstance(item, bool) or not isinstance(item, int) or item < 1
        for item in value
    ):
        raise CodecError(f"{name} is invalid")
    if sum(value) > LIMIT:
        raise CodecError(f"{name} exceeds RC-1 total")


def _validate_priors(
    priors: Any,
    ordinary: Sequence[dict[str, Any]],
    background_count: int,
    status_count: int,
    max_n: int,
    alphabet_bound: int,
) -> dict[str, Any]:
    if priors == {}:
        return {}
    if not isinstance(priors, dict) or not set(priors) <= {
        "status",
        "mode",
        "k",
        "slot_weight",
        "draw_zero",
        "override",
        "value",
        "alphabet_weight",
        "bg_weight",
    }:
        raise CodecError("priors schema is invalid")
    for name in ("status", "mode", "k", "slot_weight"):
        if name in priors and not isinstance(priors[name], dict):
            raise CodecError(f"priors.{name} is invalid")
    keys = {pool["key"] for pool in ordinary}
    for key, vector in priors.get("status", {}).items():
        if key not in keys:
            raise CodecError("status prior pool key is invalid")
        _positive_vector(vector, status_count, "status prior")
    for key, vector in priors.get("mode", {}).items():
        if key not in keys:
            raise CodecError("mode prior pool key is invalid")
        _positive_vector(vector, 3, "mode prior")
    for key, vector in priors.get("k", {}).items():
        if key not in keys:
            raise CodecError("k prior pool key is invalid")
        _positive_vector(vector, max_n - 1, "k prior")
    for key, vector in priors.get("slot_weight", {}).items():
        if key not in keys:
            raise CodecError("slot_weight pool key is invalid")
        pool = next(pool for pool in ordinary if pool["key"] == key)
        _positive_vector(vector, pool["n"], "slot_weight prior")
    if "draw_zero" in priors and not isinstance(priors["draw_zero"], dict):
        raise CodecError("draw_zero priors are invalid")
    for key, vector in priors.get("draw_zero", {}).items():
        parts = key.split("_") if isinstance(key, str) else []
        if len(parts) != 2 or any(part not in {"0", "1", "2", "3"} for part in parts):
            raise CodecError("draw_zero prior key is invalid")
        _positive_vector(vector, 4, "draw_zero prior")
    if "override" in priors:
        _positive_vector(priors["override"], 2, "override prior")
    if "value" in priors and not isinstance(priors["value"], dict):
        raise CodecError("value priors are invalid")
    for bucket, entry in priors.get("value", {}).items():
        if (not isinstance(bucket, str) or not bucket.isascii() or not bucket.isdigit()
                or int(bucket) > 0x7FFFFFFF
                or not isinstance(entry, dict) or set(entry) != {"flag", "sym"}):
            raise CodecError("value prior entry is invalid")
        _positive_vector(entry["flag"], 2, "value flag prior")
        _positive_vector(entry["sym"], None, "value symbol prior")
    if "alphabet_weight" in priors:
        _positive_vector(priors["alphabet_weight"], alphabet_bound - 1, "alphabet_weight prior")
    if "bg_weight" in priors:
        _positive_vector(priors["bg_weight"], background_count, "bg_weight prior")
    return priors


def _catalog(catalog: dict[str, Any]) -> _Catalog:
    if not isinstance(catalog, dict) or catalog.get("schema_version") != 2:
        raise CodecError("catalog schema is unsupported")
    required_fields = {
        "schema_version",
        "catalog_id",
        "scale",
        "default_width",
        "status_count",
        "coordinate_rule_version",
        "ordinary",
        "background",
        "params",
        "content_sha256",
    }
    if not required_fields <= set(catalog) or not set(catalog) <= required_fields | {"priors"}:
        raise CodecError("catalog fields do not match schema")
    catalog_id = catalog.get("catalog_id")
    if isinstance(catalog_id, bool) or not isinstance(catalog_id, int) or not 1 <= catalog_id <= 0xFFFF:
        raise CodecError("catalog_id is invalid")
    values = (catalog.get("default_width"), catalog.get("status_count"), catalog.get("scale"))
    if any(isinstance(value, bool) or not isinstance(value, int) for value in values):
        raise CodecError("catalog scalar is invalid")
    width, status_count, scale = values
    if (not MIN_WIDTH <= width <= MAX_WIDTH
            or not 2 <= status_count <= 64 or scale <= 0):
        raise CodecError("catalog scalar is out of range")
    if not isinstance(catalog.get("coordinate_rule_version"), str) or not catalog["coordinate_rule_version"]:
        raise CodecError("coordinate rule is invalid")
    ordinary = catalog.get("ordinary")
    background = catalog.get("background")
    if not isinstance(ordinary, list) or not isinstance(background, list):
        raise CodecError("catalog pool lists are invalid")
    if not 1 <= len(ordinary) <= 65535 or not 0 <= len(background) <= 65535:
        raise CodecError("catalog pool counts are out of range")
    params = catalog.get("params")
    if not isinstance(params, dict) or set(params) != {"anchor_k_buckets", "max_n", "alphabet_max_bound"}:
        raise CodecError("catalog params schema is invalid")
    buckets = params["anchor_k_buckets"]
    if not isinstance(buckets, list) or any(
        isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in buckets
    ) or buckets != sorted(set(buckets)):
        raise CodecError("anchor k buckets are invalid")
    max_n = params["max_n"]
    if isinstance(max_n, bool) or not isinstance(max_n, int) or not 2 <= max_n <= 65536:
        raise CodecError("catalog max_n is invalid")
    alphabet_bound = params["alphabet_max_bound"]
    if (isinstance(alphabet_bound, bool) or not isinstance(alphabet_bound, int)
            or not 1 <= alphabet_bound <= ALPHABET_MAX_BOUND):
        raise CodecError("alphabet max bound is invalid")
    keys: set[str] = set()
    for pool in ordinary:
        if not isinstance(pool, dict) or set(pool) != {"key", "name", "n", "slots", "source", "center_integer_pairs"}:
            raise CodecError("ordinary pool schema is invalid")
        if not isinstance(pool["key"], str) or not pool["key"] or pool["key"] in keys:
            raise CodecError("ordinary pool key is invalid")
        keys.add(pool["key"])
        n = pool["n"]
        if isinstance(n, bool) or not isinstance(n, int) or not 0 <= n <= max_n:
            raise CodecError("ordinary pool n is invalid")
        if not isinstance(pool["name"], str) or not isinstance(pool["slots"], list) or len(pool["slots"]) != n:
            raise CodecError("ordinary pool shape is invalid")
        if not isinstance(pool["source"], list) or len(pool["source"]) != 2 or any(
            isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in pool["source"]
        ):
            raise CodecError("ordinary pool source is invalid")
        centers = pool["center_integer_pairs"]
        if not isinstance(centers, list) or len(centers) != n or any(
            not isinstance(point, list) or len(point) != 2 or any(
                isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= scale for value in point
            ) for point in centers
        ):
            raise CodecError("ordinary pool centers are invalid")
        for point in pool["slots"]:
            if not isinstance(point, list) or len(point) != 2 or any(
                isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in point
            ):
                raise CodecError("ordinary pool slots are invalid")
    for pool in background:
        if not isinstance(pool, dict) or set(pool) != {"key", "name"} or not isinstance(pool["key"], str) or not pool["key"] or pool["key"] in keys:
            raise CodecError("background pool is invalid")
        if pool["name"] is not None and not isinstance(pool["name"], str):
            raise CodecError("background name is invalid")
        keys.add(pool["key"])
    priors = _validate_priors(catalog.get("priors", {}), ordinary,
                              len(background), status_count, max_n,
                              alphabet_bound)
    if not isinstance(catalog.get("content_sha256"), str) or len(catalog["content_sha256"]) != 64 or catalog["content_sha256"].lower() != _content_hash(catalog):
        raise CodecError("catalog hash does not match")
    return _Catalog(catalog_id, width, status_count, scale, tuple(ordinary), tuple(background), params, priors)


def load_catalog(path: Path | dict[str, Any]) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8")) if isinstance(path, Path) else json.loads(json.dumps(path))
    except (OSError, TypeError, json.JSONDecodeError) as error:
        raise CodecError("cannot read catalog") from error
    _catalog(value)
    return value


def _slot_points(pool: dict[str, Any], width: int, scale: int) -> list[tuple[int, int]]:
    source_width, source_height = pool["source"]
    marker = source_width // 20
    if source_width == 0:
        if pool["center_integer_pairs"]:
            raise CodecError("zero source width")
        return []
    points = [
        (
            (2 * center[0] * width - marker * scale + scale) // (2 * scale),
            (2 * center[1] * source_height * width - marker * scale * source_width + scale * source_width)
            // (2 * scale * source_width),
        )
        for center in pool["center_integer_pairs"]
    ]
    if len(points) != len(set(points)):
        raise CodecError("slot points are not unique")
    return points


def _parse_rows(code: str | list[Any], view: _Catalog, width: int) -> tuple[list[int], list[int], list[list[int]], list[int] | None]:
    if isinstance(code, str):
        try:
            rows = json.loads(code, parse_constant=lambda token: (_ for _ in ()).throw(CodecError(f"invalid number: {token}")))
        except (CodecError, json.JSONDecodeError) as error:
            raise CodecError("input JSON is invalid") from error
        if _ordered_bytes(rows).decode("utf-8") != code:
            raise CodecError("input JSON is not canonical")
    else:
        rows = code
    if not isinstance(rows, list) or len(rows) not in (len(view.ordinary), len(view.ordinary) + len(view.background)):
        raise CodecError("input row count is invalid")
    statuses: list[int] = []
    draws: list[int] = []
    subsets: list[list[int]] = []
    for pool, row in zip(view.ordinary, rows):
        if not isinstance(row, list) or len(row) not in (3, 5) or row[0] != pool["key"]:
            raise CodecError("ordinary row is invalid")
        draw, status = row[1], row[2]
        if isinstance(draw, bool) or not isinstance(draw, int) or not 0 <= draw <= MAX_SAFE_INTEGER or isinstance(status, bool) or not isinstance(status, int) or not 0 <= status < view.status_count:
            raise CodecError("ordinary values are invalid")
        points = _slot_points(pool, width, view.scale)
        selected: list[int] = []
        if len(row) == 5:
            if row[3] != "" or not isinstance(row[4], list) or not row[4] or len(row[4]) % 2:
                raise CodecError("coordinates are invalid")
            coords = [tuple(row[4][i : i + 2]) for i in range(0, len(row[4]), 2)]
            if any(any(isinstance(value, bool) or not isinstance(value, int) for value in point) for point in coords):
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
    if len(rows) != len(view.ordinary):
        backgrounds = []
        for pool, row in zip(view.background, rows[len(view.ordinary) :]):
            if not isinstance(row, list) or len(row) != 2 or row[0] != pool["key"] or isinstance(row[1], bool) or row[1] not in (0, 1):
                raise CodecError("background row is invalid")
            backgrounds.append(row[1])
    return statuses, draws, subsets, backgrounds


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


def _prior(view: _Catalog, field: str, pool_key: str | None, alphabet_size: int, kind: str, context: str | None = None) -> list[int]:
    default = [default_pseudocount(alphabet_size, kind)] * alphabet_size
    if not view.priors:
        return default
    values = view.priors.get(field)
    if values is None:
        return default
    selected: Any = None
    if isinstance(values, dict):
        if pool_key is not None:
            selected = values.get(pool_key)
        if selected is None and context is not None:
            selected = values.get(context)
    elif pool_key is None and context is None:
        selected = values
    if selected is None:
        return default
    if field == "value":
        raise CodecError("value prior requires bucket entry")
    if not isinstance(selected, list) or len(selected) < alphabet_size:
        raise CodecError(f"{field} prior dimension is invalid")
    return list(selected[:alphabet_size])


def _slot_weight(view: _Catalog, pool_key: str, n: int) -> list[int] | None:
    if not view.priors or not view.priors.get("slot_weight", {}).get(pool_key):
        return None
    return list(view.priors["slot_weight"][pool_key][:n])


def _interval(n: int, rk: int, weights: Sequence[int] | None, j: int) -> tuple[int, int, int]:
    r = n - j
    if weights is None:
        return r - rk, rk, r
    total = sum(weights[j:])
    frequency = min(total - 1, max(1, rk * weights[j]))
    return total - frequency, frequency, total


def _encode_subset(coder: RangeEncoder, n: int, selected: Sequence[int], weights: Sequence[int] | None = None) -> None:
    rk = len(selected)
    chosen = set(selected)
    for j in range(n):
        r = n - j
        if rk == 0 or rk == r:
            break
        cum, freq, total = _interval(n, rk, weights, j)
        if j in chosen:
            coder.encode(cum, freq, total)
            rk -= 1
        else:
            coder.encode(0, total - freq, total)


def _decode_subset(coder: RangeDecoder, n: int, k: int, weights: Sequence[int] | None = None) -> list[int]:
    if not 0 <= k <= n:
        raise CodecError("subset size is out of range")
    rk = k
    result: list[int] = []
    for j in range(n):
        r = n - j
        if rk == 0:
            break
        if rk == r:
            result.extend(range(j, n))
            break
        cum, freq, total = _interval(n, rk, weights, j)
        value = coder.get_freq(total)
        if value < total - freq:
            coder.decode(0, total - freq)
        else:
            coder.decode(cum, freq)
            result.append(j)
            rk -= 1
    return result


def _anchor_bucket(k: int, bounds: Sequence[int]) -> int:
    return sum(k > bound for bound in bounds)


def _write_gamma(coder: RangeEncoder, value: int) -> None:
    if not 1 <= value <= MAX_SAFE_INTEGER:
        raise CodecError("gamma value is out of range")
    width = value.bit_length() - 1
    if width > MAX_GAMMA_PREFIX:
        raise CodecError("gamma prefix is too long")
    for _ in range(width):
        encode_uniform(coder, 0, 2)
    encode_uniform(coder, 1, 2)
    for shift in range(width - 1, -1, -1):
        encode_uniform(coder, (value >> shift) & 1, 2)


def _read_gamma(coder: RangeDecoder) -> int:
    width = 0
    while decode_uniform(coder, 2) == 0:
        width += 1
        if width > MAX_GAMMA_PREFIX:
            raise CodecError("gamma prefix is too long")
    value = 1
    for _ in range(width):
        value = (value << 1) | decode_uniform(coder, 2)
    return value


def _encode_alphabet_path(coder: RangeEncoder, alphabet: Sequence[int], path: int, weights: Sequence[int] | None) -> None:
    maximum = alphabet[-1]
    local_weights = None if weights is None else weights[: maximum - 1]
    if path == 0:
        _write_gamma(coder, maximum)
        _encode_subset(coder, maximum - 1, [value - 1 for value in alphabet[:-1]], local_weights)
    else:
        for previous, value in zip((0, *alphabet[:-1]), alphabet):
            _write_gamma(coder, value - previous)


def _path_length(alphabet: Sequence[int], path: int, weights: Sequence[int] | None) -> int:
    coder = RangeEncoder()
    _encode_alphabet_path(coder, alphabet, path, weights)
    return len(coder.finish())


class _ValueModel:
    """F11's global seen set with independent per-bucket counts."""

    def __init__(self, t: int) -> None:
        self.seen = [False] * t
        self.nseen = 0
        self.flags = Counts()
        self.symbol_counts: dict[int, list[int]] = {}

    def _count(self, context: int, t: int) -> list[int]:
        return self.symbol_counts.setdefault(context, [0] * t)

    def encode_value(self, coder: RangeEncoder, context: int, symbol: int, remaining: int, flag_a: Sequence[int], sym_a: Sequence[int]) -> None:
        t = len(self.seen)
        unseen = t - self.nseen
        if remaining < unseen:
            raise CodecError("value rem cannot cover unseen symbols")
        novel = not self.seen[symbol]
        if remaining == unseen:
            if not novel:
                raise CodecError("forced novel value was already seen")
            novel = True
        elif unseen == 0:
            novel = False
        else:
            self.flags.encode_sym(coder, "F11.flag", context, flag_a, int(novel))
        counts = self._count(context, t)
        if novel:
            unshown = [index for index, present in enumerate(self.seen) if not present]
            encode_uniform(coder, unshown.index(symbol), len(unshown))
            self.seen[symbol] = True
            self.nseen += 1
        else:
            frequencies = [sym_a[index] + 32 * counts[index] if self.seen[index] else 0 for index in range(t)]
            cumulative = sum(frequencies[:symbol])
            total = sum(frequencies)
            if total > LIMIT:
                raise CodecError("F11 value model exceeds the RC-1 total")
            coder.encode(cumulative, frequencies[symbol], total)
        counts[symbol] += 1
        if sum(sym_a[index] for index, present in enumerate(self.seen) if present) + 32 * sum(counts) > LIMIT:
            self.symbol_counts[context] = [count >> 1 for count in counts]

    def decode_value(self, coder: RangeDecoder, context: int, remaining: int, flag_a: Sequence[int], sym_a: Sequence[int]) -> int:
        t = len(self.seen)
        unseen = t - self.nseen
        if remaining < unseen:
            raise CodecError("value rem cannot cover unseen symbols")
        if remaining == unseen:
            novel = True
        elif unseen == 0:
            novel = False
        else:
            novel = bool(self.flags.decode_sym(coder, "F11.flag", context, flag_a))
        counts = self._count(context, t)
        if novel:
            unshown = [index for index, present in enumerate(self.seen) if not present]
            symbol = unshown[decode_uniform(coder, len(unshown))]
            self.seen[symbol] = True
            self.nseen += 1
        else:
            frequencies = [sym_a[index] + 32 * counts[index] if self.seen[index] else 0 for index in range(t)]
            total = sum(frequencies)
            if total > LIMIT:
                raise CodecError("F11 value model exceeds the RC-1 total")
            value = coder.get_freq(total)
            cumulative = 0
            for symbol, frequency in enumerate(frequencies):
                if value < cumulative + frequency:
                    coder.decode(cumulative, frequency)
                    break
                cumulative += frequency
            else:
                raise CodecError("value symbol is out of range")
        counts[symbol] += 1
        if sum(sym_a[index] for index, present in enumerate(self.seen) if present) + 32 * sum(counts) > LIMIT:
            self.symbol_counts[context] = [count >> 1 for count in counts]
        return symbol


def _value_prior(view: _Catalog, bucket: int, t: int) -> tuple[list[int], list[int]]:
    default_flag = [16, 16]
    default_sym = [16] * t
    if not view.priors:
        return default_flag, default_sym
    entry = view.priors.get("value", {}).get(str(bucket))
    if entry is None:
        return default_flag, default_sym
    flag = entry["flag"]
    sym = entry["sym"]
    if len(sym) < t:
        raise CodecError("value symbol prior dimension is invalid")
    return list(flag), list(sym[:t])


def _write_payload(view: _Catalog, width: int, statuses: list[int], draws: list[int], subsets: list[list[int]], backgrounds: list[int] | None) -> tuple[bytes, dict[str, Any]]:
    coder = RangeEncoder()
    trace: dict[str, Any] = {}
    counts = Counts()
    modes = _slot_modes(view, subsets)

    if width == view.default_width:
        encode_uniform(coder, 0, 2)
    else:
        encode_uniform(coder, 1, 2)
        for shift in range(10, -1, -1):
            encode_uniform(coder, (width - MIN_WIDTH) >> shift & 1, 2)

    previous = 0
    for pool, status in zip(view.ordinary, statuses):
        a = _prior(view, "status", pool["key"], view.status_count, "Perks")
        counts.encode_sym(coder, "F1", previous, a, status)
        previous = status
    for pool, status, mode in zip(view.ordinary, statuses, modes):
        if pool["n"] == 0:
            continue
        a = _prior(view, "mode", pool["key"], 3, "Perks")
        counts.encode_sym(coder, "F2", status, a, mode)
    for pool, mode, selected in zip(view.ordinary, modes, subsets):
        if mode == MODE_MIXED:
            a = _prior(view, "k", pool["key"], view.params["max_n"] - 1, "Perks")
            counts.encode_sym(coder, "F3", None, a, len(selected) - 1)
    for pool, mode, selected in zip(view.ordinary, modes, subsets):
        if mode == MODE_MIXED:
            _encode_subset(coder, pool["n"], selected, _slot_weight(view, pool["key"], pool["n"]))

    nonzero = [index for index, value in enumerate(draws) if value]
    encode_uniform(coder, int(bool(nonzero)), 2)
    if nonzero:
        states: list[int] = []
        for first in range(0, len(draws) - 1, 2):
            states.append(((draws[first] != 0) << 1) | (draws[first + 1] != 0))
        for pair, state in enumerate(states):
            first = pair * 2
            context = f"{modes[first]}_{modes[first + 1]}"
            a = _prior(view, "draw_zero", None, 4, "Perks", context)
            counts.encode_sym(coder, "F6", (modes[first], modes[first + 1]), a, state)
        if len(draws) % 2:
            encode_uniform(coder, int(bool(draws[-1])), 2)
        t = len(set(draws[index] for index in nonzero))
        encode_uniform(coder, t - 1, len(nonzero))
        alphabet = sorted(set(draws[index] for index in nonzero))
        maximum = alphabet[-1]
        if maximum > ALPHABET_MAX_BOUND:
            raise CodecError("alphabet maximum exceeds the hard bound")
        weights = None if not view.priors else view.priors.get("alphabet_weight")
        combination_length = (_path_length(alphabet, 0, weights)
                              if maximum <= view.params["alphabet_max_bound"]
                              else None)
        delta_length = _path_length(alphabet, 1, weights)
        path = 0 if combination_length is not None and combination_length <= delta_length else 1
        trace["alphabet_path"] = "combination" if path == 0 else "delta"
        encode_uniform(coder, path, 2)
        _encode_alphabet_path(coder, alphabet, path, weights)
        index_of = {value: index for index, value in enumerate(alphabet)}
        eligible: list[int] = []
        for pair, state in enumerate(states):
            if state == 3:
                eligible.append(pair)
        override = [pair for pair in eligible if draws[pair * 2] != draws[pair * 2 + 1]]
        # F10 is a single override-flag model; it follows the alphabet branch.
        for pair in eligible:
            counts.encode_sym(coder, "F10", None, _prior(view, "override", None, 2, "Perks"), int(pair in override))
        value_model = _ValueModel(t)
        anchor_count = sum(state != 0 for state in states) + int(bool(len(draws) % 2 and draws[-1]))
        total_values = anchor_count + len(override)
        emitted = 0
        for pair, state in enumerate(states):
            first = pair * 2
            if state & 2:
                pool_index = first
                bucket = _anchor_bucket(len(subsets[pool_index]), view.params["anchor_k_buckets"])
                flag_a, sym_a = _value_prior(view, bucket, t)
                value_model.encode_value(coder, bucket, index_of[draws[first]], total_values - emitted, flag_a, sym_a)
                emitted += 1
            elif state & 1:
                pool_index = first + 1
                bucket = _anchor_bucket(len(subsets[pool_index]), view.params["anchor_k_buckets"])
                flag_a, sym_a = _value_prior(view, bucket, t)
                value_model.encode_value(coder, bucket, index_of[draws[first + 1]], total_values - emitted, flag_a, sym_a)
                emitted += 1
        if len(draws) % 2 and draws[-1]:
            bucket = _anchor_bucket(len(subsets[-1]), view.params["anchor_k_buckets"])
            flag_a, sym_a = _value_prior(view, bucket, t)
            value_model.encode_value(coder, bucket, index_of[draws[-1]], total_values - emitted, flag_a, sym_a)
            emitted += 1
        for pair in override:
            pool_index = pair * 2 + 1
            bucket = _anchor_bucket(len(subsets[pool_index]), view.params["anchor_k_buckets"])
            flag_a, sym_a = _value_prior(view, bucket, t)
            value_model.encode_value(coder, bucket, index_of[draws[pool_index]], total_values - emitted, flag_a, sym_a)
            emitted += 1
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
        weights = None if not view.priors else view.priors.get("bg_weight")
        _encode_subset(coder, len(view.background), selected, weights)
    trace["background_state"] = state
    return coder.finish(), trace


def encode_with_trace(code: str | list[Any], catalog: dict[str, Any], *, target_width: int | None = None) -> tuple[bytes, dict[str, Any]]:
    view = _catalog(catalog)
    width = view.default_width if target_width is None else target_width
    if isinstance(width, bool) or not isinstance(width, int) or not MIN_WIDTH <= width <= MAX_WIDTH:
        raise CodecError("width is invalid")
    statuses, draws, subsets, backgrounds = _parse_rows(code, view, width)
    payload, trace = _write_payload(view, width, statuses, draws, subsets, backgrounds)
    prefix = bytes((FORMAT_VERSION,)) + view.catalog_id.to_bytes(2, "big")
    crc = zlib.crc32(HEADER_DOMAIN + prefix + payload) & 0xFFFFFFFF
    wire = prefix + crc.to_bytes(4, "big") + payload
    if len(wire) > MAX_WIRE_BYTES:
        raise CodecError("wire exceeds resource limit")
    return wire, trace


def encode(code: str | list[Any], catalog: dict[str, Any], *, target_width: int | None = None) -> bytes:
    return encode_with_trace(code, catalog, target_width=target_width)[0]


def _read_statuses(coder: RangeDecoder, view: _Catalog, counts: Counts) -> list[int]:
    output: list[int] = []
    previous = 0
    for pool in view.ordinary:
        previous = counts.decode_sym(coder, "F1", previous, _prior(view, "status", pool["key"], view.status_count, "Perks"))
        output.append(previous)
    return output


def _read_modes(coder: RangeDecoder, view: _Catalog, statuses: Sequence[int], counts: Counts) -> list[int]:
    modes = [MODE_NA if pool["n"] == 0 else MODE_NONE for pool in view.ordinary]
    for index, pool in enumerate(view.ordinary):
        if pool["n"] == 0:
            continue
        mode = counts.decode_sym(coder, "F2", statuses[index], _prior(view, "mode", pool["key"], 3, "Perks"))
        if mode == MODE_MIXED and pool["n"] <= 1:
            raise CodecError("one-slot pool cannot be MIXED")
        modes[index] = mode
    return modes


def _read_subsets(coder: RangeDecoder, view: _Catalog, modes: Sequence[int], counts: Counts) -> list[list[int]]:
    subsets = [[] for _ in view.ordinary]
    mixed: list[tuple[int, int]] = []
    for index, pool in enumerate(view.ordinary):
        if modes[index] == MODE_MIXED:
            k = counts.decode_sym(coder, "F3", None, _prior(view, "k", pool["key"], view.params["max_n"] - 1, "Perks")) + 1
            if not 0 < k < pool["n"]:
                raise CodecError("slot k is invalid")
            mixed.append((index, k))
        elif modes[index] == MODE_ALL:
            subsets[index] = list(range(pool["n"]))
    for index, k in mixed:
        pool = view.ordinary[index]
        subsets[index] = _decode_subset(coder, pool["n"], k, _slot_weight(view, pool["key"], pool["n"]))
    return subsets


def _decode_payload(payload: bytes, view: _Catalog) -> tuple[int, list[int], list[int], list[list[int]], list[int] | None]:
    coder = RangeDecoder(payload)
    counts = Counts()
    width_override = decode_uniform(coder, 2)
    width = view.default_width if width_override == 0 else MIN_WIDTH + sum(decode_uniform(coder, 2) << shift for shift in range(10, -1, -1))
    if not MIN_WIDTH <= width <= MAX_WIDTH or width_override and width == view.default_width:
        raise CodecError("width override is invalid")
    statuses = _read_statuses(coder, view, counts)
    modes = _read_modes(coder, view, statuses, counts)
    subsets = _read_subsets(coder, view, modes, counts)
    draws = [0] * len(view.ordinary)
    if decode_uniform(coder, 2):
        states: list[int] = []
        for pair in range(len(draws) // 2):
            first = pair * 2
            states.append(counts.decode_sym(coder, "F6", (modes[first], modes[first + 1]), _prior(view, "draw_zero", None, 4, "Perks", f"{modes[first]}_{modes[first + 1]}")))
        singleton = decode_uniform(coder, 2) if len(draws) % 2 else 0
        nonzero_count = sum((state >> 1) + (state & 1) for state in states) + singleton
        if not nonzero_count:
            raise CodecError("draw_present encodes no draw")
        t = decode_uniform(coder, nonzero_count) + 1
        path = decode_uniform(coder, 2)
        if path == 0:
            maximum = _read_gamma(coder)
            if maximum > view.params["alphabet_max_bound"]:
                raise CodecError("alphabet maximum exceeds catalog bound")
            weights = None if not view.priors else view.priors.get("alphabet_weight")
            selected = _decode_subset(coder, maximum - 1, t - 1, None if weights is None else weights[: maximum - 1])
            alphabet = [value + 1 for value in selected] + [maximum]
        else:
            alphabet_values: list[int] = []
            previous = 0
            for _ in range(t):
                delta = _read_gamma(coder)
                previous += delta
                alphabet_values.append(previous)
            alphabet = alphabet_values
        if alphabet[-1] > ALPHABET_MAX_BOUND:
            raise CodecError("alphabet maximum exceeds the hard bound")
        if len(alphabet) != t or alphabet != sorted(set(alphabet)):
            raise CodecError("alphabet is invalid")
        anchor_items: list[tuple[int, int]] = []
        eligible: list[int] = []
        for pair, state in enumerate(states):
            first = pair * 2
            if state & 2:
                anchor_items.append((first, len(subsets[first])))
            elif state & 1:
                anchor_items.append((first + 1, len(subsets[first + 1])))
            if state == 3:
                eligible.append(pair)
        if singleton:
            anchor_items.append((len(draws) - 1, len(subsets[-1])))
        override_flags = [counts.decode_sym(coder, "F10", None, _prior(view, "override", None, 2, "Perks")) for _ in eligible]
        override_pairs = [pair for pair, flag in zip(eligible, override_flags) if flag]
        value_model = _ValueModel(t)
        values = [*anchor_items, *((pair * 2 + 1, len(subsets[pair * 2 + 1])) for pair in override_pairs)]
        emitted: list[int] = []
        for index, k in values:
            bucket = _anchor_bucket(k, view.params["anchor_k_buckets"])
            flag_a, sym_a = _value_prior(view, bucket, t)
            emitted.append(value_model.decode_value(coder, bucket, len(values) - len(emitted), flag_a, sym_a))
        for (index, _), symbol in zip(values, emitted):
            draws[index] = alphabet[symbol]
        for pair in eligible:
            draws[pair * 2 + 1] = draws[pair * 2]
        for pair, symbol in zip(override_pairs, emitted[len(anchor_items) :]):
            if alphabet[symbol] == draws[pair * 2]:
                raise CodecError("draw override must differ from anchor")
            draws[pair * 2 + 1] = alphabet[symbol]
    background_state = (decode_uniform(coder, 2) << 1) | decode_uniform(coder, 2)
    if background_state == 0:
        backgrounds = None
    elif background_state == 1:
        backgrounds = [0] * len(view.background)
    elif background_state == 2:
        backgrounds = [1] * len(view.background)
    else:
        if len(view.background) <= 1:
            raise CodecError("mixed background is impossible")
        k = decode_uniform(coder, len(view.background) - 1) + 1
        weights = None if not view.priors else view.priors.get("bg_weight")
        selected = _decode_subset(coder, len(view.background), k, weights)
        backgrounds = [int(index in selected) for index in range(len(view.background))]
        if not any(backgrounds) or all(backgrounds):
            raise CodecError("mixed background is not mixed")
    return width, statuses, draws, subsets, backgrounds


def decode(wire: bytes | bytearray | memoryview, catalog: dict[str, Any]) -> str:
    if not isinstance(wire, (bytes, bytearray, memoryview)):
        raise TypeError("wire must be bytes")
    raw = bytes(wire)
    if not MIN_WIRE_BYTES <= len(raw) <= MAX_WIRE_BYTES:
        raise CodecError("wire length is invalid")
    if raw[0] != FORMAT_VERSION:
        raise CodecError("wire format version is unsupported")
    payload = raw[7:]
    expected_crc = int.from_bytes(raw[3:7], "big")
    if expected_crc != zlib.crc32(HEADER_DOMAIN + raw[:3] + payload) & 0xFFFFFFFF:
        raise CodecError("wire CRC does not match")
    view = _catalog(catalog)
    if int.from_bytes(raw[1:3], "big") != view.catalog_id:
        raise CodecError("wire catalog does not match")
    try:
        width, statuses, draws, subsets, backgrounds = _decode_payload(payload, view)
    except RangeCoderError as error:
        raise CodecError("wire payload is invalid") from error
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
        raise CodecError("wire is not canonical C2")
    return code


__all__ = [
    "ALPHABET_MAX_BOUND",
    "CodecError",
    "DEFAULT_ANCHOR_K_BUCKETS",
    "FORMAT_VERSION",
    "HEADER_DOMAIN",
    "MAX_SAFE_INTEGER",
    "MAX_WIRE_BYTES",
    "MAX_WIDTH",
    "MIN_WIDTH",
    "decode",
    "encode",
    "encode_with_trace",
    "load_catalog",
]
