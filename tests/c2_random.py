"""Random catalogs and rows for round-trip and cross-implementation tests."""
from __future__ import annotations

import hashlib
import json
import random
from typing import Any


def make_catalog(codec: Any, rng: random.Random, catalog_id: int, pool_ns: list[int],
                 status_count: int, background: int, max_n: int, alphabet_bound: int,
                 buckets: tuple[int, ...] = (1, 2, 4, 8), scale: int = 1000000,
                 default_width: int = 261) -> dict[str, Any]:
    """Build a valid catalog-v2 object whose slot points stay distinct."""

    ordinary = []
    for index, n in enumerate(pool_ns):
        cols = 4 if n <= 56 else int(n ** 0.5) + 1
        rows = max(1, -(-n // cols))
        centers = [[(2 * (j % cols) + 1) * scale // (2 * cols),
                    (2 * (j // cols) + 1) * scale // (2 * rows)] for j in range(n)]
        source = [0, 0] if n == 0 else [980 + rng.randrange(40), 900 + rng.randrange(400)]
        ordinary.append({"key": "p%d" % index, "name": "池%d" % index, "n": n,
                         "slots": [[j, j] for j in range(n)], "source": source,
                         "center_integer_pairs": centers})
    catalog = {
        "schema_version": 2, "catalog_id": catalog_id, "scale": scale,
        "default_width": default_width, "status_count": status_count,
        "coordinate_rule_version": "integer-v1", "ordinary": ordinary,
        "background": [{"key": "bg%d" % i, "name": None if i % 3 == 0 else "景%d" % i}
                       for i in range(background)],
        "params": {"anchor_k_buckets": list(buckets), "max_n": max_n,
                   "alphabet_max_bound": alphabet_bound},
        "priors": {}, "content_sha256": "",
    }
    catalog["content_sha256"] = hashlib.sha256(codec._ordered_bytes(catalog)).hexdigest()
    codec._catalog(catalog)
    return catalog


def random_rows(codec: Any, rng: random.Random, catalog: dict[str, Any], width: int) -> str:
    """Canonical rows covering every draw, ownership, status and background shape."""

    view = codec._catalog(catalog)
    count = len(view.ordinary)
    statuses = view.status_count
    draw_mode = rng.choice(["empty", "pairs", "pairs", "indep", "wide", "many", "single"])
    values = [rng.choice([10, 20, 30, 50, 80, 120, 200, 473]) for _ in range(4)]
    values += [rng.randrange(1, 900) for _ in range(rng.randrange(1, 12))]
    zero_probability = rng.choice([0.0, 0.2, 0.6, 0.95])

    def one() -> int:
        if draw_mode == "wide":
            return rng.choice([1, 2, 65536, 65537, rng.randrange(1, 65538)])
        if draw_mode == "many":
            return rng.randrange(1, 3000)
        return rng.choice(values)

    draws = [0] * count
    if draw_mode == "single":
        draws[rng.randrange(count)] = one()
    elif draw_mode != "empty":
        for first in range(0, count, 2):
            if rng.random() < zero_probability:
                continue
            value = one()
            draws[first] = value
            if first + 1 < count:
                roll = rng.random()
                if draw_mode == "pairs" and roll < 0.85:
                    draws[first + 1] = value
                elif roll < 0.9:
                    draws[first + 1] = one()
                if rng.random() < 0.08:
                    draws[first] = 0
    status_mode = rng.choice(["zero", "random", "runs", "skew"])
    rows: list[list[Any]] = []
    previous = 0
    for pool, draw in zip(view.ordinary, draws):
        n = pool["n"]
        if status_mode == "zero":
            status = 0
        elif status_mode == "random":
            status = rng.randrange(statuses)
        elif status_mode == "runs":
            if rng.random() < 0.2:
                previous = rng.randrange(statuses)
            status = previous
        else:
            status = min(statuses - 1, rng.choice([0, 0, 0, 1, 2, 2, 3]))
        row: list[Any] = [pool["key"], draw, status]
        if n:
            roll = rng.random()
            k = 0 if roll < 0.3 else n if roll < 0.55 else rng.randrange(0, n + 1)
            if n > 200 and 0 < k < n:
                k = rng.choice([1, 2, 37, n - 1]) if n < 2000 else rng.choice([1, 2, 40])
            if k:
                selected = sorted(rng.sample(range(n), k))
                points = codec._slot_points(pool, width, view.scale)
                row += ["", [c for j in selected for c in points[j]]]
        rows.append(row)
    total = len(view.background)
    background_mode = rng.choice(["absent", "zero", "one", "mixed", "mixed"])
    if total and background_mode != "absent":
        if background_mode == "zero":
            bits = [0] * total
        elif background_mode == "one":
            bits = [1] * total
        else:
            chosen = set(rng.sample(range(total), rng.randrange(0, total + 1)))
            bits = [int(index in chosen) for index in range(total)]
        rows += [[pool["key"], bit] for pool, bit in zip(view.background, bits)]
    return json.dumps(rows, ensure_ascii=False, separators=(",", ":"))


def synthetic_catalogs(codec: Any, rng: random.Random) -> list[dict[str, Any]]:
    """Small catalogs: odd and even pool counts, 0/1/2-slot pools, id edges."""

    specs = [
        (100, [0], 2, 0, 2, 1),
        (127, [5], 11, 1, 14, 65537),
        (128, [1, 1], 2, 2, 2, 65537),
        (211, [2, 2, 2], 3, 2, 2, 50),
        (16383, [3, 0, 2, 14, 1, 9, 0, 0], 11, 5, 14, 65537),
        (16384, [14, 10, 0, 0, 11, 12, 6, 5, 9], 11, 7, 14, 1),
        (65535, [40, 3, 17, 2, 0, 25], 64, 3, 40, 300),
        (285, [8, 9] * 7 + [0] * 5, 11, 12, 14, 65537),
        (301, [4, 6, 0, 3], 11, 4, 14, 65537),
        (302, [7, 7, 7], 5, 0, 14, 65537),
    ]
    return [make_catalog(codec, rng, cid, ns, statuses, background, max_n, bound,
                         buckets=rng.choice([(1, 2, 4, 8), (), (0, 3)]))
            for cid, ns, statuses, background, max_n, bound in specs]


def limit_catalogs(codec: Any, rng: random.Random) -> list[dict[str, Any]]:
    """Catalogs at the format 2 limits; use their default width for rows."""

    return [
        make_catalog(codec, rng, 2048, [rng.choice([0, 0, 2, 3, 9, 10, 14]) for _ in range(2048)],
                     11, 300, 14, 65537),
        make_catalog(codec, rng, 1501, [rng.choice([0, 5, 12]) for _ in range(1501)],
                     64, 2, 14, 4000),
        make_catalog(codec, rng, 300, [300, 150, 7, 0, 299, 3], 11, 0, 300, 65537),
        make_catalog(codec, rng, 16000, [16384, 9, 3, 5000], 4, 6, 16384, 65537),
    ]


def distinct_draw_rows(codec: Any, catalog: dict[str, Any]) -> str:
    """Every pool a different draw: the largest value alphabet of a catalog."""

    view = codec._catalog(catalog)
    rows = []
    for index, pool in enumerate(view.ordinary):
        row = [pool["key"], 1 + index * 31, index % view.status_count]
        if pool["n"] and index % 3:
            points = codec._slot_points(pool, view.default_width, view.scale)
            row += ["", [c for point in points[: 1 + index % pool["n"]] for c in point]]
        rows.append(row)
    return json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
