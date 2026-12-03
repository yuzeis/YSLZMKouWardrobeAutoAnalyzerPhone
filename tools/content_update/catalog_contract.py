"""Validate the ordered projection from the source pool table to a C2 catalog."""


def validate_pool_subset(source, compact):
    pools = source["pools"]
    compact_ordinary = compact["ordinary"]
    compact_background = compact["background"]
    if not all(isinstance(rows, list) for rows in (pools, compact_ordinary, compact_background)):
        raise ValueError("source pools and C2 categories must be arrays")

    expected = []
    seen = set()
    for pool in pools:
        key = pool["key"]
        if not isinstance(key, str) or not key or key in seen:
            raise ValueError(f"invalid or duplicate source-pool key: {key!r}")
        seen.add(key)
        if "c2_excluded_reason" in pool:
            reason = pool["c2_excluded_reason"]
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"c2_excluded_reason must be a non-empty string: {key}")
            continue
        background = (str(pool.get("pool_type", "")).lower() == "background"
                      or str(pool.get("att_type", "")).lower() == "attbg")
        expected.append((key, background))

    actual = [(pool["key"], False) for pool in compact_ordinary]
    actual.extend((pool["key"], True) for pool in compact_background)
    if actual != expected:
        raise ValueError("C2 keys and categories are not an ordered source-pool subset")
