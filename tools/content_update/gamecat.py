"""Fashion / suite table loader for extracted BCFG blobs (index offset auto-detected)."""
import struct
import catalog_ref as ref


def find_index(schema, count, data_length):
    """Locate the (key,row_offset) index: count+1 pairs, first offset 0, sentinel (L,L)."""
    for start in range(len(schema)):
        offset, prev_key, prev_off, pairs = start, -1, -1, []
        try:
            for position in range(count + 1):
                key, offset = ref._read_uint(schema, offset)
                row, offset = ref._read_uint(schema, offset)
                if position == 0 and row != 0:
                    raise ValueError
                if position < count and (key <= prev_key or row <= prev_off):
                    raise ValueError
                if position == count and (key, row) != (data_length, data_length):
                    raise ValueError
                pairs.append((key, row))
                prev_key, prev_off = key, row
            return start, pairs
        except (ValueError, EOFError, ref.CatalogDecodeError):
            continue
    raise ref.CatalogDecodeError("row index not found")


def parse_table(blob, table_name):
    if blob[:2] != b"cx":
        raise ref.CatalogDecodeError("no cx header")
    version, count, data_length, schema_length = struct.unpack_from(">HIIH", blob, 2)
    data_end = 20 + data_length
    schema = blob[data_end:data_end + schema_length] if schema_length else blob[data_end:]
    if table_name not in blob[data_end:data_end + 4096]:
        raise ref.CatalogDecodeError("schema name mismatch")
    schema = blob[data_end:]
    start, index = find_index(schema, count, data_length)
    return version, count, blob[20:data_end], index, start


def load(fashion_blob, suite_blob):
    fv, fc, fdata, findex, fstart = parse_table(fashion_blob, b"FASHION_ESSENCE")
    sv, sc, sdata, sindex, sstart = parse_table(suite_blob, b"FASHION_SUITE_ESSENCE")
    entries = {fid: ref._parse_fashion(fid, row) for fid, row in ref._rows(fdata, findex)}
    suites = {}
    for sid, row in ref._rows(sdata, sindex):
        suite = ref._parse_suite(sid, row)
        items = []
        for item_type, encoded in suite["items"]:
            fid = encoded // 2 if item_type == 1 and encoded % 2 == 0 else None
            if fid is not None and fid in entries:
                items.append({"item_type": item_type, "fashion_index": fid, "encoded_item_id": encoded})
                entries[fid]["suites"].append({"suite_id": sid, "suite_name": suite["suite_name"]})
        suite["items"] = items
        # main_fashion_id uses the same 2 * fashion_index encoding as the items
        encoded_main = suite["main_fashion_id"]
        if encoded_main % 2 == 0 and encoded_main // 2 in entries:
            suite["main_fashion_id"] = encoded_main // 2
        suite["main_fashion_id_encoded"] = encoded_main
        suites[sid] = suite
    meta = {"fashion_table_version": fv, "fashion_catalog_count": fc, "fashion_index_offset": fstart,
            "suite_table_version": sv, "suite_catalog_count": sc, "suite_index_offset": sstart}
    return entries, suites, meta
