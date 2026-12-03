# YKA C2 wire format, catalog schema v2, and signed dictionaries

This document is the self-contained C2-FREEZE v2 reference for the public
format.  It replaces C1 codec paths, J1, T2, Base4096, and historical catalog
IDs 00000100 through 00000103.  The only transport representation is Base64.

YKAPhone Ver1.7.0-beta2 Gratwanderung reads wire formats 1 and 2. It ships
configuration v13 and signed dictionary v10. The dictionary retains catalog
IDs 1–7 and selects format 1 and catalog ID 7 for new App exports.

Sections 1 through 8 define wire format 1 and the catalog and dictionary
schemas.  Section 9 defines wire format 2, which carries the same rows for the
same catalogs in fewer bytes.  Format 1 is unchanged and stays decodable.

## 1. Wire envelope

The first byte of every wire is its `format_version`.  The format 1 wire is:

| Offset | Size | Meaning |
| --- | ---: | --- |
| 0 | 1 | `format_version = 0x01` |
| 1 | 2 | `catalog_id`, unsigned 16-bit big endian |
| 3 | 4 | CRC32, IEEE CRC written big endian |
| 7 | rest | RC-1 payload |

The CRC input is the concatenation of ASCII `YSLZM-WIRE-2`, the first three
header bytes, and the payload.  There are no reserved payload bits.  The
seven-byte envelope precedes an RC-1 payload of at least four bytes.  A wire
is at most 16 MiB, and a catalog ID is in `1..65535`.

`format_version` is the permanent syntax discriminator.  Once a version is
published its decoder remains available forever.  Parameter values may change
in a new catalog without changing `format_version`; changing the
interpretation of an algorithm, field order, context shape, `half_up`, or
`bucket` requires a new format version.

## 2. RC-1

All arithmetic is unsigned 32-bit arithmetic.  Java implementations use a
`long` and mask with `0xFFFFFFFFL`; Python implementations mask with
`0xFFFFFFFF`.

```text
M32 = 0xFFFFFFFF
TOP = 1 << 24
BOT = 1 << 16

encoder: low = 0, range = M32, out = []

encode(cum, freq, total):
    require 0 < freq and cum + freq <= total <= 65536
    range = range // total
    low = (low + cum * range) & M32
    range = (range * freq) & M32
    normalize()

normalize():
    loop:
        if ((low ^ (low + range)) & M32) < TOP:
            pass
        elif range < BOT:
            range = (-low) & (BOT - 1)
        else:
            break
        out.append((low >> 24) & 0xFF)
        range = (range << 8) & M32
        low = (low << 8) & M32

finish():
    repeat four times:
        out.append((low >> 24) & 0xFF)
        low = (low << 8) & M32
```

The decoder starts with `low = 0`, `range = M32`, `pos = 0`, and reads four
big-endian bytes into `code`.  `nextByte()` returns the next byte or zero after
the input ends.

```text
get_freq(total):
    range = range // total
    v = ((code - low) & M32) // range
    return min(v, total - 1)

decode(cum, freq):
    low = (low + cum * range) & M32
    range = (range * freq) & M32
    normalize_dec()

normalize_dec():
    same condition and range branch as normalize()
    code = ((code << 8) | nextByte()) & M32
    range = (range << 8) & M32
    low = (low << 8) & M32
```

`get_freq` and its immediately following `decode` are one operation; no
other coding action is inserted between them.  The coder uses integer
division only, and never floating point or arbitrary-precision enumeration
arithmetic.

## 3. Probability primitives

### 3.1 Adaptive symbols

`Counts` is indexed by `(field_id, context_key)` and owns only the adaptive
counts `n[]`.  The pseudocount vector `a[]` is supplied on every call and is
not part of the key.  A table is lazy-created with zero counts, survives for
the whole message, and is discarded at message end.  Tables are not shared
between fields.

```text
f[i] = a[i] + 32 * n[i]
total = sum(f)
p(i) = f[i] / total
```

After every update, increment the selected count.  If
`sum(a) + 32 * sum(n) > 65536`, replace every `n[i]` with `n[i] >> 1`.
The `sum(a)` in this test is from the current call.

```text
half_up(num, den) = (2 * num + den) // (2 * den)
Perks(A): a[i] = max(1, half_up(32, A))
KT:       a[i] = 16
```

Do not use the host language's `round`.  Frozen default vectors are:

| Field | Alphabet | Default |
| --- | ---: | --- |
| F1 status | `status_count` | Perks(`status_count`); catalog 1 resolves to `3` |
| F2 slot_mode | `3` | Perks `11` |
| F3 slot_k | `max_n - 1` | Perks(`max_n - 1`); catalog 1 resolves to `2` |
| F6 draw_zero | `4` | Perks `8` |
| F10 override_flag | `2` | Perks `16` |
| F11 novel flag | `2` | KT `16` |
| F11 seen symbol | `t` | KT `16` |

### 3.2 Subset chain

For `n` positions and a selected subset of size `k`, maintain `rk` selected
positions still to emit.  At position `j`, let `r = n - j`.

```text
interval(n, rk, w, j):
    if w is None:
        return (r - rk, rk, r)
    tot = sum(w[j:n])
    f = clamp(rk * w[j], 1, tot - 1)
    return (tot - f, f, tot)
```

`clamp(x, lo, hi)` is ordinary integer clamping.  The selected interval is
`[tot - f, tot)` and the unselected interval is `[0, tot - f)`.

For `j = 0..n-1`, stop with `break` when `rk == 0` or `rk == r`; otherwise
encode/decode the interval and decrement `rk` only for a selected position.
The decoder compares `get_freq(tot)` with `tot - f`.  Weighted vectors and all
of their suffix sums are positive and at most 65536.  A vector of all ones is
byte-for-byte equivalent to the unweighted path.

### 3.3 F11 surjective value model

F11 sends an explicit alphabet of `t` symbols.  It therefore requires every
symbol to occur at least once.  `seen[t]` and `nseen` are global to F11;
symbol counters are separate for each value context `c` (the anchor bucket).

For a call with `rem` values including the current value, let `u = t - nseen`.
Reject when `rem < u`.  If `rem == u`, novel is forced and no flag bit is
written; the encoder must reject an already-seen input symbol in this case.
If `u == 0`, novel is forced false with no flag bit.  Otherwise encode novel
with the KT binary model in context `c`.

For novel, encode the symbol's index in the ascending list of unseen symbols
uniformly in `[0,u)`, mark it seen, and increment `nseen`.  For an old symbol,
use `f[i] = 16 + 32 * cnt_c[i]` for seen symbols and zero for unseen symbols,
then encode the selected symbol.  Increment `cnt_c[sym]` after either branch.
For each context, apply the same `65536` halving rule using the currently seen
symbols' `sum(16)` plus `32 * sum(cnt_c)`.  Before coding an old symbol the
total must still fit the RC-1 limit, including symbols first seen in other
contexts in the meantime.

## 4. Payload fields

Fields are emitted in this exact order.  Every context listed is reconstructed
from earlier decoded values.

| Field | Encoding | Context |
| --- | --- | --- |
| F0 width | one uniform bit; if set, 11 uniform bits for `width - 120` | none |
| F1 status | one adaptive symbol for each of the selected catalog's `P` ordinary pools | previous status, first context 0 |
| F2 slot_mode | adaptive `NONE=0`, `ALL=1`, `MIXED=2` for each `n>0` pool | this pool's status |
| F3 slot_k | adaptive symbol `k - 1` for every MIXED pool | one model, no `n` grouping |
| F4 slot_subset | subset chain for every MIXED pool | pool `slot_weight` |
| F5 draw_present | one uniform bit | none |
| F6 draw_zero | adaptive 4-state symbol for each pool pair `(0,1),(2,3),...` | `(mode[2i], mode[2i+1])` |
| F7 draw_singleton | one uniform bit when the ordinary count is odd | none |
| F8 alphabet_size | uniform `t - 1` in `[0, nonzero_count)` | none |
| F9 alphabet | one uniform path bit plus the selected path | none |
| F10 override_flag | adaptive binary symbol for each eligible pair | one model |
| F11 draw_value | surjective model, all anchors then all overrides | contributing pool's `k` bucket |
| F12 background | two uniform bits for default/all-zero/all-one/mixed across the selected catalog's `B` background pools; mixed writes `k-1` then subset | none |

Pool pairs use state bits `(first_nonzero << 1) | second_nonzero`.  If a pair
has one nonzero pool, that pool supplies the anchor.  If both are nonzero,
the first pool supplies the anchor and the second inherits it by default; an
override flag means the second value is emitted in the override segment.
An override equal to its anchor is invalid.  The odd final pool, if present,
is its own anchor.  F11 order is all anchors in pair order (then the
singleton), followed by all override values in pair order.  The total count
is exactly one value for each nonzero pair, one for a nonzero singleton, and
one for each override.

For a pool with `n=0`, mode is `NA=3` and no subset is present.  A pool with
`n=1` may not be MIXED.  Every MIXED `k` satisfies `0 < k < n`.  Width is
`120..1200` inclusive.  A background mixed state has both a zero and a one.

### F9 path selection

Encode both branches into fresh temporary coders and compare their finished
byte lengths.  Select the combination branch on a tie.

* Path 0, combination: Elias gamma of `max`, then a subset of `t-1` values
  from `1..max-1`, using `priors.alphabet_weight` when present.
* Path 1, delta: Elias gamma for `[alpha[0], alpha[1]-alpha[0], ...]`.

`params.alphabet_max_bound` is the combination-path and prior-vector bound.
When `max` exceeds that catalog parameter, path 0 is unavailable and the
selector is forced to path 1.  Both paths remain subject to the codec hard
bound `ALPHABET_MAX_BOUND = 65537`.

Elias gamma writes `width = bit_length(v)-1` zero bits, one bit, then the
`width` high-to-low value bits.  `max <= ALPHABET_MAX_BOUND = 65537`, so the
combination subset has a total no greater than 65536.  The longest permitted
gamma unary prefix is 17 bits.

### F12 background

State `0` means absent/default, `1` all zero, `2` all one, and `3` mixed.
For state 3, first uniformly encode `k-1` over `0..B-2`, then encode the
`k`-subset of the selected catalog's `B` background pools.  Catalog ID 1
uses `B=126`; IDs 2 and 3 use `B=132`; IDs 4 through 7 use `B=144`.  The order
is required because the subset chain needs `k`.

## 5. Catalog v2

Catalog IDs become append-only and immutable when first published.  The
earlier catalog-1 draft had no APK, signature, or public wire, so this rebase
deletes that unpublished draft and assigns ID 1 to the new table.  After this
catalog is published, changing it requires a new ID and no published ID may be
reused.

| Published catalog ID | Ordinary pools | Background pools |
| ---: | ---: | ---: |
| 1 | 209 | 126 |
| 2 | 214 | 132 |
| 3 | 218 | 132 |
| 4 | 220 | 144 |
| 5 | 223 | 144 |
| 6 | 223 | 144 |
| 7 | 223 | 144 |

Loaders derive both dimensions from the catalog.  They accept `ordinary` length `1..65535`, `background` length `0..65535`,
`status_count` `2..64`, and `max_n` `2..65536`; any violation rejects the
entire catalog.  Every ordinary pool has `n <= max_n`.  This is the condition
that allows `n=14` for a catalog with `max_n=14`.  The F3 alphabet
has `max_n-1` symbols.  Every MIXED pool has `k<n` and F3 encodes
`k-1`.  `status_schema` and
`coordinate_sha256` are not v2 fields and must not be emitted or accepted by
the v2 loader.

The compact key sequence is an ordered subset of the source mini-program pool
sequence.  Every source entry is either present in C2 or has a non-empty
`c2_excluded_reason`.  An included entry may not carry that marker.  The source
table for catalog ID 1 has 210 ordinary and 126 background pools.  The
source table for catalog ID 3 has 219 ordinary and 132 background pools.  Both
compact catalogs exclude `xmcl5` with the reason
`无同名游戏数据，无法判定拥有状态`.  A wire states values for its selected catalog.
Consumers treat pools outside that catalog as unreported or unknown.

### 5.1 Catalog JSON Schema

The following is the complete structural schema.  Constraints involving a
pool's declared `n`, strictly increasing bucket values, exact dynamic prior
dimensions, pool-key membership, and suffix sums are additionally enforced by
the loader as stated below the schema.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://yslzm.example/schema/yka-catalog-v2.json",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema_version", "catalog_id", "scale", "default_width", "status_count", "coordinate_rule_version", "ordinary", "background", "params", "priors", "content_sha256"],
  "properties": {
    "schema_version": {"const": 2},
    "catalog_id": {"type": "integer", "minimum": 1, "maximum": 65535},
    "scale": {"type": "integer", "minimum": 1},
    "default_width": {"type": "integer", "minimum": 120, "maximum": 1200},
    "status_count": {"type": "integer", "minimum": 2, "maximum": 64},
    "coordinate_rule_version": {"type": "string", "minLength": 1},
    "ordinary": {"type": "array", "minItems": 1, "maxItems": 65535, "items": {"$ref": "#/$defs/ordinaryPool"}},
    "background": {"type": "array", "minItems": 0, "maxItems": 65535, "items": {"$ref": "#/$defs/backgroundPool"}},
    "params": {"$ref": "#/$defs/params"},
    "priors": {"$ref": "#/$defs/priors"},
    "content_sha256": {"type": "string", "pattern": "^[0-9a-fA-F]{64}$"}
  },
  "$defs": {
    "pair": {"type": "array", "prefixItems": [{"type": "integer", "minimum": 0}, {"type": "integer", "minimum": 0}], "items": false},
    "ordinaryPool": {
      "type": "object", "additionalProperties": false,
      "required": ["key", "name", "n", "slots", "source", "center_integer_pairs"],
      "properties": {
        "key": {"type": "string", "minLength": 1},
        "name": {"type": "string"},
        "n": {"type": "integer", "minimum": 0, "maximum": 65536},
        "slots": {"type": "array", "maxItems": 65536, "items": {"$ref": "#/$defs/pair"}},
        "source": {"type": "array", "prefixItems": [{"type": "integer", "minimum": 0}, {"type": "integer", "minimum": 0}], "items": false},
        "center_integer_pairs": {"type": "array", "maxItems": 65536, "items": {"$ref": "#/$defs/pair"}}
      }
    },
    "backgroundPool": {
      "type": "object", "additionalProperties": false,
      "required": ["key", "name"],
      "properties": {"key": {"type": "string", "minLength": 1}, "name": {"type": ["string", "null"]}}
    },
    "positiveVector": {"type": "array", "minItems": 1, "items": {"type": "integer", "minimum": 1}},
    "poolVectorMap": {"type": "object", "additionalProperties": {"$ref": "#/$defs/positiveVector"}},
    "drawZeroMap": {"type": "object", "additionalProperties": {"$ref": "#/$defs/positiveVector"}},
    "valueEntry": {
      "type": "object", "additionalProperties": false, "required": ["flag", "sym"],
      "properties": {"flag": {"type": "array", "minItems": 2, "maxItems": 2, "items": {"type": "integer", "minimum": 1}}, "sym": {"$ref": "#/$defs/positiveVector"}}
    },
    "params": {
      "type": "object", "additionalProperties": false,
      "required": ["anchor_k_buckets", "max_n", "alphabet_max_bound"],
      "properties": {
        "anchor_k_buckets": {"type": "array", "items": {"type": "integer", "minimum": 0}},
        "max_n": {"type": "integer", "minimum": 2, "maximum": 65536},
        "alphabet_max_bound": {"type": "integer", "minimum": 1, "maximum": 65537}
      }
    },
    "priors": {
      "type": "object", "additionalProperties": false,
      "properties": {
        "status": {"$ref": "#/$defs/poolVectorMap"},
        "mode": {"$ref": "#/$defs/poolVectorMap"},
        "k": {"$ref": "#/$defs/poolVectorMap"},
        "slot_weight": {"$ref": "#/$defs/poolVectorMap"},
        "draw_zero": {"$ref": "#/$defs/drawZeroMap"},
        "override": {"type": "array", "minItems": 2, "maxItems": 2, "items": {"type": "integer", "minimum": 1}},
        "value": {"type": "object", "additionalProperties": {"$ref": "#/$defs/valueEntry"}},
        "alphabet_weight": {"$ref": "#/$defs/positiveVector"},
        "bg_weight": {"$ref": "#/$defs/positiveVector"}
      }
    }
  }
}
```

The root `priors` member is emitted as `{}` in the v1 catalog.  A missing
`priors` member is interpreted as `{}` by the loader for input compatibility,
but explicit JSON `null` is invalid.  When present, `priors` may contain any
subset of the nine frozen keys; a missing key or missing pool/bucket entry
falls back to the scalar defaults above.  No `null` placeholder is used.

The loader rejects unknown root fields, including `status_schema` and
`coordinate_sha256`.  Present vectors contain only positive integers.  The
`status`, `mode`, `k`, and `slot_weight` maps use ordinary pool keys and have
lengths `status_count`, 3, `max_n-1`, and that pool's `n`, respectively.
`draw_zero` keys are `<mode_a>_<mode_b>`, where each mode is `0..3`
(including `NA=3` for an `n=0` pool), and have length 4; `override` has
length 2.  `value` entries have a flag vector of length 2 and a non-empty
positive `sym` vector; at runtime the prefix used for `t` must have length at
least `t`.  `alphabet_weight` has length `alphabet_max_bound-1`, and
`bg_weight` has the selected catalog's background length.  Each prior vector
sums to at most 65536.  `anchor_k_buckets` is strictly
increasing with non-negative elements.  The catalog hash is SHA-256 over the
ordered compact JSON object with `content_sha256` set to the empty string;
the hex case is not significant to the loader.

```text
bucket(k, bounds) = count(b in bounds where k > b)
```

Here `k` is the contributing pool's owned slot count: `n` for ALL, zero for
NONE, and the actual selected count for MIXED.  The bucket function and all
field order/context rules are syntax and are not changed by a catalog.

## 6. Signed dictionary schema v2

Dictionary v4 was the first C2 production dictionary and contained only catalog
ID 1.  Ver1.6-beta2 used dictionary v6 with immutable snapshots of IDs 1–3.
Ver1.7.0-beta1 and beta2 both use dictionary v10 and retain IDs 1–7. The decoder resolves
the ID written in the wire header.  The active ID guides new exports.

Signature algorithm, trust-anchor semantics, and signature domain remain `RSA-3072-PKCS1-v1_5-SHA256` and ASCII
`YKA-C1-DICTIONARY-V1` followed by one zero byte.

### 6.1 Dictionary JSON Schema

`catalog` below means the complete catalog-v2 schema in section 5.1.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://yslzm.example/schema/yka-dictionary-v2.json",
  "type": "object", "additionalProperties": false,
  "required": ["schema_version", "dictionary_version", "dictionary_id", "issued_at", "payload_sha256", "payload", "signature"],
  "properties": {
    "schema_version": {"const": 2},
    "dictionary_version": {"type": "integer", "minimum": 4, "maximum": 9007199254740991},
    "dictionary_id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"},
    "issued_at": {"type": "string", "minLength": 1},
    "payload_sha256": {"type": "string", "pattern": "^[0-9A-F]{64}$"},
    "payload": {
      "type": "object", "additionalProperties": false,
      "required": ["format", "active_catalog_id", "wire_contract", "format_versions", "catalogs"],
      "properties": {
        "format": {"const": "YKA-C1-DICTIONARY"},
        "active_catalog_id": {"type": "integer", "minimum": 1, "maximum": 65535},
        "wire_contract": {
          "type": "object", "additionalProperties": false,
          "required": ["profile", "header_domain", "catalog_id_encoding", "crc32", "crc_input", "entropy_coder", "probability_precision", "transport"],
          "properties": {
            "profile": {"const": "YSLZM-WIRE-2-v1"}, "header_domain": {"const": "YSLZM-WIRE-2"},
            "catalog_id_encoding": {"const": "u16be"}, "crc32": {"const": "IEEE-BE"},
            "crc_input": {"const": "domain|header|payload"}, "entropy_coder": {"const": "RC-1"},
            "probability_precision": {"const": 16}, "transport": {"const": ["base64"]}
          }
        },
        "format_versions": {
          "type": "array", "minItems": 1,
          "prefixItems": [
            {"const": {"version": 1, "profile": "C1-D3-AC-v1"}},
            {"const": {"version": 2, "profile": "C2-F2-AC-v1"}}
          ],
          "items": false
        },
        "catalogs": {"type": "array", "minItems": 1, "maxItems": 64, "items": {"$ref": "https://yslzm.example/schema/yka-catalog-v2.json"}}
      }
    },
    "signature": {
      "type": "object", "additionalProperties": false, "required": ["algorithm", "key_id", "value"],
      "properties": {"algorithm": {"const": "RSA-3072-PKCS1-v1_5-SHA256"}, "key_id": {"type": "string", "minLength": 1}, "value": {"type": "string", "contentEncoding": "base64"}}
    }
  }
}
```

Section 9.9 allows a second `format_versions` entry for wire format 2.

Catalog entries are strictly increasing by numeric `catalog_id`; the active
catalog must be present.  `payload_sha256` is uppercase SHA-256 of canonical
compact `payload` JSON.  The schema above is for a signed dictionary.  An
unsigned signing material omits only `signature`; its remaining root keys are
unchanged.

## 7. Serialization, unsigned materials, and signatures

Catalog and payload files use compact JSON with
`separators=(',', ':')` and UTF-8.  Canonical JSON for signatures sorts object
keys lexicographically, uses the same compact separators and UTF-8, preserves
array order, and emits no BOM.  Numbers in the v1 materials are integers (or
the existing JSON numeric spellings accepted by the shared canonicalizer).

The unsigned configuration material is:

```text
data/unsigned/config.payload.json
data/unsigned/config.signing-input.bin = canonical_json(config.payload.json)
```

The unsigned dictionary material is:

```text
data/unsigned/dictionary.payload.json
data/unsigned/dictionary.signing-input.bin =
    ASCII("YKA-C1-DICTIONARY-V1") || 0x00 || canonical_json(unsigned dictionary root)
```

The private key, trust anchor, and final signature are outside this reference
draft.  Unsigned materials are not a valid production configuration or
dictionary until the owning signer has added the signature object.

The v2 configuration registry maps published catalog IDs to their content
hashes.  The initial catalog 1 release used a registry with one entry and
configuration v6 (`20260826T145506Z-v00000006`).  Ver1.6-beta2 used a registry
for IDs 1–3 and configuration v9 (`20261019T060000Z-v00000009`).
Ver1.7.0-beta1 and beta2 both use configuration v13 and a registry for IDs 1–7. Configuration
`config_version` is monotonic.  All four section hashes
(`compatibility_profiles`, `compact_catalog`, `compact_registry`, and
`pool_catalog`) are recomputed over canonical compact section JSON.

## 8. Compatibility and evolution

This public release has no compatibility path for old codec versions, J1, T2,
Base4096, or unpublished pre-rebase C2 catalog generations.  A dictionary
containing the published catalog named by a wire can decode it.  A consumer
treats a pool absent from that catalog as unknown and rejects an in-catalog
value outside the declared domain.
Adding a catalog is the supported evolution path.  If the wire grammar or its
interpretation changes, publish a new `format_version` and retain the old
decoder permanently.

## 9. Wire format 2

Format 2 encodes the rows of format 1 for the same catalog-v2 catalogs and the
same Base64 transport.  It needs no new catalog or dictionary: a catalog that
decodes format 1 decodes format 2.  It keeps RC-1 arithmetic, the unweighted
subset chain, Elias gamma, the alphabet coding of F8 and F9, and the surjective
value model.  It changes the envelope, the flush, the field order and the
probability contexts.  Catalog `priors` are not read by format 2.

A catalog is usable with format 2 when it has at most 2048 ordinary pools and
`max_n <= 16384`.  Encoders and decoders reject format 2 for any other catalog;
format 1 remains available for it.  These limits keep every range-coder total
within 65536.

### 9.1 Envelope

| Offset | Size | Meaning |
| --- | ---: | --- |
| 0 | 1 | `format_version = 0x02` |
| 1 | 1–3 | `catalog_id`, unsigned LEB128, least significant group first |
| next | 3 | check, big endian |
| next | rest | RC-1 payload, possibly empty |

The LEB128 form is minimal: a multi-byte form whose last byte is zero is
invalid, and the value is in `1..65535`.  The check is the low 24 bits of the
IEEE CRC-32 of ASCII `YSLZM-WIRE-3`, the version byte, the LEB128 bytes and the
payload.  A valid wire is 5 bytes through 16 MiB.

### 9.2 Flush

`encode` and `normalize` are those of section 2.  The decoder is unchanged and
still reads zero after the input ends.  `finish` is replaced by:

```text
finish_trimmed():
    for count in 0, 1, 2, 3, 4:
        unit = 256 ** (4 - count)
        V = ceil(low / unit) * unit
        if V <= low + range - 1 and V <= M32:
            append the first `count` big-endian bytes of V
            return
```

After `normalize`, `range >= BOT`, so the loop returns with `count <= 2`.

### 9.3 Adaptive symbols

Format 2 tables are indexed by `(field, context)` and hold counts `n[]` of a
fixed size per field.  A call supplies a prior vector `a[]` that may be shorter
than the table; only symbols `0..len(a)-1` can occur in that call.

```text
f[i] = a[i] + 32 * n[i]        for i < len(a)
total = sum(f)
after coding: n[symbol] += 1; if sum(n) > 1024: n[i] = n[i] >> 1 for all i
```

`sum(n)` is over the whole table.  Every prior vector sums to at most 32768.

### 9.4 Payload fields

Fields are emitted in this order.

| Field | Encoding | Context | Prior |
| --- | --- | --- | --- |
| P0 width | as F0 | none | — |
| P1 draw_present | one uniform bit | none | — |
| P2 pair state | adaptive 4-state symbol for each pool pair `(0,1),(2,3),...` | `(shape, previous pair state)`, first previous is 0 | by shape |
| P3 draw_singleton | one uniform bit when the ordinary count is odd | none | — |
| P4 alphabet_size | as F8 | none | — |
| P5 alphabet | as F9, without weights | none | — |
| P6 override_flag | adaptive binary symbol for each pair in state 3 | previous override flag, first is 0 | `[16, 16]` |
| P7 draw_value | surjective model, all anchors, the singleton, then all overrides | one context | 9.6 |
| P8 mode | adaptive `NONE=0`, `ALL=1`, `MIXED=2` for each `n>0` pool | `bucket(draw)` of the pool | `MODE_PRIOR[bucket]` |
| P9 slot_k | adaptive symbol `k - 1` for each MIXED pool with `n > 2`; table size `max_n - 1` | `bucket(draw)` | `k_prior(draw, n)`, length `n - 1` |
| P10 slot_subset | unweighted subset chain for each MIXED pool | — | — |
| P11 status | adaptive symbol for each ordinary pool | 9.5 | 9.5 |
| P12 background | as F12, without weights | none | — |

P1 through P7 exist only as in format 1: P2 through P7 are present when P1 is
set.  A pair state is `(first_nonzero << 1) | second_nonzero`.  `shape` is
`((n_first > 0) << 1) | (n_second > 0)`.  Anchors, inheritance and overrides
are those of section 4.  A MIXED pool with `n = 2` has `k = 1` and writes no
P9 symbol.  A pool with `n = 1` may not be MIXED.

```text
bucket(d) = count(b in (1, 16, 32, 64, 128) where d >= b)

P2 prior:  shape 0 -> [29, 1, 1, 1]
           shape 3 -> [4, 1, 1, 28]
           shape 1 or 2 -> [8, 8, 8, 8]

MODE_PRIOR (NONE, ALL, MIXED):
    bucket 0 -> [56,  6,  2]
    bucket 1 -> [16,  1, 47]
    bucket 2 -> [ 2,  1, 61]
    bucket 3 -> [ 1,  3, 60]
    bucket 4 -> [ 1, 24, 39]
    bucket 5 -> [ 1, 58,  5]

k_prior(d, n):
    e = 1 if d == 0 else clamp((d + 8) // 16, 1, n - 1)
    a[j] = 32 >> min(abs(j - (e - 1)), 5)        for j in 0..n-2
```

### 9.5 Status

Statuses are coded last, in catalog order, with the pool's mode and ownership
known.  `C` is `status_count`.  `key` is true when the pool owns the slot with
catalog index 1.  `prev` is the status of the previous pool with `n = 0`, or 0
before the first one.

| Pool | Context | Prior |
| --- | --- | --- |
| `n = 0` | `prev` | every entry 2, entry `prev` 32 |
| NONE | `C` | every entry 1, entry 0 is 64 |
| MIXED, not `key` | `C + 1` | every entry 1, entry 0 is 64 |
| MIXED, `key` | `C + 2` | every entry 1, entry 0 is 4, entry 1 is 32 |
| ALL | `C + 3` | every entry 2, entry `min(2, C - 1)` is 32 |

### 9.6 Value model

The model of section 3.3 is used with one context.  The novel flag uses the
adaptive rule of 9.3 with prior `[16, 16]`.  An old symbol uses
`f[i] = 16 + 32 * cnt[i]` over the seen symbols.  `cnt[symbol]` is incremented
after every value, and all of `cnt` is halved when `sum(cnt) > 1024`.

### 9.7 Alphabet path

The path selector of F9 is unchanged, including its comparison: both branches
are encoded into fresh temporary coders and finished with the four-byte
`finish` of section 2, and the combination branch is taken on a tie.

### 9.8 Canonical form

A wire of either format is valid only when decoding succeeds and encoding the
decoded rows reproduces the wire byte for byte.  A decoder without an encoder
establishes the same property with these checks:

* at every normalization shift, the top byte of `code` equals the top byte of
  `low` before both are shifted;
* at the end, with `S` the number of shifts: format 1 has exactly `S + 4`
  payload bytes and `code == low`; format 2 has exactly `S + count` payload
  bytes and `code == V` for the `count` and `V` of `finish_trimmed`;
* the alphabet path bit equals the selector rule of 9.7;
* a background state of all-zero or all-one names a non-empty background list.

Format 2 has little structural redundancy.  A truncated or altered payload is
often the valid encoding of other rows, so accidental damage is caught by the
24-bit check.

### 9.9 Dictionary declaration

`format_versions` in a signed dictionary is either the format 1 entry alone or
that entry followed by `{"version": 2, "profile": "C2-F2-AC-v1"}`.  Decoders
accept both wire formats with either list.  An exporter may use the second
entry as the signal to write format 2.  `wire_contract` describes the format 1
envelope and is unchanged.

### 9.10 Frozen vectors

`data/vectors/c2_f2_vectors.json` holds the format 2 wires of S1–S5 on catalog
1 and of `examples/catalog7.json` on catalog 7, and a list of wires of both
formats with the expected decision: the SHA-256 of the canonical JSON, or null
for a wire that must be rejected.

| Sample | Canonical JSON | Format 1 wire | Format 2 wire |
| --- | ---: | ---: | ---: |
| S1 | 9688 B | 206 B | 171 B |
| S2 | 13015 B | 226 B | 192 B |
| S3 | 6564 B | 140 B | 122 B |
| S4 | 10016 B | 240 B | 203 B |
| S5 | 7908 B | 234 B | 196 B |
| catalog 7 example | 4751 B | 21 B | 14 B |
