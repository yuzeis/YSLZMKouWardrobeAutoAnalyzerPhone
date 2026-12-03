"use strict";

// C2 decoder for the mini-program: wire formats 1 and 2.
// Source of sdk/miniprogram/yka-c2.js; build with tools/build_mp_sdk.sh.

var M32 = 4294967295;
var TOP = 16777216;
var BOT = 65536;
var LIMIT = 65536;
var SCALE = 32;
var MIN_WIDTH = 120;
var MAX_WIDTH = 1200;
var MAX_WIRE_BYTES = 16777216;
var MAX_BASE64_CHARS = 4 * Math.ceil(MAX_WIRE_BYTES / 3);
var ALPHABET_MAX_BOUND = 65537;
var MAX_GAMMA_PREFIX = 17;
var MAX_SAFE_INTEGER = 9007199254740991;
var MODE_NONE = 0;
var MODE_ALL = 1;
var MODE_MIXED = 2;
var MODE_NA = 3;
// "YSLZM-WIRE-2" and "YSLZM-WIRE-3"
var HEADER_DOMAIN_1 = new Uint8Array([89, 83, 76, 90, 77, 45, 87, 73, 82, 69, 45, 50]);
var HEADER_DOMAIN_2 = new Uint8Array([89, 83, 76, 90, 77, 45, 87, 73, 82, 69, 45, 51]);
var BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
var NOT_CANONICAL = "wire is not canonical C2";

// Format 2 constants.
var F2_MAX_ORDINARY = 2048;
var F2_MAX_N = 16384;
var F2_HALVE_ABOVE = 1024;
var F2_DRAW_BOUNDS = [1, 16, 32, 64, 128];
var F2_PAIR_PRIOR_NO_SLOTS = [29, 1, 1, 1];
var F2_PAIR_PRIOR_SLOTS = [4, 1, 1, 28];
var F2_PAIR_PRIOR_OTHER = [8, 8, 8, 8];
var F2_FLAG_PRIOR = [16, 16];
var F2_VALUE_PRIOR = 16;
var F2_MODE_PRIOR = [[56, 6, 2], [16, 1, 47], [2, 1, 61], [1, 3, 60], [1, 24, 39], [1, 58, 5]];
var F2_K_PEAK = 32;
var F2_K_MAX_SHIFT = 5;
var F2_KEY_SLOT = 1;

var catalogStoreModule = require("./catalog-store.js");

function C2Error(message) {
  this.name = "C2Error";
  this.message = message;
  if (Error.captureStackTrace) Error.captureStackTrace(this, C2Error);
}
C2Error.prototype = Object.create(Error.prototype);
C2Error.prototype.constructor = C2Error;

function fail(message) {
  throw new C2Error(message);
}

function isInteger(value) {
  return typeof value === "number" && isFinite(value) && Math.floor(value) === value &&
    Math.abs(value) <= MAX_SAFE_INTEGER;
}

function u32(value) {
  return value >>> 0;
}

function sum(values, from) {
  var total = 0;
  for (var index = from || 0; index < values.length; index += 1) total += values[index];
  return total;
}

function asBytes(value) {
  if (value instanceof Uint8Array) return value;
  if (typeof ArrayBuffer !== "undefined" && value instanceof ArrayBuffer) return new Uint8Array(value);
  if (typeof ArrayBuffer !== "undefined" && ArrayBuffer.isView && ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (Array.isArray(value)) {
    if (value.length > MAX_WIRE_BYTES) fail("wire length is invalid");
    var bytes = new Uint8Array(value.length);
    for (var index = 0; index < value.length; index += 1) {
      if (!isInteger(value[index]) || value[index] < 0 || value[index] > 255) fail("byte array is invalid");
      bytes[index] = value[index];
    }
    return bytes;
  }
  fail("wire must be bytes");
}

function base64ToBytes(text) {
  if (typeof text !== "string") fail("base64 input must be a string");
  if (text.length > MAX_BASE64_CHARS || text.length % 4 !== 0) fail("base64 length is invalid");
  var first = text.indexOf("=");
  var body = first < 0 ? text.length : first;
  var padding = first < 0 ? 0 : text.length - first;
  if (padding > 2 || padding !== (4 - body % 4) % 4) fail("base64 padding is invalid");
  var index;
  if (first >= 0) {
    for (index = first; index < text.length; index += 1) {
      if (text.charAt(index) !== "=") fail("base64 padding is invalid");
    }
  }
  var length = 3 * (text.length / 4) - padding;
  if (length > MAX_WIRE_BYTES) fail("wire length is invalid");
  var output = new Uint8Array(length);
  var offset = 0;
  var buffer = 0;
  var bits = 0;
  for (index = 0; index < body; index += 1) {
    var digit = BASE64_ALPHABET.indexOf(text.charAt(index));
    if (digit < 0) fail("base64 character is invalid");
    buffer = buffer * 64 + digit;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      output[offset++] = Math.floor(buffer / Math.pow(2, bits)) & 255;
      buffer %= Math.pow(2, bits);
    }
  }
  // Canonical Base64 leaves no set bits after the last whole byte.
  if (bits >= 6 || buffer !== 0) fail("base64 length is invalid");
  return output;
}

var CRC_TABLE = new Uint32Array(256);
(function () {
  for (var index = 0; index < 256; index += 1) {
    var value = index;
    for (var bit = 0; bit < 8; bit += 1) value = value & 1 ? 3988292384 ^ (value >>> 1) : value >>> 1;
    CRC_TABLE[index] = value >>> 0;
  }
})();

function crc32(parts) {
  var crc = M32;
  for (var part = 0; part < parts.length; part += 1) {
    var bytes = parts[part];
    for (var index = 0; index < bytes.length; index += 1) {
      crc = (CRC_TABLE[(crc ^ bytes[index]) & 255] ^ (crc >>> 8)) >>> 0;
    }
  }
  return (crc ^ M32) >>> 0;
}

// RC-1 decoder that also proves the input is the encoder's own output.
// Its low/range follow the encoder exactly, so every byte the encoder would
// emit is known when the decoder drops the matching input byte.
function RangeDecoder(bytes) {
  this.buf = bytes;
  this.low = 0;
  this.range = M32;
  this.pos = 0;
  this.shifts = 0;
  this.code = 0;
  for (var index = 0; index < 4; index += 1) this.code = u32(this.code * 256 + this.nextByte());
}

RangeDecoder.prototype.nextByte = function () {
  var value = this.pos < this.buf.length ? this.buf[this.pos] : 0;
  this.pos += 1;
  return value;
};

RangeDecoder.prototype.getFreq = function (total) {
  if (!isInteger(total) || total <= 0 || total > LIMIT) fail("invalid range total");
  this.range = Math.floor(this.range / total) >>> 0;
  if (this.range === 0) fail("range became zero");
  var value = Math.floor(u32(this.code - this.low) / this.range);
  return Math.min(value, total - 1);
};

RangeDecoder.prototype.decode = function (cumulative, frequency) {
  if (!isInteger(cumulative) || !isInteger(frequency) || frequency <= 0 || cumulative < 0 ||
      cumulative + frequency > LIMIT) {
    fail("invalid range interval");
  }
  this.low = u32(this.low + cumulative * this.range);
  this.range = u32(this.range * frequency);
  for (;;) {
    if (u32(this.low ^ u32(this.low + this.range)) >= TOP) {
      if (this.range >= BOT) break;
      this.range = u32(-this.low & (BOT - 1));
    }
    if (this.code >>> 24 !== this.low >>> 24) fail(NOT_CANONICAL);
    this.shifts += 1;
    this.code = u32(this.code * 256 + this.nextByte());
    this.range = u32(this.range * 256);
    this.low = u32(this.low * 256);
  }
};

// Format 1 ends with the four bytes of low.
RangeDecoder.prototype.finishFormat1 = function () {
  if (this.shifts + 4 !== this.buf.length || this.code !== this.low) fail(NOT_CANONICAL);
};

// Format 2 ends with the shortest prefix of a value V in [low, low + range).
RangeDecoder.prototype.finishFormat2 = function () {
  for (var count = 0; count <= 4; count += 1) {
    var unit = Math.pow(256, 4 - count);
    var value = Math.ceil(this.low / unit) * unit;
    if (value <= this.low + this.range - 1 && value <= M32) {
      if (this.shifts + count !== this.buf.length || this.code !== value) fail(NOT_CANONICAL);
      return;
    }
  }
  fail(NOT_CANONICAL);
};

function decodeUniform(coder, total) {
  var value = coder.getFreq(total);
  coder.decode(value, 1);
  return value;
}

// Encoder arithmetic without output, to count the bytes a field would take.
function ShiftCounter() {
  this.low = 0;
  this.range = M32;
  this.shifts = 0;
}

ShiftCounter.prototype.encode = function (cumulative, frequency, total) {
  this.range = Math.floor(this.range / total) >>> 0;
  this.low = u32(this.low + cumulative * this.range);
  this.range = u32(this.range * frequency);
  for (;;) {
    if (u32(this.low ^ u32(this.low + this.range)) >= TOP) {
      if (this.range >= BOT) break;
      this.range = u32(-this.low & (BOT - 1));
    }
    this.shifts += 1;
    this.range = u32(this.range * 256);
    this.low = u32(this.low * 256);
  }
};

function countGamma(coder, value) {
  var width = 0;
  while (Math.pow(2, width + 1) <= value) width += 1;
  var index;
  for (index = 0; index < width; index += 1) coder.encode(0, 1, 2);
  coder.encode(1, 1, 2);
  for (index = width - 1; index >= 0; index -= 1) {
    coder.encode(Math.floor(value / Math.pow(2, index)) % 2, 1, 2);
  }
}

function alphabetPathShifts(alphabet, path) {
  var coder = new ShiftCounter();
  var index;
  if (path === 0) {
    var maximum = alphabet[alphabet.length - 1];
    countGamma(coder, maximum);
    var n = maximum - 1;
    var remaining = alphabet.length - 1;
    var next = 0;
    for (index = 0; index < n; index += 1) {
      var slots = n - index;
      if (remaining === 0 || remaining === slots) break;
      if (alphabet[next] - 1 === index) {
        coder.encode(slots - remaining, remaining, slots);
        remaining -= 1;
        next += 1;
      } else {
        coder.encode(0, slots - remaining, slots);
      }
    }
  } else {
    var previous = 0;
    for (index = 0; index < alphabet.length; index += 1) {
      countGamma(coder, alphabet[index] - previous);
      previous = alphabet[index];
    }
  }
  return coder.shifts;
}

// The encoder takes the combination path when it is allowed and not longer.
function checkAlphabetPath(alphabet, path, bound) {
  var maximum = alphabet[alphabet.length - 1];
  var expected = 1;
  if (maximum <= bound && alphabetPathShifts(alphabet, 0) <= alphabetPathShifts(alphabet, 1)) expected = 0;
  if (path !== expected) fail(NOT_CANONICAL);
}

function halfUp(numerator, denominator) {
  return Math.floor((2 * numerator + denominator) / (2 * denominator));
}

function perksVector(size) {
  if (!isInteger(size) || size <= 0) fail("alphabet size is invalid");
  var value = Math.max(1, halfUp(SCALE, size));
  var vector = new Array(size);
  for (var index = 0; index < size; index += 1) vector[index] = value;
  return vector;
}

function zeros(size) {
  var vector = new Array(size);
  for (var index = 0; index < size; index += 1) vector[index] = 0;
  return vector;
}

// Adaptive tables.  format 1 halves when sum(a) + 32 * sum(n) > 65536;
// format 2 halves when sum(n) > 1024.
function Counts(format) {
  this.format = format;
  this.tables = Object.create(null);
}

Counts.prototype.decodeSym = function (coder, key, prior, size) {
  var table = this.tables[key];
  if (!table) {
    table = zeros(size === undefined ? prior.length : size);
    this.tables[key] = table;
  }
  if (prior.length === 0 || prior.length > table.length) fail("context alphabet size changed");
  if (size === undefined && prior.length !== table.length) fail("context alphabet size changed");
  var total = 0;
  var index;
  for (index = 0; index < prior.length; index += 1) total += prior[index] + SCALE * table[index];
  var value = coder.getFreq(total);
  var cumulative = 0;
  for (index = 0; index < prior.length; index += 1) {
    var frequency = prior[index] + SCALE * table[index];
    if (value < cumulative + frequency) {
      coder.decode(cumulative, frequency);
      table[index] += 1;
      var counted = sum(table);
      if (this.format === 1 ? sum(prior) + SCALE * counted > LIMIT : counted > F2_HALVE_ABOVE) {
        for (var item = 0; item < table.length; item += 1) table[item] = Math.floor(table[item] / 2);
      }
      return index;
    }
    cumulative += frequency;
  }
  fail("adaptive symbol is out of range");
};

function catalogKeysMatch(object, keys) {
  if (Object.keys(object).length !== keys.length) return false;
  for (var index = 0; index < keys.length; index += 1) {
    if (!Object.prototype.hasOwnProperty.call(object, keys[index])) return false;
  }
  return true;
}

function isObject(value) {
  return value && typeof value === "object" && !Array.isArray(value);
}

function makeCatalog(source) {
  if (!isObject(source) || source.schema_version !== 2) fail("catalog schema is unsupported");
  var required = ["schema_version", "catalog_id", "scale", "default_width", "status_count",
    "coordinate_rule_version", "ordinary", "background", "params", "content_sha256"];
  var allowed = required.concat(["priors"]);
  var present = Object.keys(source);
  var index;
  for (index = 0; index < required.length; index += 1) {
    if (!Object.prototype.hasOwnProperty.call(source, required[index])) fail("catalog fields do not match schema");
  }
  for (index = 0; index < present.length; index += 1) {
    if (allowed.indexOf(present[index]) < 0) fail("catalog fields do not match schema");
  }
  if (!isInteger(source.catalog_id) || source.catalog_id < 1 || source.catalog_id > 65535) fail("catalog_id is invalid");
  if (!isInteger(source.default_width) || !isInteger(source.status_count) || !isInteger(source.scale)) {
    fail("catalog scalar is invalid");
  }
  if (source.default_width < MIN_WIDTH || source.default_width > MAX_WIDTH || source.status_count < 2 ||
      source.status_count > 64 || source.scale <= 0) {
    fail("catalog scalar is out of range");
  }
  if (typeof source.coordinate_rule_version !== "string" || source.coordinate_rule_version.length === 0 ||
      typeof source.content_sha256 !== "string" || source.content_sha256.length !== 64) {
    fail("catalog metadata is invalid");
  }
  if (Object.prototype.hasOwnProperty.call(source, "priors")) {
    if (!isObject(source.priors) || Object.keys(source.priors).length !== 0) {
      fail("non-empty priors are unsupported by this decoder");
    }
  }
  var ordinary = source.ordinary;
  var background = source.background;
  if (!Array.isArray(ordinary) || !Array.isArray(background) || ordinary.length < 1 ||
      ordinary.length > 65535 || background.length > 65535) {
    fail("catalog pool counts are out of range");
  }
  var params = source.params;
  if (!isObject(params) || !catalogKeysMatch(params, ["anchor_k_buckets", "max_n", "alphabet_max_bound"])) {
    fail("catalog params schema is invalid");
  }
  var buckets = params.anchor_k_buckets;
  if (!Array.isArray(buckets)) fail("anchor k buckets are invalid");
  for (index = 0; index < buckets.length; index += 1) {
    if (!isInteger(buckets[index]) || buckets[index] < 0 || (index > 0 && buckets[index] <= buckets[index - 1])) {
      fail("anchor k buckets are invalid");
    }
  }
  if (!isInteger(params.max_n) || params.max_n < 2 || params.max_n > 65536) fail("catalog max_n is invalid");
  if (!isInteger(params.alphabet_max_bound) || params.alphabet_max_bound < 1 ||
      params.alphabet_max_bound > ALPHABET_MAX_BOUND) {
    fail("alphabet max bound is invalid");
  }
  var keys = Object.create(null);
  var pool;
  var item;
  for (index = 0; index < ordinary.length; index += 1) {
    pool = ordinary[index];
    if (!isObject(pool) || !catalogKeysMatch(pool, ["key", "name", "n", "slots", "source", "center_integer_pairs"])) {
      fail("ordinary pool schema is invalid");
    }
    if (typeof pool.key !== "string" || pool.key.length === 0 || keys[pool.key]) fail("ordinary pool key is invalid");
    keys[pool.key] = true;
    if (!isInteger(pool.n) || pool.n < 0 || pool.n > params.max_n || typeof pool.name !== "string" ||
        !Array.isArray(pool.slots) || pool.slots.length !== pool.n) {
      fail("ordinary pool shape is invalid");
    }
    if (!Array.isArray(pool.source) || pool.source.length !== 2 || !isInteger(pool.source[0]) ||
        !isInteger(pool.source[1]) || pool.source[0] < 0 || pool.source[1] < 0) {
      fail("ordinary pool source is invalid");
    }
    if (!Array.isArray(pool.center_integer_pairs) || pool.center_integer_pairs.length !== pool.n) {
      fail("ordinary pool centers are invalid");
    }
    for (item = 0; item < pool.slots.length; item += 1) {
      var slot = pool.slots[item];
      if (!Array.isArray(slot) || slot.length !== 2 || !isInteger(slot[0]) || !isInteger(slot[1]) ||
          slot[0] < 0 || slot[1] < 0) {
        fail("ordinary pool slots are invalid");
      }
    }
    for (item = 0; item < pool.center_integer_pairs.length; item += 1) {
      var center = pool.center_integer_pairs[item];
      if (!Array.isArray(center) || center.length !== 2 || !isInteger(center[0]) || !isInteger(center[1]) ||
          center[0] < 0 || center[0] > source.scale || center[1] < 0 || center[1] > source.scale) {
        fail("ordinary pool centers are invalid");
      }
    }
  }
  for (index = 0; index < background.length; index += 1) {
    pool = background[index];
    if (!isObject(pool) || !catalogKeysMatch(pool, ["key", "name"]) || typeof pool.key !== "string" ||
        pool.key.length === 0 || keys[pool.key] || (pool.name !== null && typeof pool.name !== "string")) {
      fail("background pool is invalid");
    }
    keys[pool.key] = true;
  }
  return {
    catalogId: source.catalog_id,
    defaultWidth: source.default_width,
    statusCount: source.status_count,
    scale: source.scale,
    ordinary: ordinary,
    background: background,
    params: params
  };
}

function slotPoints(pool, width, scale) {
  var sourceWidth = pool.source[0];
  var sourceHeight = pool.source[1];
  var marker = Math.floor(sourceWidth / 20);
  if (sourceWidth === 0) {
    if (pool.center_integer_pairs.length !== 0) fail("zero source width");
    return [];
  }
  var points = [];
  var seen = Object.create(null);
  for (var index = 0; index < pool.center_integer_pairs.length; index += 1) {
    var center = pool.center_integer_pairs[index];
    var x = Math.floor((2 * center[0] * width - marker * scale + scale) / (2 * scale));
    var y = Math.floor((2 * center[1] * sourceHeight * width - marker * scale * sourceWidth + scale * sourceWidth) /
      (2 * scale * sourceWidth));
    var key = String(x) + "," + String(y);
    if (seen[key]) fail("slot points are not unique");
    seen[key] = true;
    points.push([x, y]);
  }
  return points;
}

function decodeSubset(coder, n, k) {
  if (!isInteger(n) || !isInteger(k) || n < 0 || k < 0 || k > n) fail("subset shape is invalid");
  var remaining = k;
  var selected = [];
  for (var index = 0; index < n; index += 1) {
    var slots = n - index;
    if (remaining === 0) break;
    if (remaining === slots) {
      for (var rest = index; rest < n; rest += 1) selected.push(rest);
      remaining = 0;
      break;
    }
    if (coder.getFreq(slots) < slots - remaining) {
      coder.decode(0, slots - remaining);
    } else {
      coder.decode(slots - remaining, remaining);
      selected.push(index);
      remaining -= 1;
    }
  }
  if (remaining !== 0) fail("subset is incomplete");
  return selected;
}

function readGamma(coder) {
  var width = 0;
  while (decodeUniform(coder, 2) === 0) {
    width += 1;
    if (width > MAX_GAMMA_PREFIX) fail("gamma prefix is too long");
  }
  var value = 1;
  for (var index = 0; index < width; index += 1) value = value * 2 + decodeUniform(coder, 2);
  return value;
}

function readWidth(coder, catalog) {
  var width = catalog.defaultWidth;
  if (decodeUniform(coder, 2) !== 0) {
    width = MIN_WIDTH;
    for (var shift = 10; shift >= 0; shift -= 1) width += decodeUniform(coder, 2) * Math.pow(2, shift);
    if (width === catalog.defaultWidth) fail("width override is invalid");
  }
  if (width < MIN_WIDTH || width > MAX_WIDTH) fail("width override is invalid");
  return width;
}

function readAlphabet(coder, t, catalog) {
  var alphabet = [];
  var index;
  var path = decodeUniform(coder, 2);
  if (path === 0) {
    var maximum = readGamma(coder);
    if (maximum > catalog.params.alphabet_max_bound || t > maximum) fail("alphabet maximum exceeds catalog bound");
    var selected = decodeSubset(coder, maximum - 1, t - 1);
    for (index = 0; index < selected.length; index += 1) alphabet.push(selected[index] + 1);
    alphabet.push(maximum);
  } else {
    var running = 0;
    for (index = 0; index < t; index += 1) {
      running += readGamma(coder);
      if (running > ALPHABET_MAX_BOUND) fail("alphabet is invalid");
      alphabet.push(running);
    }
  }
  if (alphabet.length !== t || alphabet[alphabet.length - 1] > ALPHABET_MAX_BOUND) fail("alphabet is invalid");
  checkAlphabetPath(alphabet, path, catalog.params.alphabet_max_bound);
  return alphabet;
}

function readBackground(coder, catalog) {
  var state = 2 * decodeUniform(coder, 2) + decodeUniform(coder, 2);
  if (state === 0) return null;
  var total = catalog.background.length;
  var index;
  var bits = [];
  if (state === 1 || state === 2) {
    for (index = 0; index < total; index += 1) bits.push(state === 2 ? 1 : 0);
    // An empty catalog list cannot be told apart from an absent one.
    if (total === 0) fail(NOT_CANONICAL);
    return bits;
  }
  if (total < 2) fail("mixed background is invalid");
  var k = decodeUniform(coder, total - 1) + 1;
  var selected = decodeSubset(coder, total, k);
  for (index = 0; index < total; index += 1) bits.push(0);
  for (index = 0; index < selected.length; index += 1) bits[selected[index]] = 1;
  return bits;
}

// Draw values of both formats: anchors, then overrides.
function assignDraws(draws, states, singleton, overridePairs, alphabet, decodeValue) {
  var items = [];
  var index;
  for (index = 0; index < states.length; index += 1) {
    if (states[index] & 2) items.push(2 * index);
    else if (states[index] & 1) items.push(2 * index + 1);
  }
  if (singleton) items.push(draws.length - 1);
  var anchors = items.length;
  for (index = 0; index < overridePairs.length; index += 1) items.push(2 * overridePairs[index] + 1);
  var symbols = [];
  for (index = 0; index < items.length; index += 1) symbols.push(decodeValue(items[index], items.length - index));
  for (index = 0; index < anchors; index += 1) draws[items[index]] = alphabet[symbols[index]];
  for (index = 0; index < states.length; index += 1) {
    if (states[index] === 3) draws[2 * index + 1] = draws[2 * index];
  }
  for (index = anchors; index < items.length; index += 1) {
    if (alphabet[symbols[index]] === draws[items[index] - 1]) fail("draw override must differ from anchor");
    draws[items[index]] = alphabet[symbols[index]];
  }
}

function nonzeroCount(states, singleton) {
  var count = singleton;
  for (var index = 0; index < states.length; index += 1) count += (states[index] >> 1) + (states[index] & 1);
  if (count === 0) fail("draw_present encodes no draw");
  return count;
}

// ---- format 1 ----

function ValueModel1(t) {
  this.seen = zeros(t);
  this.nseen = 0;
  this.flags = new Counts(1);
  this.symbolCounts = Object.create(null);
}

ValueModel1.prototype.decodeValue = function (coder, context, remaining) {
  var t = this.seen.length;
  var unseen = t - this.nseen;
  if (remaining < unseen) fail("value rem cannot cover unseen symbols");
  var novel = remaining === unseen ||
    (unseen !== 0 && this.flags.decodeSym(coder, "F11.flag:" + context, [16, 16]) !== 0);
  var counts = this.symbolCounts[context];
  if (!counts) {
    counts = zeros(t);
    this.symbolCounts[context] = counts;
  }
  var symbol = pickValue(coder, this, counts, novel);
  counts[symbol] += 1;
  if (16 * this.nseen + SCALE * sum(counts) > LIMIT) {
    for (var index = 0; index < counts.length; index += 1) counts[index] = Math.floor(counts[index] / 2);
  }
  return symbol;
};

// A novel symbol is a uniform index among unseen ones; an old symbol uses
// 16 + 32 * count over the seen ones.
function pickValue(coder, model, counts, novel) {
  var t = model.seen.length;
  var index;
  if (novel) {
    var unshown = [];
    for (index = 0; index < t; index += 1) if (!model.seen[index]) unshown.push(index);
    var symbol = unshown[decodeUniform(coder, unshown.length)];
    model.seen[symbol] = 1;
    model.nseen += 1;
    return symbol;
  }
  var total = 0;
  for (index = 0; index < t; index += 1) if (model.seen[index]) total += 16 + SCALE * counts[index];
  var value = coder.getFreq(total);
  var cumulative = 0;
  for (index = 0; index < t; index += 1) {
    if (!model.seen[index]) continue;
    var frequency = 16 + SCALE * counts[index];
    if (value < cumulative + frequency) {
      coder.decode(cumulative, frequency);
      return index;
    }
    cumulative += frequency;
  }
  fail("value symbol is out of range");
}

function anchorBucket(k, bounds) {
  var bucket = 0;
  for (var index = 0; index < bounds.length; index += 1) if (k > bounds[index]) bucket += 1;
  return bucket;
}

function readPayload1(payload, catalog) {
  var coder = new RangeDecoder(payload);
  var counts = new Counts(1);
  var ordinary = catalog.ordinary;
  var count = ordinary.length;
  var index;
  var width = readWidth(coder, catalog);

  var statuses = [];
  var previous = 0;
  var statusPrior = perksVector(catalog.statusCount);
  for (index = 0; index < count; index += 1) {
    previous = counts.decodeSym(coder, "F1:" + previous, statusPrior);
    statuses.push(previous);
  }
  var modes = [];
  var modePrior = perksVector(3);
  for (index = 0; index < count; index += 1) {
    if (ordinary[index].n === 0) {
      modes.push(MODE_NA);
    } else {
      var mode = counts.decodeSym(coder, "F2:" + statuses[index], modePrior);
      if (mode === MODE_MIXED && ordinary[index].n <= 1) fail("one-slot pool cannot be MIXED");
      modes.push(mode);
    }
  }
  var sizes = [];
  var kPrior = perksVector(catalog.params.max_n - 1);
  for (index = 0; index < count; index += 1) {
    if (modes[index] === MODE_MIXED) {
      var k = counts.decodeSym(coder, "F3", kPrior) + 1;
      if (k <= 0 || k >= ordinary[index].n) fail("slot k is invalid");
      sizes.push(k);
    } else {
      sizes.push(modes[index] === MODE_ALL ? ordinary[index].n : 0);
    }
  }
  var subsets = readSubsets(coder, ordinary, modes, sizes);

  var draws = zeros(count);
  if (decodeUniform(coder, 2) !== 0) {
    var states = [];
    var zeroPrior = perksVector(4);
    for (index = 0; index < Math.floor(count / 2); index += 1) {
      states.push(counts.decodeSym(coder, "F6:" + modes[2 * index] + "," + modes[2 * index + 1], zeroPrior));
    }
    var singleton = count % 2 ? decodeUniform(coder, 2) : 0;
    var t = decodeUniform(coder, nonzeroCount(states, singleton)) + 1;
    var alphabet = readAlphabet(coder, t, catalog);
    var overridePairs = [];
    var overridePrior = perksVector(2);
    for (index = 0; index < states.length; index += 1) {
      if (states[index] === 3 && counts.decodeSym(coder, "F10", overridePrior) !== 0) overridePairs.push(index);
    }
    var values = new ValueModel1(t);
    assignDraws(draws, states, singleton, overridePairs, alphabet, function (pool, remaining) {
      return values.decodeValue(coder, anchorBucket(subsets[pool].length, catalog.params.anchor_k_buckets), remaining);
    });
  }
  var backgrounds = readBackground(coder, catalog);
  coder.finishFormat1();
  return { width: width, statuses: statuses, draws: draws, subsets: subsets, backgrounds: backgrounds };
}

function readSubsets(coder, ordinary, modes, sizes) {
  var subsets = [];
  for (var index = 0; index < ordinary.length; index += 1) {
    if (modes[index] === MODE_MIXED) {
      subsets.push(decodeSubset(coder, ordinary[index].n, sizes[index]));
    } else {
      var all = [];
      for (var slot = 0; slot < sizes[index]; slot += 1) all.push(slot);
      subsets.push(all);
    }
  }
  return subsets;
}

// ---- format 2 ----

function drawBucket(draw) {
  var bucket = 0;
  for (var index = 0; index < F2_DRAW_BOUNDS.length; index += 1) if (draw >= F2_DRAW_BOUNDS[index]) bucket += 1;
  return bucket;
}

function pairPrior(firstN, secondN) {
  if (firstN === 0 && secondN === 0) return F2_PAIR_PRIOR_NO_SLOTS;
  if (firstN > 0 && secondN > 0) return F2_PAIR_PRIOR_SLOTS;
  return F2_PAIR_PRIOR_OTHER;
}

function kPrior2(draw, n) {
  var expected = draw === 0 ? 1 : Math.min(n - 1, Math.max(1, Math.floor((draw + 8) / 16)));
  var prior = new Array(n - 1);
  for (var symbol = 0; symbol < n - 1; symbol += 1) {
    prior[symbol] = F2_K_PEAK >> Math.min(Math.abs(symbol - (expected - 1)), F2_K_MAX_SHIFT);
  }
  return prior;
}

function statusContext(statusCount, mode, previousNa, keyOwned) {
  if (mode === MODE_NA) return previousNa;
  if (mode === MODE_NONE) return statusCount;
  if (mode === MODE_MIXED) return statusCount + (keyOwned ? 2 : 1);
  return statusCount + 3;
}

function statusPrior2(statusCount, mode, previousNa, keyOwned) {
  var prior = new Array(statusCount);
  var index;
  var base = mode === MODE_NA || mode === MODE_ALL ? 2 : 1;
  for (index = 0; index < statusCount; index += 1) prior[index] = base;
  if (mode === MODE_NA) {
    prior[previousNa] = 32;
  } else if (mode === MODE_NONE || (mode === MODE_MIXED && !keyOwned)) {
    prior[0] = 64;
  } else if (mode === MODE_MIXED) {
    prior[0] = 4;
    prior[1] = 32;
  } else {
    prior[Math.min(2, statusCount - 1)] = 32;
  }
  return prior;
}

function ValueModel2(t) {
  this.seen = zeros(t);
  this.nseen = 0;
  this.flags = [0, 0];
  this.counts = zeros(t);
}

ValueModel2.prototype.decodeValue = function (coder, remaining) {
  var unseen = this.seen.length - this.nseen;
  if (remaining < unseen) fail("value rem cannot cover unseen symbols");
  var novel;
  var index;
  if (remaining === unseen) {
    novel = true;
  } else if (unseen === 0) {
    novel = false;
  } else {
    var zero = F2_FLAG_PRIOR[0] + SCALE * this.flags[0];
    var one = F2_FLAG_PRIOR[1] + SCALE * this.flags[1];
    novel = coder.getFreq(zero + one) >= zero;
    coder.decode(novel ? zero : 0, novel ? one : zero);
    this.flags[novel ? 1 : 0] += 1;
    if (this.flags[0] + this.flags[1] > F2_HALVE_ABOVE) {
      this.flags[0] = Math.floor(this.flags[0] / 2);
      this.flags[1] = Math.floor(this.flags[1] / 2);
    }
  }
  var symbol = pickValue(coder, this, this.counts, novel);
  this.counts[symbol] += 1;
  if (sum(this.counts) > F2_HALVE_ABOVE) {
    for (index = 0; index < this.counts.length; index += 1) this.counts[index] = Math.floor(this.counts[index] / 2);
  }
  return symbol;
};

function readPayload2(payload, catalog) {
  var ordinary = catalog.ordinary;
  var count = ordinary.length;
  if (count > F2_MAX_ORDINARY || catalog.params.max_n > F2_MAX_N) fail("catalog exceeds format 2 limits");
  var coder = new RangeDecoder(payload);
  var counts = new Counts(2);
  var index;
  var width = readWidth(coder, catalog);

  var draws = zeros(count);
  if (decodeUniform(coder, 2) !== 0) {
    var states = [];
    var previous = 0;
    for (index = 0; index < Math.floor(count / 2); index += 1) {
      var firstN = ordinary[2 * index].n;
      var secondN = ordinary[2 * index + 1].n;
      var shape = (firstN > 0 ? 2 : 0) + (secondN > 0 ? 1 : 0);
      previous = counts.decodeSym(coder, "P2:" + shape + "," + previous, pairPrior(firstN, secondN));
      states.push(previous);
    }
    var singleton = count % 2 ? decodeUniform(coder, 2) : 0;
    var t = decodeUniform(coder, nonzeroCount(states, singleton)) + 1;
    var alphabet = readAlphabet(coder, t, catalog);
    var overridePairs = [];
    previous = 0;
    for (index = 0; index < states.length; index += 1) {
      if (states[index] !== 3) continue;
      previous = counts.decodeSym(coder, "P6:" + previous, F2_FLAG_PRIOR);
      if (previous !== 0) overridePairs.push(index);
    }
    var values = new ValueModel2(t);
    assignDraws(draws, states, singleton, overridePairs, alphabet, function (pool, remaining) {
      return values.decodeValue(coder, remaining);
    });
  }

  var modes = [];
  var bucket;
  for (index = 0; index < count; index += 1) {
    if (ordinary[index].n === 0) {
      modes.push(MODE_NA);
      continue;
    }
    bucket = drawBucket(draws[index]);
    var mode = counts.decodeSym(coder, "P8:" + bucket, F2_MODE_PRIOR[bucket]);
    if (mode === MODE_MIXED && ordinary[index].n <= 1) fail("one-slot pool cannot be MIXED");
    modes.push(mode);
  }
  var sizes = [];
  var tableSize = catalog.params.max_n - 1;
  for (index = 0; index < count; index += 1) {
    var n = ordinary[index].n;
    if (modes[index] !== MODE_MIXED) {
      sizes.push(modes[index] === MODE_ALL ? n : 0);
    } else if (n === 2) {
      sizes.push(1);
    } else {
      sizes.push(1 + counts.decodeSym(coder, "P9:" + drawBucket(draws[index]), kPrior2(draws[index], n), tableSize));
    }
  }
  var subsets = readSubsets(coder, ordinary, modes, sizes);
  var statuses = [];
  var previousNa = 0;
  for (index = 0; index < count; index += 1) {
    var keyOwned = subsets[index].indexOf(F2_KEY_SLOT) >= 0;
    var status = counts.decodeSym(coder,
      "P11:" + statusContext(catalog.statusCount, modes[index], previousNa, keyOwned),
      statusPrior2(catalog.statusCount, modes[index], previousNa, keyOwned));
    statuses.push(status);
    if (modes[index] === MODE_NA) previousNa = status;
  }
  var backgrounds = readBackground(coder, catalog);
  coder.finishFormat2();
  return { width: width, statuses: statuses, draws: draws, subsets: subsets, backgrounds: backgrounds };
}

// ---- envelope and rows ----

function restoreRows(decoded, catalog, requestedWidth) {
  var width = requestedWidth === undefined ? decoded.width : requestedWidth;
  var rows = [];
  var index;
  for (index = 0; index < catalog.ordinary.length; index += 1) {
    var pool = catalog.ordinary[index];
    var row = [pool.key, decoded.draws[index], decoded.statuses[index]];
    if (decoded.subsets[index].length !== 0) {
      var points = slotPoints(pool, width, catalog.scale);
      var coordinates = [];
      for (var item = 0; item < decoded.subsets[index].length; item += 1) {
        var point = points[decoded.subsets[index][item]];
        if (!point) fail("decoded slot is outside the catalog");
        coordinates.push(point[0], point[1]);
      }
      row.push("", coordinates);
    }
    rows.push(row);
  }
  if (decoded.backgrounds !== null) {
    for (index = 0; index < catalog.background.length; index += 1) {
      rows.push([catalog.background[index].key, decoded.backgrounds[index]]);
    }
  }
  return rows;
}

// Returns the version, directory and offset before checking the complete wire.
function parseHeader(bytes) {
  if (bytes.length < 1) fail("wire length is invalid");
  if (bytes[0] === 1) {
    if (bytes.length < 11) fail("wire length is invalid");
    var catalogId = 256 * bytes[1] + bytes[2];
    if (catalogId === 0) fail("wire catalog id is invalid");
    return { formatVersion: 1, catalogId: catalogId, payloadOffset: 7 };
  }
  if (bytes[0] !== 2) fail("wire format version is unsupported");
  var value = 0;
  for (var index = 0; index < 3; index += 1) {
    var position = 1 + index;
    if (position >= bytes.length) fail("wire length is invalid");
    var byte = bytes[position];
    value += (byte & 127) * Math.pow(128, index);
    if (byte < 128) {
      if ((index > 0 && byte === 0) || value < 1 || value > 65535) fail("wire catalog id is invalid");
      return { formatVersion: 2, catalogId: value, payloadOffset: position + 4 };
    }
  }
  fail("wire catalog id is invalid");
}

function checkedWire(wire) {
  var bytes = typeof wire === "string" ? base64ToBytes(wire) : asBytes(wire);
  if (bytes.length > MAX_WIRE_BYTES) fail("wire length is invalid");
  var header = parseHeader(bytes);
  if (bytes.length < header.payloadOffset) fail("wire length is invalid");
  var payload = bytes.subarray(header.payloadOffset);
  var offset = header.payloadOffset;
  if (header.formatVersion === 1) {
    var stored = 16777216 * bytes[3] + 65536 * bytes[4] + 256 * bytes[5] + bytes[6];
    if (stored !== crc32([HEADER_DOMAIN_1, bytes.subarray(0, 3), payload])) fail("wire CRC does not match");
  } else {
    var check = crc32([HEADER_DOMAIN_2, bytes.subarray(0, offset - 3), payload]) % 16777216;
    if (65536 * bytes[offset - 3] + 256 * bytes[offset - 2] + bytes[offset - 1] !== check) fail("wire CRC does not match");
  }
  header.payload = payload;
  return header;
}

function decodeChecked(header, source, width) {
  if (!source) fail("catalog is unavailable");
  var catalog = makeCatalog(source);
  if (catalog.catalogId !== header.catalogId) fail("wire catalog does not match");
  var decoded = header.formatVersion === 1
    ? readPayload1(header.payload, catalog)
    : readPayload2(header.payload, catalog);
  return restoreRows(decoded, catalog, width);
}

function decodeWithCatalog(wire, getCatalog, width) {
  if (typeof getCatalog !== "function") fail("getCatalog(id) is required");
  width = checkedWidth(width);
  var header = checkedWire(wire);
  return decodeChecked(header, getCatalog(header.catalogId), width);
}

// ---- public API ----

var sdkStore = null;
var sdkOptions = null;
var OUT_OF_SCOPE = ["xmcl5"];

function checkedCode(code) {
  if (typeof code !== "string") fail("C2 code must be a Base64 string");
  return checkedWire(code.trim());
}

function storeFor(options) {
  var keys = Object.keys(options).filter(function (key) { return key !== "autoUpdate"; });
  if (!sdkStore || (sdkOptions === null && keys.length > 0)) {
    var store = catalogStoreModule.createCatalogStore(options);
    sdkStore = store;
    sdkOptions = keys.length > 0 ? Object.assign({}, options) : null;
  } else if (keys.some(function (key) { return options[key] !== sdkOptions[key]; })) {
    fail("C2 SDK is already configured");
  }
  return sdkStore;
}

function ready(options) {
  return Promise.resolve().then(function () {
    options = options || {};
    var store = storeFor(options);
    return store.ready(options).catch(function (error) {
      if (sdkStore === store) {
        sdkStore = null;
        sdkOptions = null;
      }
      throw error;
    });
  });
}

function checkedWidth(width) {
  if (width !== undefined && (!isInteger(width) || width < MIN_WIDTH || width > MAX_WIDTH)) {
    fail("width override is invalid");
  }
  return width;
}

function decodePublic(code, options, result) {
  return Promise.resolve().then(function () {
    var header = checkedCode(code);
    var width;
    if (options && Object.prototype.hasOwnProperty.call(options, "width")) {
      width = checkedWidth(options.width);
      if (width === undefined) fail("width override is invalid");
    }
    return storeFor({}).getCatalog(header.catalogId).then(function (catalog) {
      return result(decodeChecked(header, catalog, width), header);
    });
  });
}

function decode(code, options) {
  return decodePublic(code, options, function (rows) { return rows; });
}

function inspect(code) {
  return decodePublic(code, null, function (rows, header) {
    return {
      formatVersion: header.formatVersion,
      catalogId: header.catalogId,
      rowCount: rows.length,
      outOfScope: OUT_OF_SCOPE.slice()
    };
  });
}

module.exports = {
  C2Error: C2Error,
  decode: decode,
  decodeWithCatalog: decodeWithCatalog,
  inspect: inspect,
  ready: ready
};
