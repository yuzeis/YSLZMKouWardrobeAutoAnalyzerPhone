"use strict";

// Source of sdk/miniprogram/catalog-store.js; build with tools/build_mp_sdk.sh.

var MAX_DICTIONARY_BYTES = 4 * 1024 * 1024;
var MAX_COMPRESSED_BYTES = MAX_DICTIONARY_BYTES + 64 * 1024;
var MAX_BASE64_CHARS = 4 * Math.ceil(MAX_COMPRESSED_BYTES / 3);
var MAX_CATALOGS = 150;
var CACHE_CHUNK_CHARS = 65536;
var MAX_CACHE_CHUNKS = Math.ceil(MAX_BASE64_CHARS / (CACHE_CHUNK_CHARS - 1));
var BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
var PACK_FORMAT = "YKA-C2-MP-PACK";
var PACK_SCHEMA_VERSION = 1;
var PACK_KEYS = [
  "schema_version", "format", "dictionary_version", "dictionary_id", "issued_at",
  "active_catalog_id", "payload_sha256", "pool_table", "bg_table", "catalogs"
];
var CATALOG_FIELDS = [
  "schema_version", "catalog_id", "scale", "default_width", "status_count",
  "coordinate_rule_version", "ordinary_refs", "background_refs", "params", "content_sha256"
];

function fail(message) {
  throw new Error("YKA dictionary: " + message);
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isSafeInteger(value) {
  return typeof value === "number" && isFinite(value) && Math.floor(value) === value &&
    Math.abs(value) <= 9007199254740991;
}

function exactKeys(object, expected, label) {
  if (!isObject(object)) fail(label + " must be an object");
  var keys = Object.keys(object).sort();
  var required = expected.slice().sort();
  if (keys.length !== required.length || keys.some(function (key, index) { return key !== required[index]; })) {
    fail(label + " fields do not match schema");
  }
}

function utf8Encode(text) {
  if (typeof TextEncoder === "function") return new TextEncoder().encode(text);
  var bytes = [];
  for (var index = 0; index < text.length; index += 1) {
    var code = text.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      var low = text.charCodeAt(index + 1);
      if (low >= 0xdc00 && low <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
        index += 1;
      } else {
        code = 0xfffd;
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      code = 0xfffd;
    }
    if (code < 0x80) bytes.push(code);
    else if (code < 0x800) bytes.push(0xc0 | code >> 6, 0x80 | code & 0x3f);
    else if (code < 0x10000) bytes.push(0xe0 | code >> 12, 0x80 | code >> 6 & 0x3f, 0x80 | code & 0x3f);
    else bytes.push(0xf0 | code >> 18, 0x80 | code >> 12 & 0x3f, 0x80 | code >> 6 & 0x3f, 0x80 | code & 0x3f);
  }
  return new Uint8Array(bytes);
}

function utf8Decode(bytes) {
  if (typeof TextDecoder === "function") return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  var text = "";
  var index = 0;
  while (index < bytes.length) {
    var start = index;
    var lead = bytes[index++];
    var count;
    var code;
    if (lead < 0x80) {
      count = 0;
      code = lead;
    } else if (lead >= 0xc2 && lead <= 0xdf) {
      count = 1;
      code = lead & 0x1f;
    } else if (lead >= 0xe0 && lead <= 0xef) {
      count = 2;
      code = lead & 0x0f;
    } else if (lead >= 0xf0 && lead <= 0xf4) {
      count = 3;
      code = lead & 0x07;
    } else {
      fail("dictionary UTF-8 is invalid");
    }
    if (index + count > bytes.length) fail("dictionary UTF-8 is invalid");
    for (var offset = 0; offset < count; offset += 1) {
      var next = bytes[index++];
      if ((next & 0xc0) !== 0x80) fail("dictionary UTF-8 is invalid");
      code = (code << 6) | (next & 0x3f);
    }
    if ((count === 2 && code < 0x800) || (count === 3 && code < 0x10000) ||
        (code >= 0xd800 && code <= 0xdfff) || code > 0x10ffff) fail("dictionary UTF-8 is invalid");
    if (start === 0 && code === 0xfeff) continue;
    if (code < 0x10000) {
      text += String.fromCharCode(code);
    } else {
      code -= 0x10000;
      text += String.fromCharCode(0xd800 | (code >> 10), 0xdc00 | (code & 0x3ff));
    }
  }
  return text;
}

function rotateRight(word, bits) {
  return (word >>> bits) | (word << (32 - bits));
}

var SHA256_K = [
  1116352408, 1899447441, 3049323471, 3921009573, 961987163, 1508970993, 2453635748, 2870763221,
  3624381080, 310598401, 607225278, 1426881987, 1925078388, 2162078206, 2614888103, 3248222580,
  3835390401, 4022224774, 264347078, 604807628, 770255983, 1249150122, 1555081692, 1996064986,
  2554220882, 2821834349, 2952996808, 3210313671, 3336571891, 3584528711, 113926993, 338241895,
  666307205, 773529912, 1294757372, 1396182291, 1695183700, 1986661051, 2177026350, 2456956037,
  2730485921, 2820302411, 3259730800, 3345764771, 3516065817, 3600352804, 4094571909, 275423344,
  430227734, 506948616, 659060556, 883997877, 958139571, 1322822218, 1537002063, 1747873779,
  1955562222, 2024104815, 2227730452, 2361852424, 2428436474, 2756734187, 3204031479, 3329325298
];

function hexWord(word) {
  return ("00000000" + (word >>> 0).toString(16)).slice(-8);
}

function sha256Hex(bytes) {
  var paddedLength = Math.ceil((bytes.length + 9) / 64) * 64;
  var padded = new Uint8Array(paddedLength);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  var view = new DataView(padded.buffer);
  var bitLength = bytes.length * 8;
  view.setUint32(paddedLength - 8, Math.floor(bitLength / 4294967296));
  view.setUint32(paddedLength - 4, bitLength >>> 0);

  var state = [1779033703, 3144134277, 1013904242, 2773480762, 1359893119, 2600822924, 528734635, 1541459225];
  var words = new Uint32Array(64);
  for (var block = 0; block < paddedLength; block += 64) {
    var word;
    for (word = 0; word < 16; word += 1) {
      words[word] = view.getUint32(block + word * 4);
    }
    for (word = 16; word < 64; word += 1) {
      var first = words[word - 15];
      var second = words[word - 2];
      var sigma0 = rotateRight(first, 7) ^ rotateRight(first, 18) ^ (first >>> 3);
      var sigma1 = rotateRight(second, 17) ^ rotateRight(second, 19) ^ (second >>> 10);
      words[word] = words[word - 16] + sigma0 + words[word - 7] + sigma1;
    }

    var a = state[0], b = state[1], c = state[2], d = state[3];
    var e = state[4], f = state[5], g = state[6], h = state[7];
    for (word = 0; word < 64; word += 1) {
      var sum1 = rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25);
      var choose = (e & f) ^ (~e & g);
      var step1 = h + sum1 + choose + SHA256_K[word] + words[word];
      var sum0 = rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22);
      var majority = (a & b) ^ (a & c) ^ (b & c);
      h = g;
      g = f;
      f = e;
      e = (d + step1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (step1 + sum0 + majority) >>> 0;
    }
    state[0] = (state[0] + a) >>> 0;
    state[1] = (state[1] + b) >>> 0;
    state[2] = (state[2] + c) >>> 0;
    state[3] = (state[3] + d) >>> 0;
    state[4] = (state[4] + e) >>> 0;
    state[5] = (state[5] + f) >>> 0;
    state[6] = (state[6] + g) >>> 0;
    state[7] = (state[7] + h) >>> 0;
  }
  return state.map(hexWord).join("");
}

function base64Decode(text, platform) {
  if (text.length % 4 !== 0) fail("dictionary Base64 is invalid");
  var end = text.length;
  var padding = 0;
  while (end > 0 && text.charAt(end - 1) === "=" && padding < 2) {
    end -= 1;
    padding += 1;
  }
  var last = 0;
  for (var index = 0; index < end; index += 1) {
    last = BASE64_ALPHABET.indexOf(text.charAt(index));
    if (last < 0) fail("dictionary Base64 is invalid");
  }
  if ((padding === 2 && (last & 15) !== 0) || (padding === 1 && (last & 3) !== 0)) {
    fail("dictionary Base64 is invalid");
  }
  if (3 * (text.length / 4) - padding > MAX_COMPRESSED_BYTES) fail("dictionary is too large");
  if (platform && typeof platform.base64ToArrayBuffer === "function") {
    return new Uint8Array(platform.base64ToArrayBuffer(text));
  }
  if (typeof Buffer === "function") return new Uint8Array(Buffer.from(text, "base64"));
  if (typeof atob === "function") {
    var binary = atob(text);
    var bytes = new Uint8Array(binary.length);
    for (var byte = 0; byte < bytes.length; byte += 1) bytes[byte] = binary.charCodeAt(byte);
    return bytes;
  }
  fail("Base64 decoder is unavailable");
}

function readCompressedText(text, options) {
  var pako = options.pako || require("./pako_inflate.umd.min.js");
  if (typeof pako.Inflate !== "function") fail("pako streaming inflate API is unavailable");
  var inflater = new pako.Inflate({ windowBits: 31, chunkSize: CACHE_CHUNK_CHARS });
  var chunks = [];
  var length = 0;
  inflater.onData = function (bytes) {
    length += bytes.length;
    if (length > MAX_DICTIONARY_BYTES) fail("dictionary is too large");
    chunks.push(bytes);
  };
  if (!inflater.push(base64Decode(text, options.wx), true) || inflater.err || !inflater.ended) {
    fail("dictionary gzip is invalid");
  }
  var output = new Uint8Array(length);
  var offset = 0;
  chunks.forEach(function (chunk) {
    output.set(chunk, offset);
    offset += chunk.length;
  });
  return utf8Decode(output);
}

function parseDocument(input, options) {
  if (input && input.data !== undefined) input = input.data;
  if (isObject(input)) return input;
  if (typeof input !== "string") fail("dictionary document is unavailable");
  if (input.length > MAX_BASE64_CHARS) fail("dictionary is too large");
  var text = input.trim();
  if (text.charAt(0) === "{") {
    if (text.length > MAX_DICTIONARY_BYTES || utf8Encode(text).length > MAX_DICTIONARY_BYTES) {
      fail("dictionary is too large");
    }
  } else {
    text = readCompressedText(text, options);
  }
  try {
    return JSON.parse(text);
  } catch (error) {
    fail("dictionary JSON is invalid");
  }
}

function validatePool(pool, background) {
  if (!isObject(pool) || typeof pool.key !== "string" || !pool.key) {
    fail((background ? "background" : "ordinary") + " pool entry is invalid");
  }
  if (background) {
    if (pool.name !== null && typeof pool.name !== "string") fail("background name is invalid");
    return;
  }
  if (typeof pool.name !== "string" || !isSafeInteger(pool.n) || pool.n < 0 ||
      !Array.isArray(pool.slots) || pool.slots.length !== pool.n ||
      !Array.isArray(pool.source) || pool.source.length !== 2 ||
      !Array.isArray(pool.center_integer_pairs) || pool.center_integer_pairs.length !== pool.n) {
    fail("ordinary pool shape is invalid");
  }
}

function hasOwn(object, key) {
  return Object.prototype.hasOwnProperty.call(object, key);
}

function checkDigest(document, key) {
  var digest = document[key];
  if (typeof digest !== "string" || !/^[0-9a-fA-F]{64}$/.test(digest)) {
    fail(key + " is invalid");
  }
  var unsigned = {};
  Object.keys(document).forEach(function (field) {
    unsigned[field] = field === key ? "" : document[field];
  });
  if (sha256Hex(utf8Encode(JSON.stringify(unsigned))) !== digest.toLowerCase()) {
    fail(key + " does not match");
  }
}

function normalizeCatalogId(id) {
  if (typeof id === "string" && /^(?:0|[1-9][0-9]*)$/.test(id)) id = Number(id);
  return isSafeInteger(id) && id >= 1 && id <= 65535 ? id : null;
}

function validRefs(refs, table) {
  if (!Array.isArray(refs) || refs.length > table.length) return false;
  var used = Object.create(null);
  return refs.every(function (ref) {
    if (!isSafeInteger(ref) || ref < 0 || ref >= table.length || used[ref]) return false;
    used[ref] = true;
    return true;
  });
}

function validatePack(pack) {
  exactKeys(pack, PACK_KEYS, "mini-program dictionary");
  if (pack.schema_version !== PACK_SCHEMA_VERSION || pack.format !== PACK_FORMAT ||
      !isSafeInteger(pack.dictionary_version) || pack.dictionary_version < 4) {
    fail("mini-program dictionary version is unsupported");
  }
  if (typeof pack.dictionary_id !== "string" || !pack.dictionary_id ||
      typeof pack.issued_at !== "string" || !pack.issued_at) fail("dictionary metadata is invalid");
  if (!Array.isArray(pack.pool_table) || !Array.isArray(pack.bg_table) ||
      pack.pool_table.length > 65535 || pack.bg_table.length > 65535) fail("pool table is invalid");
  pack.pool_table.forEach(function (pool) { validatePool(pool, false); });
  pack.bg_table.forEach(function (pool) { validatePool(pool, true); });
  if (!Array.isArray(pack.catalogs) || pack.catalogs.length === 0 || pack.catalogs.length > MAX_CATALOGS) {
    fail("catalog index is invalid");
  }

  var lastId = 0;
  pack.catalogs.forEach(function (entry) {
    var fields = CATALOG_FIELDS.slice();
    if (isObject(entry) && hasOwn(entry, "priors")) fields.push("priors");
    exactKeys(entry, fields, "compact catalog");
    if (!isSafeInteger(entry.catalog_id) || normalizeCatalogId(entry.catalog_id) === null ||
        entry.catalog_id <= lastId) fail("catalog IDs are not strictly ordered");
    lastId = entry.catalog_id;
    if (!validRefs(entry.ordinary_refs, pack.pool_table) || !validRefs(entry.background_refs, pack.bg_table) ||
        typeof entry.content_sha256 !== "string" || !/^[0-9a-fA-F]{64}$/.test(entry.content_sha256)) {
      fail("compact catalog references are invalid");
    }
    if (hasOwn(entry, "priors") && (!isObject(entry.priors) || Object.keys(entry.priors).length !== 0)) {
      fail("non-empty priors are unsupported");
    }
  });
  if (!isSafeInteger(pack.active_catalog_id) || !pack.catalogs.some(function (entry) {
    return entry.catalog_id === pack.active_catalog_id;
  })) fail("active catalog is not present");
  checkDigest(pack, "payload_sha256");
}

function expandCatalog(pack, entry) {
  var catalog = {
    schema_version: entry.schema_version,
    catalog_id: entry.catalog_id,
    scale: entry.scale,
    default_width: entry.default_width,
    status_count: entry.status_count,
    coordinate_rule_version: entry.coordinate_rule_version,
    ordinary: entry.ordinary_refs.map(function (index) { return pack.pool_table[index]; }),
    background: entry.background_refs.map(function (index) { return pack.bg_table[index]; }),
    params: entry.params
  };
  if (hasOwn(entry, "priors")) catalog.priors = entry.priors;
  catalog.content_sha256 = entry.content_sha256;
  checkDigest(catalog, "content_sha256");
  return catalog;
}

function PackView(pack, verified) {
  this.pack = pack;
  this.signatureVerified = verified;
  this.poolTable = pack.pool_table;
  this.backgroundTable = pack.bg_table;
  this.catalogIds = [];
  this._catalogsById = Object.create(null);
  pack.catalogs.forEach(function (entry) {
    this.catalogIds.push(entry.catalog_id);
    this._catalogsById[entry.catalog_id] = entry;
  }, this);
}

PackView.prototype.getCatalog = function (id) {
  var entry = this._catalogsById[id];
  return entry ? expandCatalog(this.pack, entry) : null;
};

function signatureVerifier(option) {
  if (option === undefined || option === false) return null;
  if (typeof option !== "function") fail("verifySignature must be a function or false");
  return option;
}

function parseDictionary(input, options) {
  return Promise.resolve().then(function () {
    options = options || {};
    var verify = signatureVerifier(options.verifySignature);
    var source = options.source || "builtin";
    if (!verify && source !== "builtin") fail("remote dictionary requires a signature verifier");
    var pack = parseDocument(input, options);
    validatePack(pack);
    if (!verify) return new PackView(pack, false);
    return Promise.resolve(verify(pack, input, source)).then(function (accepted) {
      if (accepted !== true) fail("dictionary signature was rejected");
      var view = new PackView(pack, true);
      // Validate every expanded catalog before admitting a signed remote generation.
      if (source !== "builtin") view.catalogIds.forEach(function (id) { view.getCatalog(id); });
      return view;
    });
  });
}

function appendQueryParams(url, params) {
  if (!url) return url;
  var hash = url.indexOf("#");
  var fragment = hash < 0 ? "" : url.slice(hash);
  var base = hash < 0 ? url : url.slice(0, hash);
  var query = Object.keys(params || {}).filter(function (key) {
    return params[key] !== undefined && params[key] !== null;
  }).map(function (key) {
    return encodeURIComponent(key) + "=" + encodeURIComponent(String(params[key]));
  }).join("&");
  if (!query) return url;
  var separator = base.indexOf("?") < 0 ? "?" : /[?&]$/.test(base) ? "" : "&";
  return base + separator + query + fragment;
}

function fsCall(fs, method, options) {
  return new Promise(function (resolve, reject) {
    fs[method](Object.assign({}, options, { success: resolve, fail: reject }));
  });
}

function joinPath(root, name) {
  return String(root).replace(/[\\/]$/, "") + "/" + name;
}

function requestText(platform, url, options) {
  return new Promise(function (resolve, reject) {
    platform.request(Object.assign({}, options, {
      url: url,
      method: "GET",
      dataType: "text",
      responseType: "text",
      success: function (response) {
        var status = response && response.statusCode;
        if (status !== undefined && (status < 200 || status >= 300)) {
          reject(new Error("dictionary update returned HTTP " + status));
        } else if (response && typeof response.data === "string") {
          resolve(response.data);
        } else {
          reject(new Error("dictionary update must return text"));
        }
      },
      fail: reject
    }));
  });
}

function unknownCatalog(id) {
  var error = new Error("YKA dictionary: catalog " + id + " is unknown");
  error.code = "UNKNOWN_CATALOG";
  return error;
}

function version(view) {
  return view.pack.dictionary_version;
}

function digest(view) {
  return view.pack.payload_sha256.toLowerCase();
}

function validateSuccessor(candidate, current) {
  if (version(candidate) < version(current)) fail("dictionary version would roll back");
  if (version(candidate) === version(current)) {
    if (digest(candidate) !== digest(current)) fail("dictionary version has different content");
    return;
  }
  current.pack.catalogs.forEach(function (entry) {
    var next = candidate._catalogsById[entry.catalog_id];
    if (!next || next.content_sha256.toLowerCase() !== entry.content_sha256.toLowerCase()) {
      fail("dictionary changed a published catalog");
    }
  });
}

function CatalogStore(options) {
  options = options || {};
  this.wx = options.wx || (typeof wx !== "undefined" ? wx : null);
  this.dictionary = options.dictionary;
  this.pako = options.pako;
  this.updateUrl = options.updateUrl || "";
  this.updateParams = options.updateParams || {};
  this.requestOptions = options.requestOptions;
  this.verifySignature = signatureVerifier(options.verifySignature);
  if (this.updateUrl && (typeof this.updateUrl !== "string" ||
      !/^https:\/\/[^/?#@\s]+(?:[/?#]|$)/i.test(this.updateUrl) || !this.verifySignature)) {
    fail("dictionary updates require an HTTPS URL and a signature verifier");
  }
  this.onRoute = options.onRoute;
  this.lastRoute = null;
  this._builtinPromise = null;
  this._memory = Object.create(null);
  this._persisted = null;
  this._persistedPromise = null;
  this._startupRefresh = null;
  this._refreshQueue = Promise.resolve();
  this._refreshRequests = Object.create(null);
  this.cacheRoot = null;
  if (this.wx && this.wx.env && this.wx.env.USER_DATA_PATH) {
    var directory = options.cacheDirectory || "yka-c2-dictionary-v4";
    if (!/^[A-Za-z0-9_-]+$/.test(directory)) fail("cache directory is invalid");
    this.cacheRoot = joinPath(this.wx.env.USER_DATA_PATH, directory);
  }
}

CatalogStore.prototype._recordRoute = function (route, id) {
  this.lastRoute = { route: route, catalogId: id };
  if (typeof this.onRoute === "function") this.onRoute(route, id);
};

CatalogStore.prototype._parse = function (input, source) {
  return parseDictionary(input, {
    wx: this.wx,
    pako: this.pako,
    verifySignature: source === "builtin" ? undefined : (this.verifySignature || false),
    source: source
  });
};

CatalogStore.prototype._loadBuiltin = function () {
  var store = this;
  if (!this._builtinPromise) {
    this._builtinPromise = Promise.resolve().then(function () {
      var bundled = store.dictionary === undefined ? require("./dictionary.js") : store.dictionary;
      return store._parse(bundled, "builtin");
    }).catch(function (error) {
      store._builtinPromise = null;
      throw error;
    });
  }
  return this._builtinPromise;
};

function readText(fs, path) {
  return fsCall(fs, "readFile", { filePath: path, encoding: "utf8" }).then(function (result) {
    var text = typeof result === "string" ? result : result && result.data;
    if (typeof text !== "string") fail("cache file is invalid");
    return text;
  });
}

function writeText(fs, path, text) {
  return fsCall(fs, "writeFile", { filePath: path, encoding: "utf8", data: text });
}

function readGeneration(store, fs, directory, slot) {
  return readText(fs, joinPath(directory, "manifest.json")).then(function (text) {
    if (text.length > 1024) fail("cache manifest is invalid");
    var manifest = JSON.parse(text);
    var schema = slot < 0 ? 1 : 2;
    if (!isObject(manifest) || manifest.schema_version !== schema || !isSafeInteger(manifest.chunk_count) ||
        manifest.chunk_count < 1 || manifest.chunk_count > MAX_CACHE_CHUNKS) fail("cache manifest is invalid");
    var pending = [];
    for (var part = 0; part < manifest.chunk_count; part += 1) {
      pending.push(readText(fs, joinPath(directory, "dictionary." + part + ".txt")).then(function (chunk) {
        if (chunk.length > CACHE_CHUNK_CHARS) fail("cache chunk is too large");
        return chunk;
      }));
    }
    return Promise.all(pending).then(function (chunks) {
      return store._parse(chunks.join(""), "persisted");
    }).then(function (view) {
      if (view.pack.dictionary_id !== manifest.dictionary_id || (schema === 2 &&
          (version(view) !== manifest.dictionary_version || digest(view) !== manifest.payload_sha256))) {
        fail("cache manifest and dictionary disagree");
      }
      return { view: view, slot: slot };
    });
  }).catch(function () { return null; });
}

CatalogStore.prototype._fileSystem = function () {
  return this.cacheRoot && this.wx && typeof this.wx.getFileSystemManager === "function"
    ? this.wx.getFileSystemManager()
    : null;
};

CatalogStore.prototype._readCache = function (fs, builtin) {
  var store = this;
  if (!fs || !this.verifySignature) return Promise.resolve(null);
  var root = this.cacheRoot;
  return Promise.all([-1, 0, 1].map(function (slot) {
    var directory = slot < 0 ? root : joinPath(root, "generation." + slot);
    return readGeneration(store, fs, directory, slot);
  })).then(function (generations) {
    var active = null;
    generations.filter(Boolean).sort(function (a, b) {
      return version(a.view) - version(b.view) || a.slot - b.slot;
    }).forEach(function (generation) {
      try {
        validateSuccessor(generation.view, active ? active.view : builtin);
        active = generation;
      } catch (error) {
        // Invalid, incompatible or stale local generations cannot replace the floor.
      }
    });
    return active;
  });
};

function splitCacheText(text) {
  var chunks = [];
  for (var start = 0; start < text.length; ) {
    var end = Math.min(text.length, start + CACHE_CHUNK_CHARS);
    var last = text.charCodeAt(end - 1);
    if (end < text.length && last >= 0xd800 && last <= 0xdbff) end -= 1;
    chunks.push(text.slice(start, end));
    start = end;
  }
  return chunks;
}

CatalogStore.prototype._writeCache = function (fs, slot, text, view) {
  var directory = joinPath(this.cacheRoot, "generation." + slot);
  var chunks = splitCacheText(text);
  return fsCall(fs, "mkdir", { dirPath: directory, recursive: true }).catch(function () {
    // Some WeChat filesystem versions report an error if a directory already exists.
  }).then(function () {
    return chunks.reduce(function (pending, chunk, part) {
      return pending.then(function () {
        return writeText(fs, joinPath(directory, "dictionary." + part + ".txt"), chunk);
      });
    }, Promise.resolve());
  }).then(function () {
    // Commit the inactive slot only after all writes finish. The active slot is untouched.
    return writeText(fs, joinPath(directory, "manifest.json"), JSON.stringify({
      schema_version: 2,
      chunk_count: chunks.length,
      dictionary_id: view.pack.dictionary_id,
      dictionary_version: version(view),
      payload_sha256: digest(view)
    }));
  });
};

CatalogStore.prototype._loadPersisted = function (builtin) {
  var store = this;
  if (!this._persistedPromise) {
    this._persistedPromise = this._readCache(this._fileSystem(), builtin).then(function (cached) {
      store._persisted = cached ? cached.view : builtin;
    });
  }
  return this._persistedPromise.then(function () { return store._persisted; });
};

var cacheWrites = Object.create(null);

function serializeCacheWrite(path, update) {
  if (!path) return update();
  var pending = (cacheWrites[path] || Promise.resolve()).then(update, update);
  cacheWrites[path] = pending;
  return pending.then(clear, function (error) {
    clear();
    throw error;
  });
  function clear(value) {
    if (cacheWrites[path] === pending) delete cacheWrites[path];
    return value;
  }
}

CatalogStore.prototype._admitRefresh = function (builtin, view, text) {
  var store = this;
  var fs = this._fileSystem();
  return serializeCacheWrite(fs ? this.cacheRoot : null, function () {
    return store._readCache(fs, builtin).then(function (cached) {
      if (cached && version(cached.view) >= version(store._persisted)) {
        validateSuccessor(cached.view, store._persisted);
        store._persisted = cached.view;
      }
      validateSuccessor(view, store._persisted);
      if (version(view) === version(store._persisted)) return store._persisted;
      var saved = fs
        ? store._writeCache(fs, cached && cached.slot === 0 ? 1 : 0, text, view).catch(function () {})
        : Promise.resolve();
      return saved.then(function () {
        // A verified update works for this process even if the previous disk slot had to be preserved.
        store._persisted = view;
        return view;
      });
    });
  });
};

CatalogStore.prototype._refresh = function (id) {
  var store = this;
  if (!this.updateUrl || !this.wx || typeof this.wx.request !== "function") return Promise.resolve(null);
  var key = id === null ? "active" : String(id);
  var request = this._refreshRequests[key];
  if (!request) {
    request = this._refreshQueue.then(function () {
      return store._loadBuiltin();
    }).then(function (builtin) {
      return store._loadPersisted(builtin).then(function () {
        var query = Object.assign({}, store.updateParams);
        if (id !== null) query.catalog_id = id;
        return requestText(store.wx, appendQueryParams(store.updateUrl, query), store.requestOptions);
      }).then(function (text) {
        return store._parse(text, "refresh").then(function (view) {
          return store._admitRefresh(builtin, view, text);
        });
      });
    }).catch(function () { return null; }).then(function (view) {
      delete store._refreshRequests[key];
      return view;
    });
    this._refreshRequests[key] = request;
    this._refreshQueue = request;
  }
  return request.then(function (view) {
    return view && view.getCatalog(id === null ? view.pack.active_catalog_id : id);
  });
};

CatalogStore.prototype.getCatalog = function (requestedId) {
  var store = this;
  var id = normalizeCatalogId(requestedId);
  if (id === null) return Promise.reject(unknownCatalog(requestedId));
  if (this._memory[id]) return Promise.resolve(this._memory[id]);

  function remember(route, catalog) {
    store._memory[id] = catalog;
    store._recordRoute(route, id);
    return catalog;
  }

  return this._loadBuiltin().then(function (builtin) {
    var catalog = builtin.getCatalog(id);
    if (catalog) return remember("builtin", catalog);
    return store._loadPersisted(builtin).then(function (persisted) {
      catalog = persisted.getCatalog(id);
      if (catalog) return remember("persisted", catalog);
      return store._refresh(id).then(function (refreshed) {
        if (refreshed) return remember("refresh", refreshed);
        store._recordRoute("UNKNOWN_CATALOG", id);
        throw unknownCatalog(id);
      });
    });
  });
};

CatalogStore.prototype.ready = function (options) {
  var store = this;
  return this._loadBuiltin().then(function (builtin) {
    if (!options || options.autoUpdate !== true) return builtin;
    if (!store._startupRefresh) {
      store._startupRefresh = store._refresh(null).then(function (catalog) {
        if (!catalog) store._startupRefresh = null;
        return catalog;
      });
    }
    return store._startupRefresh.then(function () { return builtin; });
  });
};

CatalogStore.prototype.update = function (id) {
  var store = this;
  return this._refresh(normalizeCatalogId(id)).then(function (catalog) {
    if (catalog) store._recordRoute("refresh", catalog.catalog_id);
    return catalog;
  });
};

CatalogStore.prototype.getPool = function (id, key) {
  return this.getCatalog(id).then(function (catalog) {
    return catalog.ordinary.filter(function (pool) { return pool.key === key; })[0] || null;
  });
};

CatalogStore.prototype.getBackground = function (id, key) {
  return this.getCatalog(id).then(function (catalog) {
    return catalog.background.filter(function (pool) { return pool.key === key; })[0] || null;
  });
};

module.exports = {
  CatalogStore: CatalogStore,
  UNKNOWN_CATALOG: "UNKNOWN_CATALOG",
  appendQueryParams: appendQueryParams,
  createCatalogStore: function (options) { return new CatalogStore(options); },
  expandCatalog: expandCatalog,
  parseDictionary: parseDictionary,
  verifyCatalogContent: function (catalog) {
    if (!isObject(catalog)) fail("catalog is invalid");
    checkDigest(catalog, "content_sha256");
    return true;
  }
};
