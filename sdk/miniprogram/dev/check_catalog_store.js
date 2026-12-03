"use strict";

// Host tests for the public SDK and WeChat request/filesystem boundaries.
// The fake platform never opens a network connection or modifies host files.
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const zlib = require("node:zlib");
const { createCatalogStore, parseDictionary } = require("../catalog-store.js");
const yka = require("../yka-c2.js");
const bundled = require("../dictionary.js");
const { samples } = require("../../../data/vectors/c2_f2_vectors.json");

function checksum(value) {
  return crypto.createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

function makeFixture(base, version, catalogId) {
  const pack = JSON.parse(JSON.stringify(base));
  pack.dictionary_version = version;
  pack.dictionary_id = `test-dictionary-${version}-${catalogId}`;
  if (catalogId !== null) {
    const entry = Object.assign({}, pack.catalogs.at(-1), { catalog_id: catalogId });
    const content = {
      schema_version: entry.schema_version,
      catalog_id: entry.catalog_id,
      scale: entry.scale,
      default_width: entry.default_width,
      status_count: entry.status_count,
      coordinate_rule_version: entry.coordinate_rule_version,
      ordinary: entry.ordinary_refs.map(index => pack.pool_table[index]),
      background: entry.background_refs.map(index => pack.bg_table[index]),
      params: entry.params
    };
    if (entry.priors !== undefined) content.priors = entry.priors;
    content.content_sha256 = "";
    entry.content_sha256 = checksum(content);
    pack.catalogs.push(entry);
    pack.active_catalog_id = catalogId;
  }
  pack.payload_sha256 = "";
  pack.payload_sha256 = checksum(pack);
  return pack;
}

function testPlatform() {
  const files = new Map();
  const requests = [];
  const platform = {
    env: { USER_DATA_PATH: "/memory" },
    answer: "",
    denyManifestWrite: false,
    getFileSystemManager() {
      return {
        mkdir: ({ success }) => setImmediate(success),
        readFile: ({ filePath, success, fail }) => setImmediate(() => {
          if (files.has(filePath)) {
            success({ data: files.get(filePath) });
          } else {
            fail(new Error("missing cache file"));
          }
        }),
        writeFile: ({ filePath, data, success, fail }) => setImmediate(() => {
          if (platform.denyManifestWrite && filePath.endsWith("/manifest.json")) {
            files.set(filePath, "{");
            fail(new Error("interrupted manifest write"));
          } else {
            files.set(filePath, data);
            success();
          }
        })
      };
    },
    request({ url, success }) {
      requests.push(url);
      const body = typeof platform.answer === "function" ? platform.answer(new URL(url)) : platform.answer;
      setImmediate(() => success({ statusCode: 200, data: body }));
    }
  };
  return { platform, files, requests };
}

(async () => {
  const original = JSON.parse(zlib.gunzipSync(Buffer.from(bundled, "base64")));
  const next = makeFixture(original, 11, 8);
  const newest = makeFixture(next, 12, 9);
  const changedHistory = makeFixture(original, 13, null);
  changedHistory.catalogs.pop();
  changedHistory.active_catalog_id = 6;
  changedHistory.payload_sha256 = "";
  changedHistory.payload_sha256 = checksum(changedHistory);

  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const signatures = new Map();
  function signed(pack) {
    const text = zlib.gzipSync(JSON.stringify(pack)).toString("base64");
    signatures.set(text, crypto.sign(null, Buffer.from(text), privateKey));
    return text;
  }
  function verifySignature(pack, input) {
    return signatures.has(input) && crypto.verify(null, Buffer.from(input), publicKey, signatures.get(input));
  }

  const version11 = signed(next);
  const version12 = signed(newest);
  assert.equal((await parseDictionary(bundled)).signatureVerified, false);
  assert.equal((await parseDictionary(version11, { source: "refresh", verifySignature })).signatureVerified, true);
  await assert.rejects(parseDictionary(bundled, { verifySignature: true }), /verifySignature/);
  await assert.rejects(parseDictionary(bundled, { source: "refresh" }), /signature verifier/);
  await assert.rejects(parseDictionary(bundled, { source: "refresh", verifySignature }), /signature was rejected/);

  const savedDecoder = global.TextDecoder;
  const savedEncoder = global.TextEncoder;
  try {
    global.TextDecoder = undefined;
    global.TextEncoder = undefined;
    assert.equal((await parseDictionary(version11, { source: "refresh", verifySignature })).pack.dictionary_version, 11);
  } finally {
    global.TextDecoder = savedDecoder;
    global.TextEncoder = savedEncoder;
  }

  // An implicit offline decode must allow the first explicit configuration.
  const wire = samples[0].wire_base64;
  assert.ok((await yka.decode(wire)).length > 0);
  await assert.rejects(yka.ready({ dictionary: "incomplete" }), /dictionary/);
  const test = testPlatform();
  const options = {
    wx: test.platform,
    updateUrl: "https://example.test/dictionary",
    verifySignature
  };
  await assert.rejects(yka.ready({ updateUrl: options.updateUrl }), /signature verifier/);
  await yka.ready(options);
  await assert.rejects(yka.decode("??"), yka.C2Error);
  await assert.rejects(yka.inspect("AgA="), yka.C2Error);
  const damaged = Buffer.from(wire, "base64");
  damaged[damaged.length - 1] ^= 1; // Simulates an accidental transmission error.
  await assert.rejects(yka.decode(damaged.toString("base64")), /CRC/);
  assert.deepEqual(test.requests, []);
  assert.equal((await yka.inspect(wire)).formatVersion, 2);

  // An in-flight active refresh may coexist with a separate directory request.
  test.platform.answer = url => url.searchParams.has("catalog_id") ? version12 : version11;
  const store = createCatalogStore(options);
  await Promise.all([
    store.ready({ autoUpdate: true }),
    store.getCatalog(9).then(catalog => assert.equal(catalog.catalog_id, 9))
  ]);
  assert.deepEqual(test.requests.map(url => new URL(url).searchParams.get("catalog_id")), [null, "9"]);

  const reopen = () => createCatalogStore(options);
  assert.equal((await reopen().getCatalog(9)).catalog_id, 9);
  assert.equal(test.requests.length, 2);
  test.platform.answer = version11;
  assert.equal(await store.update(8), null);
  test.platform.answer = signed(makeFixture(newest, 12, null));
  assert.equal(await store.update(9), null);
  test.platform.answer = signed(changedHistory);
  assert.equal(await store.update(), null);

  // An unsuccessful explicit startup refresh can be retried by the caller.
  const retry = testPlatform();
  const retryStore = createCatalogStore(Object.assign({}, options, { wx: retry.platform }));
  await retryStore.ready({ autoUpdate: true });
  retry.platform.answer = version11;
  await retryStore.ready({ autoUpdate: true });
  assert.equal((await retryStore.getCatalog(8)).catalog_id, 8);
  assert.equal(retry.requests.length, 2);

  // A failed publish leaves the prior committed slot readable from a new store.
  test.platform.answer = signed(makeFixture(newest, 13, 10));
  test.platform.denyManifestWrite = true;
  assert.equal((await store.update(10)).catalog_id, 10);
  test.platform.denyManifestWrite = false;
  const afterFailure = reopen();
  test.platform.answer = version11;
  assert.equal((await afterFailure.getCatalog(9)).catalog_id, 9);
  await assert.rejects(afterFailure.getCatalog(10), { code: "UNKNOWN_CATALOG" });
  assert.ok([...test.files.keys()].filter(file => file.endsWith("manifest.json")).length <= 2);

  console.log("SDK update and public API checks passed");
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
