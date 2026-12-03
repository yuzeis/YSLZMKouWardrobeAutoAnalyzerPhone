"use strict";
// node sdk/miniprogram/dev/check_vectors.js
// Runs the built SDK on the frozen format 1 and format 2 vectors.
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const root = path.resolve(__dirname, "../../..");
const c2 = require("../yka-c2.js");
const read = (relative) => fs.readFileSync(path.join(root, "data", relative), "utf8");

(async () => {
  const failures = [];
  const format1 = JSON.parse(read("vectors/c2_vectors.json"));
  const format2 = JSON.parse(read("vectors/c2_f2_vectors.json"));
  for (const [label, samples] of [["format 1", format1.samples], ["format 2", format2.samples]]) {
    for (const sample of samples) {
      const rows = await c2.decode(sample.wire_base64);
      if (JSON.stringify(rows) !== read(sample.canonical_json_file)) failures.push(label + " " + sample.id);
    }
  }
  const actual = require("./vectors.json").actual;
  const actualRows = await c2.decode(actual.wire_base64);
  if (actualRows.length !== actual.expected_rows ||
      Buffer.byteLength(JSON.stringify(actualRows), "utf8") !== actual.expected_canonical_json_bytes ||
      (await c2.inspect(actual.wire_base64)).catalogId !== actual.catalog_id) {
    failures.push("historical format 1 capture");
  }
  let accepted = 0;
  for (const item of format2.decisions) {
    let digest = null;
    try {
      const rows = await c2.decode(item.wire_base64);
      digest = crypto.createHash("sha256").update(JSON.stringify(rows), "utf8").digest("hex");
      accepted += 1;
    } catch (error) {
      if (!(error instanceof c2.C2Error)) throw error;
    }
    if (digest !== item.canonical_sha256) failures.push(item.name);
  }
  const header = await c2.inspect(format2.samples[0].wire_base64);
  if (header.formatVersion !== 2 || header.catalogId !== 1) failures.push("inspect");
  console.log("samples: " + (format1.samples.length + format2.samples.length + 1) + ", decisions: " +
    format2.decisions.length + " (" + accepted + " accepted), failures: " + failures.length);
  if (failures.length) {
    console.log(failures.join("\n"));
    process.exitCode = 1;
  }
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
