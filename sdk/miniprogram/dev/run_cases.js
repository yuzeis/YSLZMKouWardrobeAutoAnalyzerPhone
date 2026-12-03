"use strict";
// node sdk/miniprogram/dev/run_cases.js <cases.json>
// Decodes the cases written by tools/make_cross_cases.py and compares every
// outcome, accepted rows or rejection, with the Python reference.
const fs = require("fs");
const c2 = require("../yka-c2.js");
const data = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const getCatalog = (id) => data.catalogs[String(id)] || null;
const failures = [];
let valid = 0;
for (const [index, item] of data.cases.entries()) {
  for (const tag of ["f1", "f2"]) {
    try {
      if (JSON.stringify(c2.decodeWithCatalog(item[tag], getCatalog)) === item.text) valid += 1;
      else failures.push(index + " " + tag + ": different rows");
    } catch (error) {
      failures.push(index + " " + tag + ": " + error.message);
    }
  }
}
console.log("js: valid " + valid + "/" + 2 * data.cases.length);
if (failures.length) {
  console.log(failures.slice(0, 20).join("\n"));
  process.exitCode = 1;
}
