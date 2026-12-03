"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const path = require("node:path");
const fs = require("node:fs");
const source = path.join(__dirname, "../../app/src/main/assets/yka/assets");
const {
  legacyModel, snapshotModel, publicCatalog, selectRows, reportText, pageSource
} = require(path.join(source, "app.js"));

const version = "a".repeat(64);
const otherVersion = "b".repeat(64);
const catalog = {
  version,
  fashion_total: 5,
  fashions: [[15, "测试时装"], [17, "未知件数"]],
  suits: [
    {id: 201, name: "已集齐的套装", pieces: [15, 18], category: "已验证类别"},
    {id: 202, name: "部分收集的套装", pieces: [15, 16]},
    {id: 203, name: "部分确认的套装", pieces: [15, 17]},
    {id: 204, name: "缺少记录的套装", pieces: [33]},
    {id: 205, name: "观察到零件的套装", pieces: [16, 19]}
  ],
  pools: [
    {key: "p21a", name: "测试池子组甲", id: 21, pieces: [15, 17]},
    {key: "p21b", name: "测试池子组乙", id: 21, pieces: [17, 18]},
    {key: "p22", name: "未映射池", id: null, pieces: []}
  ],
  gifts: [
    {group: "商品甲类", offer: "测试活动", name: "已拥有部件", part: "手持物", stars: 5, fashion_id: 15},
    {group: "商品乙类", offer: "测试活动二", name: "重复部件", part: "手持物", stars: 5, fashion_id: 15},
    {group: "商品甲类", offer: "测试活动", name: "等待确认部件", part: "帽子", stars: 3, fashion_id: 17},
    {group: "商品甲类", offer: "测试活动", name: "未拥有部件", part: "袜子", stars: 2, fashion_id: 16},
    {group: "商品甲类", offer: "测试活动", name: "未匹配部件", part: "鞋子", stars: 4, fashion_id: null}
  ],
  scenes: [
    {key: "s1", name: "两个关联项", ids: [11, 12]},
    {key: "s2", name: "测试场景", ids: [13], channel: "已验证来源"},
    {key: "s3", name: null, ids: []}
  ]
};

test("local and public views resolve the same-origin endpoints", () => {
  assert.equal(pageSource("/yka/").type, "landing");
  assert.equal(pageSource("/yka/index.html").dataPath, "/yka/data.json");
  assert.equal(pageSource("/yka/s/ABCDEF0123456789_-abcd").dataPath,
    "/yka/v1/assets/snapshots/ABCDEF0123456789_-abcd");
  assert.equal(pageSource("/yka/s/short"), null);
  assert.equal(pageSource("/yka/s/ABCDEF0123456789_-abcd/extra"), null);
  assert.equal(pageSource("/yka/s/ABCDEF0123456789_-abc%"), null);
});

test("historical shares require their pinned catalog", () => {
  assert.equal(publicCatalog(catalog, version), catalog);
  assert.equal(publicCatalog(catalog, otherVersion), null);
  assert.equal(publicCatalog({...catalog, version: "invalid"}, null), null);
  const model = snapshotModel({wardrobe: {items: [[15, "standard", 1]]}}, null);
  assert.equal(model.views.wardrobe.rows[0].name, "ID 15");
  assert.match(model.label, /展示目录不可用/);
});

test("wardrobe distinguishes a confirmed positive, an observed zero, and missing quantity", () => {
  const model = snapshotModel({
    captured_at_epoch_ms: Date.parse("2026-12-02T16:30:00Z"),
    wardrobe: {
      standard_complete: true,
      full_complete: false,
      diy_count: null,
      items: [
        [15, "standard", 1, 0, null, null, null],
        [16, "standard", 0, null, null, 0, null],
        [17, "standard", null, null, null, null, null],
        [19, "diy_instance", 4, null, null, null, null]
      ]
    }
  }, catalog);
  assert.match(model.label, /2026-12-03/);
  assert.equal(model.views.wardrobe.summary, "≥ 1");
  assert.deepEqual(model.views.wardrobe.rows.map(row => row.status),
    ["已拥有", "未拥有", "未知", "已拥有"]);
  assert.equal(model.views.wardrobe.rows[0].detail, "染色盘 0");
  assert.equal(model.views.wardrobe.rows[1].detail, "进化 0");
  assert.match(model.views.wardrobe.coverage, /DIY 数量未知/);
  assert.equal(snapshotModel({wardrobe: {standard_complete: true, items: []}}, catalog)
    .views.wardrobe.summary, "0");
  assert.equal(snapshotModel({wardrobe: {standard_complete: false, items: []}}, catalog)
    .views.wardrobe.summary, "未知");
});

test("pools group multiple labels by numeric ID and preserve zero and unknown draws", () => {
  const view = snapshotModel({pools: {
    complete: false, draws_after_snapshot: true, items: [[21, 0], [99, 2], [100, null]]
  }}, catalog).views.pools;
  const registered = view.rows.filter(row => row.key === "21");
  assert.equal(view.summary, "2");
  assert.equal(registered.length, 1);
  assert.equal(registered[0].name, "测试池子组甲 / 测试池子组乙");
  assert.equal(registered[0].record, "抽数 0");
  assert.equal(registered[0].detail, "目录关联 3 个部件");
  assert.equal(view.rows.find(row => row.key === "100").record, "抽数未知");
  assert.equal(view.rows.find(row => row.key === "p22").record, "抽数未知");
  assert.match(view.coverage, /快照之后仍观测到抽卡/);
});

test("calibrated pool reference is searchable and exported apart from draw evidence", () => {
  const withReference = {...catalog, pools: catalog.pools.map(row => ({
    ...row, group_name: row.id == null ? "未映射资料" : "原型池组", aliases: ["活动别名", "活动别名", ""],
    release_version: "V1.2", release_date: "2026-11-04"
  }))};
  const view = snapshotModel({pools: {complete: false, items: [[21, 0], [99, null]]}}, withReference).views.pools;
  const row = view.rows.find(entry => entry.key === "21");
  assert.equal(view.summary, "1");
  assert.equal(row.record, "抽数 0");
  assert.equal(row.reference, "卡池资料 · 组名 原型池组 · 别名 活动别名 · 版本 V1.2 · 上线 2026-11-04");
  assert.equal(view.rows.find(entry => entry.key === "p22").reference, undefined);
  assert.equal(view.rows.find(entry => entry.key === "99").reference, undefined);
  assert.deepEqual(selectRows(view.rows, "活动别名", "已映射卡池", "已观测"), [row]);
  assert.deepEqual(selectRows(view.rows, "活动别名", "已映射卡池", "未知"), []);
  assert.deepEqual(selectRows(view.rows, "2026-11-04", "", ""), [row]);
  assert.match(reportText("卡池", view.coverage, [row]), /抽数 0 .*卡池资料.*上线 2026-11-04/);
});

test("collection uses standard pieces and treats unobserved members as unknown", () => {
  const items = [[15, "standard", 1], [16, "standard", 0], [17, "standard", null],
    [18, "standard", 1], [19, "standard", 0], [33, "diy_instance", 1]];
  const partial = snapshotModel({wardrobe: {standard_complete: false, items}}, catalog).views.suits;
  const full = snapshotModel({wardrobe: {standard_complete: true, items}}, catalog).views.suits;
  assert.equal(partial.summary, "≥ 1");
  assert.deepEqual(partial.rows.map(row => row.status), ["已集齐", "部分收集", "部分已确认", "未知", "未收集"]);
  assert.equal(partial.rows.find(row => row.key === "201").category, "已验证类别");
  assert.equal(full.rows.find(row => row.key === "204").status, "未收集");
  assert.equal(full.rows.find(row => row.key === "203").status, "部分已确认");
  const filtered = selectRows(full.rows, "202", "标准套装", "部分收集");
  assert.equal(filtered.length, 1);
  assert.match(reportText("套装", partial.coverage, filtered), /1 \/ 2 件已确认/);
  assert.doesNotMatch(reportText("套装", partial.coverage, filtered), /购买/);
});

test("gift component ownership is matched by ID without claiming purchases or counting repeat offers", () => {
  const wardrobe = {standard_complete: false,
    items: [[15, "standard", 1], [16, "standard", 0], [17, "diy_instance", 1]]};
  const gifts = snapshotModel({wardrobe}, catalog).views.gifts;
  assert.equal(gifts.summary, "≥ 1");
  assert.deepEqual(gifts.rows.map(row => row.status), ["已拥有", "已拥有", "未知", "未拥有", "未映射"]);
  assert.match(gifts.coverage, /购买状态未知/);
  const filtered = selectRows(gifts.rows, "测试活动", "商品甲类", "已拥有");
  assert.equal(filtered.length, 1);
  assert.match(reportText("礼包", gifts.coverage, filtered), /已拥有组件 · 测试活动 · 手持物 · 5 星/);
  assert.doesNotMatch(reportText("礼包", gifts.coverage, filtered), /已购买|测试活动二/);
  const complete = snapshotModel({wardrobe: {...wardrobe, standard_complete: true}}, catalog).views.gifts;
  assert.equal(complete.rows.find(row => row.key === "17").record, "未拥有组件");
  assert.equal(complete.rows.find(row => row.name === "未匹配部件").record, "未匹配当前目录时装");
  const { gifts: giftEntries, ...oldCatalog } = catalog;
  assert.equal(giftEntries.length, 5);
  const old = snapshotModel({wardrobe}, oldCatalog).views.gifts;
  assert.equal(old.summary, "未知");
  assert.deepEqual(old.rows, []);
});

test("pinned catalogs without suit membership leave progress unknown", () => {
  const { suits, ...withoutSuits } = catalog;
  assert.ok(suits.length);
  const old = snapshotModel({wardrobe: {standard_complete: true, items: []}}, withoutSuits).views.suits;
  assert.equal(old.summary, "未知");
  assert.deepEqual(old.rows, []);
  assert.equal(snapshotModel({wardrobe: {standard_complete: true, items: []}}, catalog)
    .views.suits.summary, "0");
});

test("scene ownership is tied to verified mappings and complete evidence", () => {
  const snapshot = {scenes: {complete: true, owned_ids: [11, 84, 84]}};
  const view = snapshotModel(snapshot, catalog).views.scenes;
  assert.equal(view.summary, "1");
  assert.equal(view.rows.find(row => row.key === "s1").status, "部分解锁");
  assert.equal(view.rows.find(row => row.key === "s2").status, "未解锁");
  assert.equal(view.rows.find(row => row.key === "s2").category, "已验证来源");
  assert.equal(view.rows.find(row => row.key === "s3").status, "未知");
  assert.equal(view.rows.filter(row => row.key === "84").length, 1);
  assert.equal(view.rows.find(row => row.key === "84").category, "未归类资源");
  assert.equal(snapshotModel(snapshot, null).views.scenes.summary, "未知");
  const incomplete = snapshotModel({scenes: {complete: false, owned_ids: []}}, catalog).views.scenes;
  assert.equal(incomplete.summary, "未知");
  assert.equal(incomplete.rows.find(row => row.key === "s2").status, "未知");
});

test("historical import is marked as limited and does not imply current ownership", () => {
  const model = legacyModel({canonical_json: '[["p21a",0,5],["s1",0]]'}, catalog);
  assert.equal(model.views.wardrobe.summary, "未知");
  assert.equal(model.views.scenes.summary, "未知");
  assert.equal(model.views.suits.summary, "未知");
  assert.equal(model.views.gifts.summary, "未知");
  assert.equal(model.views.photos.summary, "未知");
  assert.equal(model.views.pools.rows[0].record, "码内抽数 0");
  assert.equal(model.views.pools.rows[1].record, "有背景导入记录");
  assert.equal(model.c2, "");
});

test("photo observations show separate counts and preserve unknown in older or partial snapshots", () => {
  const observations = {complete: true, response_count: 2, distinct_photo_count: 4, distinct_decoration_count: 0};
  const shown = snapshotModel({photo_observations: observations}, catalog).views.photos;
  assert.equal(shown.summary, "4");
  assert.deepEqual(shown.rows.map(row => row.record), ["2 条", "4 个", "0 个"]);
  assert.match(shown.coverage, /持有情况未知/);
  const partial = snapshotModel({photo_observations: {...observations, complete: false}}, catalog).views.photos;
  assert.deepEqual(partial.rows.map(row => row.record), ["2 条", "4 个", "未知"]);
  const old = snapshotModel({}, catalog).views.photos;
  assert.equal(old.summary, "未知");
  assert.deepEqual(old.rows, []);
});

test("only an explicitly published C2 value is available", () => {
  const exports = {c2_base64: "fixture"};
  assert.equal(snapshotModel({exports}, catalog).c2, "");
  assert.equal(snapshotModel({exports: {...exports, include_import_code: false}}, catalog).c2, "");
  assert.equal(snapshotModel({exports: {...exports, include_import_code: true}}, catalog).c2, "fixture");
});

test("filters and export use the same rows across pages", () => {
  const rows = snapshotModel({wardrobe: {items: [
    [15, "standard", 1], [17, "standard", null], [300, "diy_instance", 1]
  ]}}, catalog).views.wardrobe.rows;
  const results = selectRows(rows, " 300 ", "DIY", "已拥有");
  assert.equal(results.length, 1);
  assert.match(reportText("时装", "部分记录", results), /ID 300/);
  assert.doesNotMatch(reportText("时装", "部分记录", results), /测试时装/);
  assert.equal(reportText("时装", "部分记录", [{name: "x".repeat(512 * 1024)}]), null);
});

test("the shared page loads local assets with no inline execution", () => {
  const html = fs.readFileSync(path.join(source, "index.html"), "utf8");
  const js = fs.readFileSync(path.join(source, "app.js"), "utf8");
  assert.match(html, /href="\/yka\/style\.css"/);
  assert.match(html, /src="\/yka\/app\.js"/);
  assert.match(html, /id="download-hint" hidden>微信内可复制文本/);
  assert.doesNotMatch(html, /https?:\/\/|<style|<script(?:\s*>|\s+[^>]*\son\w+\s*=)/i);
  assert.doesNotMatch(js, /\binnerHTML\b|\beval\s*\(/);
});
