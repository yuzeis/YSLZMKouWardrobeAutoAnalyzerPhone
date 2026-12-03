/* SPDX-License-Identifier: GPL-3.0-or-later. 页面原型由 tulis123 提供。 */
(function () {
  "use strict";

  var ROOT = "/yka/";
  var PAGE_SIZE = 80;
  var EXPORT_LIMIT = 512 * 1024;
  var VERSION = /^[0-9a-f]{64}$/;
  var SHARE_PATH = /^\/yka\/s\/([0-9A-Za-z_-]{22})$/;
  var SECTIONS = { wardrobe: "时装", suits: "套装", pools: "卡池", gifts: "礼包", scenes: "场景", photos: "拍照" };

  function id(value) {
    return String(value);
  }

  function array(value) {
    return Array.isArray(value) ? value : [];
  }

  function item(name, key, category, status, record, detail) {
    return { name: name, key: key, category: category, status: status, record: record, detail: detail || "" };
  }

  function view(rows, summary, detail, coverage) {
    return { rows: rows, summary: String(summary), detail: detail, coverage: coverage };
  }

  function unknown(coverage) {
    return view([], "未知", "无可用记录", coverage);
  }

  function titleOrId(name, value) {
    return name || "ID " + value;
  }

  function publicCatalog(value, version) {
    return value && VERSION.test(value.version) && (!version || version === value.version) &&
      Array.isArray(value.fashions) && Array.isArray(value.pools) && Array.isArray(value.scenes)
      ? value : null;
  }

  function wardrobeView(wardrobe, catalog) {
    var names = Object.create(null);
    var owned = 0;
    var indeterminate = 0;
    var rows;
    var summary;
    var detail;
    var coverage;

    array(catalog && catalog.fashions).forEach(function (entry) { names[id(entry[0])] = entry[1]; });
    rows = array(wardrobe.items).map(function (entry) {
      var key = id(entry[0]);
      var standard = entry[1] === "standard";
      var count = entry[2];
      var options = [];
      if (standard && count > 0) owned += 1;
      if (standard && count == null) indeterminate += 1;
      if (entry[3] != null) options.push("染色盘 " + entry[3]);
      if (entry[5] != null) options.push("进化 " + entry[5]);
      return item(titleOrId(names[key], key), key, standard ? "标准时装" : "DIY",
        count == null ? "未知" : count > 0 ? "已拥有" : "未拥有",
        count == null ? "持有量未知" : count > 0 ? "已拥有 · " + count + " 件" : "未拥有",
        options.join(" · "));
    });

    summary = wardrobe.standard_complete && !indeterminate ? owned :
      owned > 0 ? "≥ " + owned : "未知";
    detail = "已确认标准时装";
    if (catalog && typeof catalog.fashion_total === "number") detail += " · 目录 " + catalog.fashion_total;
    coverage = wardrobe.standard_complete ? "已取得完整标准衣柜。" :
      rows.length ? "仅显示本次抓包中可确认的部分记录。" : "本次抓包没有取得可确认的时装记录。";
    if (indeterminate) coverage += " 部分条目缺少持有量。";
    if (wardrobe.diy_count != null) coverage += " 已观测 DIY 数量 " + wardrobe.diy_count + "。";
    else if (!wardrobe.full_complete) coverage += " DIY 数量未知。";
    if (!catalog) coverage += " 此版本的展示目录不可用，保留原始 ID。";
    return view(rows, summary, detail, coverage);
  }

  function standardInventory(wardrobe) {
    var counts = Object.create(null);
    array(wardrobe.items).forEach(function (row) {
      if (row[1] === "standard") counts[id(row[0])] = row[2];
    });
    var complete = wardrobe.standard_complete === true;
    return {
      complete: complete,
      ownership: function (piece) {
        if (counts[piece] > 0) return "owned";
        if (counts[piece] === 0 || (complete && !(piece in counts))) return "missing";
        return "unknown";
      }
    };
  }

  function suitsView(inventory, catalog) {
    if (!catalog || !Array.isArray(catalog.suits)) {
      return unknown("此版本的展示目录没有可核实的套装部件清单。");
    }
    var names = Object.create(null);
    var completed = 0;
    var unconfirmed = 0;
    catalog.fashions.forEach(function (row) { names[id(row[0])] = row[1]; });

    var rows = catalog.suits.map(function (suit) {
      var members = Object.create(null);
      var owned = 0;
      var missing = [];
      var pending = [];
      array(suit.pieces).forEach(function (piece) { members[id(piece)] = true; });
      var memberIds = Object.keys(members);
      memberIds.forEach(function (piece) {
        var ownership = inventory.ownership(piece);
        if (ownership === "owned") owned += 1;
        else if (ownership === "missing") missing.push(titleOrId(names[piece], piece));
        else pending.push(titleOrId(names[piece], piece));
      });

      var status = "未知";
      var record = "目录没有可核实的部件";
      var details = [];
      if (memberIds.length) {
        if (owned === memberIds.length) {
          status = "已集齐";
          completed += 1;
        } else if (missing.length) {
          status = owned ? "部分收集" : pending.length ? "未集齐" : "未收集";
        } else if (owned) {
          status = "部分已确认";
        }
        record = status + " · " + owned + " / " + memberIds.length + " 件已确认";
        if (missing.length) details.push("未拥有 " + missing.join("、"));
        if (pending.length) details.push("待确认 " + pending.join("、"));
      }
      if (!missing.length && (!memberIds.length || pending.length)) unconfirmed += 1;
      return item(titleOrId(suit.name, suit.id), id(suit.id), suit.category || "标准套装", status, record, details.join(" · "));
    });

    var summary = completed;
    if (!rows.length || (unconfirmed && !completed)) summary = "未知";
    else if (unconfirmed) summary = "≥ " + completed;
    var coverage = inventory.complete ? "已观测完整标准衣柜。" : "未取得完整标准衣柜，未见部件保留为未知。";
    return view(rows, summary, "已集齐 · 目录 " + rows.length,
      coverage + " 按当前目录成员计算套装收集进度。" +
      (unconfirmed ? " 仍有 " + unconfirmed + " 套无法判断是否集齐。" : ""));
  }

  function poolsView(pools, catalog) {
    var amounts = Object.create(null);
    var groups = Object.create(null);
    var records = array(pools.items);
    var observed = 0;
    var rows = [];

    function addReference(values, value) {
      if (typeof value !== "string") return;
      var text = value.trim();
      if (text && values.indexOf(text) === -1) values.push(text);
    }

    records.forEach(function (entry) { amounts[id(entry[0])] = entry[1]; });
    array(catalog && catalog.pools).forEach(function (entry) {
      var mapped = entry.id != null;
      var key = mapped ? id(entry.id) : "catalog:" + entry.key;
      var group = groups[key];
      if (!group) {
        group = {
          mapped: mapped, key: mapped ? key : entry.key, names: [], parts: Object.create(null),
          groupNames: [], aliases: [], releases: []
        };
        groups[key] = group;
      }
      group.names.push(entry.name || entry.key);
      array(entry.pieces).forEach(function (piece) { group.parts[id(piece)] = true; });
      if (!mapped) return;
      addReference(group.groupNames, entry.group_name);
      array(entry.aliases).forEach(function (alias) { addReference(group.aliases, alias); });
      var release = [];
      if (entry.release_version) release.push("版本 " + entry.release_version);
      if (entry.release_date) release.push("上线 " + entry.release_date);
      addReference(group.releases, release.join(" · "));
    });
    Object.keys(amounts).forEach(function (key) {
      if (amounts[key] != null) observed += 1;
      if (!groups[key]) groups[key] = { mapped: true, key: key, names: [], parts: Object.create(null) };
    });
    Object.keys(groups).forEach(function (key) {
      var group = groups[key];
      var amount = group.mapped ? amounts[group.key] : null;
      var partCount = Object.keys(group.parts).length;
      var row = item(group.names.join(" / ") || titleOrId(null, group.key), group.key,
        !group.mapped ? "未映射子项" : group.names.length ? "已映射卡池" : "未归类卡池",
        amount == null ? "未知" : "已观测", amount == null ? "抽数未知" : "抽数 " + amount,
        partCount ? "目录关联 " + partCount + " 个部件" : "");
      var reference = [];
      if (group.groupNames && group.groupNames.length) reference.push("组名 " + group.groupNames.join(" / "));
      if (group.aliases && group.aliases.length) reference.push("别名 " + group.aliases.join(" / "));
      if (group.releases && group.releases.length) reference.push(group.releases.join(" / "));
      if (reference.length) row.reference = "卡池资料 · " + reference.join(" · ");
      rows.push(row);
    });

    return view(rows, pools.complete || observed ? observed : "未知", "已取得抽数的不同卡池",
      (pools.complete ? "已取得完整卡池快照。各池抽数以快照时点为准。" :
        "本次抓包未取得完整卡池快照。未观测的池抽数未知。") +
      (pools.draws_after_snapshot ? " 快照之后仍观测到抽卡。" : "") +
      (!catalog ? " 此版本的展示目录不可用，保留原始 ID。" : ""));
  }

  function giftsView(inventory, catalog) {
    if (!catalog || !Array.isArray(catalog.gifts)) {
      return unknown("此版本的展示目录没有礼包组件清单。");
    }
    var owned = Object.create(null);
    var unknownComponents = 0;
    var rows = catalog.gifts.map(function (entry) {
      var key = entry.fashion_id == null ? "" : id(entry.fashion_id);
      var ownership = key && inventory.ownership(key);
      var status;
      var record;
      if (ownership === "owned") {
        status = "已拥有";
        record = "已拥有组件";
        owned[key] = true;
      } else if (ownership === "missing") {
        status = "未拥有";
        record = "未拥有组件";
      } else {
        unknownComponents += 1;
        status = key ? "未知" : "未映射";
        record = key ? "本次未确认持有" : "未匹配当前目录时装";
      }
      var stars = typeof entry.stars === "number" && entry.stars > 0 ? entry.stars + " 星" : "";
      return item(entry.name, key, entry.group || "其他商品", status, record,
        [entry.offer, entry.part, stars].filter(Boolean).join(" · "));
    });
    var count = Object.keys(owned).length;
    var summary = count;
    if (!rows.length || (unknownComponents && !count)) summary = "未知";
    else if (unknownComponents) summary = "≥ " + count;
    return view(rows, summary, "已确认的不同部件 · 清单 " + rows.length + " 项",
      "商品描述由 tulis123 整理。按时装记录显示组件持有情况，礼包购买状态未知。" +
      (unknownComponents ? " 有 " + unknownComponents + " 条商品记录的持有情况待确认。" : ""));
  }

  function scenesView(scenes, catalog) {
    var ownedIds = Object.create(null);
    var mappedIds = Object.create(null);
    var seenSceneGroups = 0;
    var rows = [];

    array(scenes.owned_ids).forEach(function (value) { ownedIds[id(value)] = true; });
    array(catalog && catalog.scenes).forEach(function (entry) {
      var listedIds = Object.create(null);
      var known = 0;
      array(entry.ids).forEach(function (value) { listedIds[id(value)] = true; });
      var ids = Object.keys(listedIds);
      ids.forEach(function (key) {
        mappedIds[key] = true;
        if (ownedIds[key]) known += 1;
      });
      var status = "未知";
      var record = ids.length ? "解锁情况未知" : "目录未映射";
      if (known) {
        seenSceneGroups += 1;
        status = known === ids.length ? "已解锁" : "部分解锁";
        record = known === ids.length ? status : known + " / " + ids.length + " 个关联项已解锁";
      } else if (scenes.complete && ids.length) {
        status = record = "未解锁";
      }
      rows.push(item(entry.name || entry.key, entry.key, entry.channel || (ids.length ? "已映射场景" : "目录未映射"),
        status, record, ids.length ? "解锁 ID " + ids.join("、") : ""));
    });
    Object.keys(ownedIds).forEach(function (key) {
      if (!mappedIds[key]) rows.push(item(titleOrId(null, key), key, "未归类资源", "已解锁", "资源已解锁，场景归属未知"));
    });

    var coverage = scenes.complete ? "已取得完整拍照资源解锁快照。" : "本次抓包未取得完整的拍照资源解锁快照。";
    coverage += " 场景统计仅使用目录已映射的解锁 ID。";
    if (!catalog) coverage += " 此版本的展示目录不可用，保留原始 ID。";
    var summary = seenSceneGroups > 0 || (scenes.complete && Object.keys(mappedIds).length)
      ? seenSceneGroups : "未知";
    return view(rows, summary, "有解锁记录的已映射场景", coverage);
  }

  function photosView(observations) {
    if (!observations) return unknown("此快照没有拍照观察数据。");
    var complete = observations.complete === true;
    function knownCount(count) {
      return typeof count === "number" && (count > 0 || complete) ? count : "未知";
    }
    function metric(name, count, unit) {
      var value = knownCount(count);
      return item(name, "", "拍照响应", value === "未知" ? "未知" : "已观测",
        value === "未知" ? value : value + " " + unit);
    }
    return view([
      metric("响应记录", observations.response_count, "条"),
      metric("不同相片 ID", observations.distinct_photo_count, "个"),
      metric("不同装饰 ID", observations.distinct_decoration_count, "个")
    ], knownCount(observations.distinct_photo_count), "记录中的不同相片 ID",
    (complete ? "已完整解析本次观测到的拍照响应。" : "仅有部分可用的拍照响应。") +
      " 数值为响应记录及其中不同 ID 的数量。相片和装饰分开计数，持有情况未知。");
  }

  function legacyModel(source, catalog) {
    var records = JSON.parse(source.canonical_json);
    if (!Array.isArray(records)) throw new Error("Invalid import data");
    var names = Object.create(null);
    array(catalog && catalog.pools).forEach(function (entry) { names[entry.key] = entry.name; });
    array(catalog && catalog.scenes).forEach(function (entry) { names[entry.key] = entry.name; });

    var rows = records.filter(function (row) {
      return Array.isArray(row) && typeof row[0] === "string" && row.length >= 2;
    }).map(function (row) {
      var key = row[0];
      var background = row.length === 2;
      var hasAmount = !background && typeof row[1] === "number";
      return item(names[key] || key, key, background ? "背景导入行" : "卡池导入行",
        "导入记录", hasAmount ? "码内抽数 " + row[1] : background ? "有背景导入记录" : "码内抽数未知",
        !background && typeof row[2] === "number" ? "码内状态 " + row[2] : "");
    });

    return {
      label: "导入记录 · 仅展示码内数据",
      c2: "",
      views: {
        wardrobe: unknown("导入码没有逐件时装及衣柜完整性记录。"),
        suits: unknown("导入码没有标准衣柜部件记录，无法判断套装进度。"),
        pools: view(rows, rows.length || "未知", "可读导入行", "仅显示码内值，无法确定原始抓包的观测范围。"),
        gifts: unknown("导入码没有标准衣柜部件记录，无法判断礼包组件持有情况。"),
        scenes: unknown("背景导入行见卡池。导入码没有场景解锁 ID 或完整性记录。"),
        photos: unknown("导入码没有拍照响应记录。")
      }
    };
  }

  function dateLabel(value) {
    if (typeof value !== "number" || !isFinite(value)) return "";
    var date = new Date(value + 8 * 60 * 60 * 1000);
    return isNaN(date.getTime()) ? "" : date.toISOString().slice(0, 10);
  }

  function snapshotModel(snapshot, catalog) {
    var exports = snapshot.exports || {};
    var wardrobe = snapshot.wardrobe || {};
    var inventory = standardInventory(wardrobe);
    var date = dateLabel(snapshot.captured_at_epoch_ms);
    return {
      label: [snapshot.display_label,
        date ? "采集于 " + date : "采集日期未知",
        snapshot.game_version_code != null ? "游戏版本 " + snapshot.game_version_code : "游戏版本未知",
        catalog ? "展示目录 " + catalog.version.slice(0, 8) : "展示目录不可用"].filter(Boolean).join(" · "),
      c2: exports.include_import_code === true && typeof exports.c2_base64 === "string"
        ? exports.c2_base64 : "",
      views: {
        wardrobe: wardrobeView(wardrobe, catalog),
        suits: suitsView(inventory, catalog),
        pools: poolsView(snapshot.pools || {}, catalog),
        gifts: giftsView(inventory, catalog),
        scenes: scenesView(snapshot.scenes || {}, catalog),
        photos: photosView(snapshot.photo_observations)
      }
    };
  }

  function selectRows(rows, query, category, state) {
    var needle = query.trim().toLowerCase();
    return rows.filter(function (entry) {
      return (!category || entry.category === category) && (!state || entry.status === state) &&
        (!needle || [entry.name, entry.key, entry.detail, entry.reference].join(" ").toLowerCase().indexOf(needle) !== -1);
    });
  }

  function reportText(title, coverage, rows) {
    var lines = ["YKA 资产页 · " + title, coverage, ""];
    var length = lines.join("\n").length;
    var count = rows.length;
    for (var i = 0; i < count; i += 1) {
      var row = rows[i];
      var line = [row.name, row.key, row.category, row.record, row.detail, row.reference].filter(Boolean).join(" · ");
      length += line.length + 1;
      if (length > EXPORT_LIMIT) return null;
      lines.push(line);
    }
    return lines.join("\n");
  }

  function pageSource(path) {
    if (path === ROOT || path === "/yka") return { type: "landing" };
    if (path === ROOT + "index.html") return { type: "offline", dataPath: ROOT + "data.json" };
    var match = SHARE_PATH.exec(path);
    return match ? { type: "cloud", dataPath: ROOT + "v1/assets/snapshots/" + match[1] } : null;
  }

  if (typeof module === "object" && module.exports && typeof document === "undefined") {
    module.exports = {
      legacyModel: legacyModel, snapshotModel: snapshotModel, publicCatalog: publicCatalog,
      selectRows: selectRows, reportText: reportText, pageSource: pageSource
    };
    return;
  }

  function get(name) {
    return document.getElementById(name);
  }

  function node(tag, content, className) {
    var result = document.createElement(tag);
    if (content != null) result.textContent = content;
    if (className) result.className = className;
    return result;
  }

  function requestJson(path, done) {
    var request = new XMLHttpRequest();
    request.open("GET", path, true);
    request.timeout = 15000;
    request.onload = function () {
      if (request.status !== 200) return done(request.status || -1);
      try {
        var data = JSON.parse(request.responseText);
      } catch (error) {
        return done(-1);
      }
      done(null, data);
    };
    request.onerror = request.ontimeout = function () { done(-1); };
    request.send();
  }

  function setupTheme() {
    var root = document.documentElement;
    var button = get("theme");
    var dark = false;
    try {
      dark = window.localStorage.getItem("yka.assets.theme") === "dark";
    } catch (error) {
      // System WebViews may disable persistence.
    }
    function render() {
      if (dark) root.setAttribute("data-theme", "dark");
      else root.removeAttribute("data-theme");
      button.textContent = dark ? "浅色" : "深色";
      button.setAttribute("aria-pressed", String(dark));
      try {
        if (window.ykaHost && window.ykaHost.setDark) window.ykaHost.setDark(dark);
      } catch (error) {
        // The local Activity may already have finished.
      }
    }
    render();
    button.onclick = function () {
      dark = !dark;
      try {
        window.localStorage.setItem("yka.assets.theme", dark ? "dark" : "light");
      } catch (error) {
        // Theme still applies for this page.
      }
      render();
    };
  }

  function notice(message, retry) {
    get("notice").hidden = !message;
    get("notice-text").textContent = message;
    get("retry").hidden = !retry;
  }

  function copyText(text, field, feedback) {
    function browserCopy() {
      field.focus();
      field.select();
      try {
        if (document.execCommand("copy")) {
          feedback.textContent = "已复制。";
          return;
        }
      } catch (error) {
        // Older browser containers may provide manual copy only.
      }
      feedback.textContent = "内容已选中。如未复制，请长按文本手动复制。";
    }

    if (!text) return;
    if (window.ykaHost && window.ykaHost.copyText) {
      try {
        window.ykaHost.copyText(text);
        return;
      } catch (error) {
        browserCopy();
        return;
      }
    }
    if (window.navigator.clipboard && window.navigator.clipboard.writeText) {
      window.navigator.clipboard.writeText(text).then(function () {
        feedback.textContent = "已复制。";
      }, browserCopy);
    } else {
      browserCopy();
    }
  }

  function saveText(text, feedback) {
    var filename = "YKA资产.txt";
    if (window.ykaHost && window.ykaHost.saveTextFile) {
      try {
        window.ykaHost.saveTextFile(filename, text);
        return;
      } catch (error) {
        feedback.textContent = "无法打开保存窗口。请复制文本。";
        return;
      }
    }
    var link = node("a");
    if (!("download" in link) || !window.URL || !window.URL.createObjectURL || !window.Blob) {
      feedback.textContent = "请复制文本，或在系统浏览器中打开后保存。";
      return;
    }
    var url = window.URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
    link.href = url;
    link.download = filename;
    link.hidden = true;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(function () { window.URL.revokeObjectURL(url); }, 2000);
  }

  function reportController(model, first, local) {
    var active = first;
    var page = 0;
    var matched = [];
    var overview = document.querySelectorAll("[data-view]");
    var query = get("search");
    var category = get("category");
    var state = get("state");
    var body = get("rows");
    var exportPanel = get("export");
    var exportText = get("export-text");
    var exportFeedback = get("export-feedback");
    var wechat = !local && /MicroMessenger/i.test(window.navigator.userAgent);
    get("save").hidden = wechat;
    get("download-hint").hidden = !wechat;

    function choices(select, rows, field) {
      var values = Object.create(null);
      select.textContent = "";
      var all = node("option", "全部");
      all.value = "";
      select.appendChild(all);
      rows.forEach(function (entry) { values[entry[field]] = true; });
      Object.keys(values).forEach(function (value) {
        var option = node("option", value);
        option.value = value;
        select.appendChild(option);
      });
      select.value = "";
    }

    function refreshExport() {
      if (exportPanel.hidden) return;
      var text = reportText(SECTIONS[active], model.views[active].coverage, matched);
      exportText.value = text || "";
      get("copy").disabled = get("save").disabled = text == null || !matched.length;
      exportFeedback.textContent = text == null ? "列表太长，请缩小筛选范围后再导出。" : "";
    }

    function renderRows() {
      var fragment = document.createDocumentFragment();
      var start = page * PAGE_SIZE;
      var end = Math.min(start + PAGE_SIZE, matched.length);
      matched.slice(start, end).forEach(function (row) {
        var tr = node("tr");
        var name = node("td", row.name);
        if (row.key && row.key !== row.name) name.appendChild(node("small", row.key, "row-key"));
        if (row.reference) name.appendChild(node("small", row.reference, "row-detail"));
        tr.appendChild(name);
        tr.appendChild(node("td", row.category));
        var record = node("td", row.record, "row-record");
        if (row.status === "已拥有" || row.status === "已观测" || row.status === "已解锁" || row.status === "已集齐") {
          record.className += " positive";
        }
        if (row.detail) record.appendChild(node("small", row.detail, "row-detail"));
        tr.appendChild(record);
        fragment.appendChild(tr);
      });
      body.textContent = "";
      body.appendChild(fragment);
      get("no-rows").hidden = !!matched.length;
      get("paging").hidden = matched.length <= PAGE_SIZE;
      get("range").textContent = (start + 1) + "–" + end + " / " + matched.length;
      get("previous").disabled = page === 0;
      get("next").disabled = end >= matched.length;
    }

    function filter() {
      matched = selectRows(model.views[active].rows, query.value, category.value, state.value);
      page = 0;
      renderRows();
      refreshExport();
    }

    function switchTo(viewName) {
      active = viewName;
      Array.prototype.forEach.call(overview, function (button) {
        button.setAttribute("aria-pressed", String(button.getAttribute("data-view") === active));
      });
      var section = model.views[active];
      get("entries-title").textContent = SECTIONS[active];
      get("coverage").textContent = section.coverage;
      query.value = "";
      choices(category, section.rows, "category");
      choices(state, section.rows, "status");
      filter();
    }

    get("metadata").textContent = model.label;
    get("metadata").hidden = !model.label;
    Object.keys(SECTIONS).forEach(function (key) {
      get(key + "-summary").textContent = model.views[key].summary;
      get(key + "-detail").textContent = model.views[key].detail;
    });
    Array.prototype.forEach.call(overview, function (button) {
      button.onclick = function () {
        var destination = button.getAttribute("data-view");
        if (destination !== active) switchTo(destination);
      };
    });
    query.oninput = category.onchange = state.onchange = filter;
    get("previous").onclick = function () { if (page) { page -= 1; renderRows(); } };
    get("next").onclick = function () { if ((page + 1) * PAGE_SIZE < matched.length) { page += 1; renderRows(); } };
    get("export-toggle").onclick = function () {
      exportPanel.hidden = !exportPanel.hidden;
      this.setAttribute("aria-expanded", String(!exportPanel.hidden));
      refreshExport();
    };
    get("copy").onclick = function () { copyText(exportText.value, exportText, exportFeedback); };
    get("save").onclick = function () { if (exportText.value) saveText(exportText.value, exportFeedback); };
    var codeText = get("code-text");
    codeText.value = model.c2;
    get("code").hidden = !model.c2;
    get("copy-code").onclick = function () { copyText(codeText.value, codeText, get("code-feedback")); };
    switchTo(first);
    get("report").hidden = false;
  }

  function loadCatalog(version, local, done) {
    requestJson(ROOT + "catalog.json", function (status, data) {
      var catalog = publicCatalog(data, version);
      if (!catalog && !local && version && VERSION.test(version)) {
        requestJson(ROOT + "catalogs/" + version + ".json", function (historyStatus, history) {
          done(publicCatalog(history, version));
        });
      } else {
        done(catalog);
      }
    });
  }

  setupTheme();
  var route = pageSource(window.location.pathname);
  get("public-source").hidden = !route || route.type === "offline";
  if (!route) {
    notice("资产分享链接无效。");
  } else if (route.type === "landing") {
    notice("请打开 YKAPhone 生成的分享链接。");
  } else {
    get("retry").onclick = load;
    load();
  }

  function load() {
    var local = route.type === "offline";
    notice("正在读取资产数据…");
    requestJson(route.dataPath, function (status, data) {
      if (status === 404 && !local) {
        notice("此分享已撤销、过期或不存在。");
        return;
      }
      if (status || !data) {
        notice(local ? "无法读取本地结果。" : "暂时无法读取分享数据。", true);
        return;
      }
      if (data.source === "empty" && local) {
        notice("本机还没有可查看的资产结果。");
        return;
      }
      var legacy = data.source === "import" && local && typeof data.canonical_json === "string";
      if (!legacy && (!data.snapshot || !VERSION.test(data.snapshot.assets_catalog_version))) {
        notice("此资产结果的格式无法识别。");
        return;
      }
      loadCatalog(legacy ? null : data.snapshot.assets_catalog_version, local, function (catalog) {
        try {
          reportController(legacy ? legacyModel(data, catalog) : snapshotModel(data.snapshot, catalog),
            legacy ? "pools" : "wardrobe", local);
          notice("");
        } catch (error) {
          notice("此资产结果的格式无法识别。");
        }
      });
    });
  }
}());
