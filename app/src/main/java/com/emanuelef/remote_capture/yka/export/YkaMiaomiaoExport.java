/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.export;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.TreeSet;

/**
 * Adapts the game-fact-only raw document to the "喵喵" backup format.
 * All ownership is recalculated from raw game IDs; no page-specific state is
 * stored in the raw document itself.
 */
public final class YkaMiaomiaoExport {
    public static final String APP = "yslz-handbook";
    public static final int VERSION = 2;
    private static final Gson GSON = new GsonBuilder()
            .serializeNulls().disableHtmlEscaping().create();
    private static final Set<String> VERIFIED = new HashSet<>(java.util.Arrays.asList(
            "verified", "high", "manual_confirmed"));
    /** Same order as the raw document's items section. */
    private static final String[] ITEM_TYPES = {
            "poses", "photo_frames", "scenes", "cute_shots", "effects",
            "avatars", "avatar_frames", "chat_bubbles", "furniture" };

    private YkaMiaomiaoExport() { }

    public static final class Result {
        public final String json;
        public final int banners, pullsBanners, sets, parts, done, dye, qh, tz;
        public final int bg, gal, galFr, galFx, deco, decoDye, decoQh, recharge;

        Result(String json, int banners, int pullsBanners, int sets, int parts, int done,
               int dye, int qh, int tz, int bg, int gal, int galFr, int galFx,
               int deco, int decoDye, int decoQh, int recharge) {
            this.json = json;
            this.banners = banners;
            this.pullsBanners = pullsBanners;
            this.sets = sets;
            this.parts = parts;
            this.done = done;
            this.dye = dye;
            this.qh = qh;
            this.tz = tz;
            this.bg = bg;
            this.gal = gal;
            this.galFr = galFr;
            this.galFx = galFx;
            this.deco = deco;
            this.decoDye = decoDye;
            this.decoQh = decoQh;
            this.recharge = recharge;
        }
    }

    /** Checks that a user-supplied Miaomiao catalog has the fields the converter reads. */
    public static void validateCatalog(String webCatalogJson) {
        if(webCatalogJson == null || webCatalogJson.isBlank())
            throw new IllegalArgumentException("the file is empty");
        JsonElement parsed;
        try {
            parsed = JsonParser.parseString(webCatalogJson);
        } catch(RuntimeException error) {
            throw new IllegalArgumentException("not valid JSON", error);
        }
        if(parsed == null || !parsed.isJsonObject())
            throw new IllegalArgumentException("not a JSON object");
        JsonObject web = parsed.getAsJsonObject();
        requireCatalogObject(web, "pools");
        if(requireCatalogObject(web, "banners").size() == 0)
            throw new IllegalArgumentException("\"banners\" is empty");
        requireCatalogObject(web, "fashionIdsByName");
        // Added after the first catalog format: older catalogs simply do not have them.
        if(web.has("decoIds")) {
            JsonObject decoIds = requireCatalogObject(web, "decoIds");
            for(Map.Entry<String, JsonElement> entry : decoIds.entrySet()) {
                if(!entry.getValue().isJsonPrimitive()
                        || !entry.getValue().getAsJsonPrimitive().isNumber())
                    throw new IllegalArgumentException(
                            "\"decoIds." + entry.getKey() + "\" is not a number");
            }
        }
        if(web.has("rcIds")) {
            JsonObject rcIds = requireCatalogObject(web, "rcIds");
            for(Map.Entry<String, JsonElement> entry : rcIds.entrySet()) {
                JsonElement value = entry.getValue();
                if(value == null || !value.isJsonObject()
                        || string(value.getAsJsonObject(), "kind") == null
                        || !hasNumber(value.getAsJsonObject(), "id"))
                    throw new IllegalArgumentException(
                            "\"rcIds." + entry.getKey() + "\" has no kind and numeric id");
            }
        }
        JsonObject account = requireCatalogObject(web, "account");
        String id = string(account, "id");
        if(id == null || id.isBlank())
            throw new IllegalArgumentException("\"account.id\" is missing");
        String name = string(account, "name");
        if(name == null || name.isBlank())
            throw new IllegalArgumentException("\"account.name\" is missing");
    }

    private static JsonObject requireCatalogObject(JsonObject catalog, String key) {
        JsonElement value = catalog.get(key);
        if(value == null || !value.isJsonObject())
            throw new IllegalArgumentException("\"" + key + "\" is missing or not an object");
        return value.getAsJsonObject();
    }

    public static Result convert(JsonObject raw, String poolCatalogJson, String webCatalogJson) {
        return convert(raw, poolCatalogJson, webCatalogJson, System.currentTimeMillis());
    }

    public static Result convert(JsonObject raw, String poolCatalogJson,
                                  String webCatalogJson, long nowMillis) {
        if(raw == null || poolCatalogJson == null || webCatalogJson == null)
            throw new IllegalArgumentException("raw data and catalogs are required");
        JsonObject rawWardrobe = object(raw, "wardrobe");
        Map<Long, Rec> recs = new HashMap<>();
        Set<Long> owned = new HashSet<>();
        for(JsonElement element : array(rawWardrobe, "fashions")) {
            if(!element.isJsonObject())
                continue;
            JsonObject item = element.getAsJsonObject();
            if(!bool(item, "owned") || !boolDefault(item, "ui_owned", true))
                continue;
            long id = longValue(item.get("fashion_id"), Long.MIN_VALUE);
            if(id == Long.MIN_VALUE)
                continue;
            owned.add(id);
            recs.put(id, new Rec(item));
        }

        Map<Long, Long> draws = new HashMap<>();
        JsonObject gacha = object(raw, "gacha");
        for(JsonElement element : array(gacha, "draws")) {
            if(!element.isJsonObject())
                continue;
            JsonObject item = element.getAsJsonObject();
            long poolId = longValue(item.get("lottery_pool_id"), Long.MIN_VALUE);
            if(poolId != Long.MIN_VALUE)
                draws.put(poolId, longValue(item.get("amount"), 0));
        }
        Set<Long> shotIds = new HashSet<>();
        for(JsonElement element : array(object(raw, "shot_src"), "owned_lock_ids"))
            shotIds.add(longValue(element, Long.MIN_VALUE));
        Set<String> ownedItems = ownedItems(raw);

        JsonObject catalog = JsonParser.parseString(poolCatalogJson).getAsJsonObject();
        JsonObject web = JsonParser.parseString(webCatalogJson).getAsJsonObject();
        JsonObject webPools = object(web, "pools");
        JsonObject webBanners = object(web, "banners");
        JsonObject nameToIds = object(web, "fashionIdsByName");
        JsonObject nameAliases = object(web, "nameAliases");
        Set<String> genericFrParts = new HashSet<>();
        for(JsonElement e : array(web, "genericFrParts"))
            if(e.isJsonPrimitive()) genericFrParts.add(e.getAsString());

        Map<String, JsonObject> records = new LinkedHashMap<>();
        int statSets = 0, statParts = 0, statDone = 0, statDye = 0, statQh = 0, statTz = 0;
        for(JsonElement element : array(catalog, "pools")) {
            if(!element.isJsonObject())
                continue;
            JsonObject pool = element.getAsJsonObject();
            String key = string(pool, "key");
            if(pool.has("shot_src_ids") || key == null)
                continue;
            JsonObject mapping = objectOrNull(webPools, key);
            if(mapping == null)
                continue;
            String gid = string(mapping, "gid");
            String sid = string(mapping, "sid");
            List<String> names = stringList(array(mapping, "names"));
            JsonObject banner = objectOrNull(webBanners, gid);
            JsonObject sets = banner == null ? null : objectOrNull(banner, "sets");
            JsonArray webPartsArray = sets == null ? null : arrayOrNull(sets, sid);
            if(webPartsArray == null)
                continue;
            List<String> webParts = stringList(webPartsArray);

            long lpid = hasNumber(pool, "lottery_pool_id")
                    ? longValue(pool.get("lottery_pool_id"), 0) : 0;
            boolean hasLpid = hasNumber(pool, "lottery_pool_id");
            long draw = hasLpid ? draws.getOrDefault(lpid, 0L) : 0L;

            List<String> ticked = new ArrayList<>();
            Map<String, List<Long>> ownedIds = new HashMap<>();
            JsonArray marks = arrayOrNull(pool, "piece_marks");
            if(marks != null && marks.size() > 0) {
                for(JsonElement markElement : marks) {
                    if(!markElement.isJsonObject())
                        continue;
                    JsonObject mark = markElement.getAsJsonObject();
                    long slot = longValue(mark.get("slot_index"), Long.MIN_VALUE);
                    if(slot < 0 || slot >= names.size())
                        continue;
                    String name = names.get((int) slot);
                    if(!webParts.contains(name) || ticked.contains(name))
                        continue;
                    List<Long> matched = ownedOf(array(mark, "fashion_ids"), owned);
                    if(!matched.isEmpty()) {
                        ticked.add(name);
                        ownedIds.put(name, matched);
                    }
                }
            } else {
                JsonArray pieceIds = array(pool, "piece_fashion_ids");
                for(int i = 0; i < pieceIds.size() && i < names.size(); i++) {
                    String name = names.get(i);
                    if(!webParts.contains(name) || ticked.contains(name))
                        continue;
                    long id = longValue(pieceIds.get(i), Long.MIN_VALUE);
                    if(id != Long.MIN_VALUE && owned.contains(id)) {
                        ticked.add(name);
                        ownedIds.put(name, List.of(id));
                    }
                }
            }
            // A few web sets contain a part the legacy piece labels missed (pp31 / 蜜谋心动).
            // Fill those missing names from the game ID table so completion follows the web part list.
            for(String part : webParts) {
                if(ticked.contains(part) || names.contains(part))
                    continue;
                List<Long> matched = ownedOf(array(nameToIds, part), owned);
                if(!matched.isEmpty()) {
                    ticked.add(part);
                    ownedIds.put(part, matched);
                }
            }
            boolean full = !webParts.isEmpty() && ticked.size() == webParts.size();
            int status = poolStatus(pool, owned, recs, full);

            boolean tz = false;
            List<String> dye = new ArrayList<>();
            List<String> qh = new ArrayList<>();
            if((status == 3 || status == 4 || status == 5 || status == 6
                    || status == 7 || status == 9 || status == 10) && !webParts.isEmpty()) {
                List<String> main = pickSlots(array(mapping, "mainSlots"), names, webParts);
                switch(status) {
                    case 3: dye = new ArrayList<>(main); break;
                    case 4: dye = new ArrayList<>(webParts); break;
                    case 5: tz = true; break;
                    case 6: tz = true; qh = new ArrayList<>(main); break;
                    case 7: qh = new ArrayList<>(webParts); break;
                    case 9: qh = new ArrayList<>(main); break;
                    case 10: dye = new ArrayList<>(webParts); qh = new ArrayList<>(main); break;
                    default: break;
                }
            }
            // The status only tells about the main part or the whole set. A single dyed
            // part is known from its own record, also in an incomplete set.
            for(String name : ticked) {
                List<Long> ids = ownedIds.get(name);
                if(anyEvolution(ids, recs, 1) && !dye.contains(name)) dye.add(name);
                if(anyEvolution(ids, recs, 2) && !qh.contains(name)) qh.add(name);
            }
            for(String name : qh)
                if(!dye.contains(name)) dye.add(name);

            if(draw <= 0 && ticked.isEmpty())
                continue;
            JsonObject record = recordFor(records, gid);
            if(draw > longValue(record.get("pulls"), 0))
                record.addProperty("pulls", draw);
            JsonObject recordSets = record.getAsJsonObject("sets");
            if(!ticked.isEmpty() || webParts.isEmpty()) {
                recordSets.add(sid, setObject(full, tz, ticked, dye, qh));
                statSets++;
                statParts += ticked.size();
                statDone += full ? 1 : 0;
                statDye += dye.isEmpty() ? 0 : 1;
                statQh += qh.isEmpty() ? 0 : 1;
                statTz += tz ? 1 : 0;
            } else if(!webParts.isEmpty()) {
                recordSets.add(sid, setObject(false, false,
                        new ArrayList<>(), new ArrayList<>(), new ArrayList<>()));
            }
        }

        // The 4-star companion sets have no separate lottery pool in the pool catalog,
        // but the web page keeps them under their parent banner. Their ownership is
        // still fully determined by fashion IDs in the raw document.
        JsonObject extraSets = object(web, "extraSets");
        for(Map.Entry<String, JsonElement> entry : extraSets.entrySet()) {
            if(!entry.getValue().isJsonObject())
                continue;
            JsonObject meta = entry.getValue().getAsJsonObject();
            String sid = entry.getKey();
            String gid = string(meta, "gid");
            if(gid == null || longValue(meta.get("star"), 0) > 4)
                continue;
            JsonObject banner = objectOrNull(webBanners, gid);
            JsonObject sets = banner == null ? null : objectOrNull(banner, "sets");
            JsonArray partsArray = sets == null ? null : arrayOrNull(sets, sid);
            if(partsArray == null)
                continue;
            List<String> parts = stringList(partsArray);
            if(parts.isEmpty())
                continue;
            List<String> ticked = new ArrayList<>();
            List<String> dye = new ArrayList<>();
            List<String> qh = new ArrayList<>();
            for(String part : parts) {
                JsonArray ids = arrayOrNull(nameToIds, part);
                if(ids == null)
                    continue;
                List<Long> matched = new ArrayList<>();
                for(JsonElement idElement : ids) {
                    long fid = longValue(idElement, Long.MIN_VALUE);
                    if(fid != Long.MIN_VALUE && recs.containsKey(fid))
                        matched.add(fid);
                }
                if(matched.isEmpty())
                    continue;
                ticked.add(part);
                if(anyEvolution(matched, recs, 1) && !dye.contains(part))
                    dye.add(part);
                if(anyEvolution(matched, recs, 2) && !qh.contains(part))
                    qh.add(part);
            }
            if(ticked.isEmpty())
                continue;
            for(String name : qh)
                if(!dye.contains(name)) dye.add(name);
            boolean full = ticked.size() == parts.size();
            JsonObject record = recordFor(records, gid);
            JsonObject recordSets = record.getAsJsonObject("sets");
            if(recordSets.has(sid))
                continue;
            recordSets.add(sid, setObject(full, false, ticked, dye, qh));
            statSets++;
            statParts += ticked.size();
            statDone += full ? 1 : 0;
            statDye += dye.isEmpty() ? 0 : 1;
            statQh += qh.isEmpty() ? 0 : 1;
        }

        List<String> bg = new ArrayList<>();
        for(JsonElement element : array(catalog, "pools")) {
            if(!element.isJsonObject())
                continue;
            JsonObject pool = element.getAsJsonObject();
            if(!pool.has("shot_src_ids"))
                continue;
            boolean ownedBg = false;
            for(JsonElement id : array(pool, "shot_src_ids")) {
                long lockId = longValue(id, Long.MIN_VALUE);
                if(lockId != Long.MIN_VALUE && shotIds.contains(lockId)) {
                    ownedBg = true;
                    break;
                }
            }
            if(!ownedBg)
                continue;
            String key = string(pool, "key");
            String webId = key == null ? null : string(object(web, "bg"), key);
            if(webId != null && !bg.contains(webId))
                bg.add(webId);
        }
        JsonObject extraBg = object(web, "extraBg");
        for(Map.Entry<String, JsonElement> entry : extraBg.entrySet()) {
            long lockId = longValue(entry.getValue(), Long.MIN_VALUE);
            if(lockId != Long.MIN_VALUE && shotIds.contains(lockId)
                    && !bg.contains(entry.getKey()))
                bg.add(entry.getKey());
        }

        List<String> frHit = new ArrayList<>();
        for(JsonElement element : array(web, "fr")) {
            if(!element.isJsonObject())
                continue;
            JsonObject suit = element.getAsJsonObject();
            boolean ok = true;
            for(JsonElement part : array(suit, "parts")) {
                String name = part.getAsString();
                String normalized = nameAliases.has(name)
                        ? nameAliases.get(name).getAsString() : name;
                if(nameOwned(normalized, nameToIds, recs))
                    continue;
                if(genericFrParts.contains(name) && !nameToIds.has(name))
                    continue;
                ok = false;
                break;
            }
            if(ok) {
                String frId = string(suit, "id");
                if(frId != null) frHit.add(frId);
            }
        }
        List<String> fxHit = new ArrayList<>();
        for(JsonElement element : array(web, "fx")) {
            if(!element.isJsonObject())
                continue;
            JsonObject item = element.getAsJsonObject();
            String fxId = string(item, "id");
            if(fxId != null && nameOwned(string(item, "name"), nameToIds, recs))
                fxHit.add(fxId);
        }
        TreeSet<String> galSet = new TreeSet<>();
        for(String id : frHit) galSet.add(id);
        for(String id : fxHit) galSet.add(id);

        int decoCount = 0, decoDyeCount = 0, decoQhCount = 0;
        JsonObject decoIds = object(web, "decoIds");
        for(Map.Entry<String, JsonElement> bannerEntry : webBanners.entrySet()) {
            if(!bannerEntry.getValue().isJsonObject())
                continue;
            String gid = bannerEntry.getKey();
            JsonArray mainDeco = array(bannerEntry.getValue().getAsJsonObject(), "mainDeco");
            for(JsonElement decoElement : mainDeco) {
                if(!decoElement.isJsonObject())
                    continue;
                JsonObject deco = decoElement.getAsJsonObject();
                String name = string(deco, "n");
                String id = string(deco, "id");
                if(name == null || id == null)
                    continue;
                JsonArray ids = arrayOrNull(nameToIds, name);
                if(ids == null) {
                    // Non-clothing deco (poses, frames, scenes, bubbles, furniture...).
                    // The web name carries the item type; the catalog maps its web id
                    // to the game item id. Raw items only list what is owned, so a
                    // missing entry proves nothing when the section is incomplete.
                    long itemId = longValue(decoIds.get(id), Long.MIN_VALUE);
                    String itemType = decoItemType(name);
                    if(itemId == Long.MIN_VALUE || itemType == null
                            || !ownedItems.contains(itemType + ":" + itemId))
                        continue;
                    JsonObject record = recordFor(records, gid);
                    JsonArray decoArray = record.getAsJsonArray("deco");
                    if(!containsString(decoArray, id)) {
                        decoArray.add(id);
                        decoCount++;
                    }
                    continue;
                }
                List<Long> matched = new ArrayList<>();
                for(JsonElement idElement : ids) {
                    long fid = longValue(idElement, Long.MIN_VALUE);
                    if(fid != Long.MIN_VALUE && recs.containsKey(fid))
                        matched.add(fid);
                }
                if(matched.isEmpty())
                    continue;
                JsonObject record = recordFor(records, gid);
                JsonArray decoArray = record.getAsJsonArray("deco");
                if(!containsString(decoArray, id)) {
                    decoArray.add(id);
                    decoCount++;
                }
                if(anyEvolution(matched, recs, 1)) {
                    JsonArray dyeArray = record.getAsJsonArray("decoDye");
                    if(!containsString(dyeArray, id)) {
                        dyeArray.add(id);
                        decoDyeCount++;
                    }
                }
                if(anyEvolution(matched, recs, 2)) {
                    JsonArray qhArray = record.getAsJsonArray("decoQh");
                    if(!containsString(qhArray, id)) {
                        qhArray.add(id);
                        decoQhCount++;
                    }
                }
            }
        }

        int pullsBanners = 0;
        long ts = nowMillis;
        for(JsonObject record : records.values()) {
            if(longValue(record.get("pulls"), 0) > 0)
                pullsBanners++;
            record.addProperty("ts", ts);
        }
        JsonObject account = new JsonObject();
        account.addProperty("id", string(object(web, "account"), "id"));
        account.addProperty("name", string(object(web, "account"), "name"));
        account.add("records", objectToJson(records));
        JsonArray bgArray = new JsonArray();
        for(String id : bg) bgArray.add(id);
        account.add("bg", bgArray);
        List<String> rcHit = rechargeHits(raw, web);
        account.add("rc", strings(rcHit));
        account.add("fc", strings(frHit));
        account.add("fx", strings(fxHit));
        JsonArray galArray = new JsonArray();
        for(String id : galSet) galArray.add(id);
        account.add("gal", galArray);

        JsonObject backup = new JsonObject();
        backup.addProperty("app", APP);
        backup.addProperty("v", VERSION);
        backup.addProperty("exportedAt", utcStamp(nowMillis));
        JsonArray accounts = new JsonArray();
        accounts.add(account);
        backup.add("accts", accounts);
        backup.addProperty("cur", string(object(web, "account"), "id"));
        backup.add("alias", new JsonObject());
        return new Result(GSON.toJson(backup), records.size(), pullsBanners, statSets,
                statParts, statDone, statDye, statQh, statTz, bg.size(), galSet.size(),
                frHit.size(), fxHit.size(), decoCount, decoDyeCount, decoQhCount,
                rcHit.size());
    }

    /**
     * Web recharge entries that the raw recharge section positively confirms. The game
     * only sends current periods and open passes, and does not send the 6-yuan dresses at
     * all; anything not confirmed stays out instead of being guessed from the wardrobe.
     */
    private static List<String> rechargeHits(JsonObject raw, JsonObject web) {
        List<String> hits = new ArrayList<>();
        JsonObject rcIds = objectOrNull(web, "rcIds");
        JsonObject recharge = objectOrNull(raw, "recharge");
        if(rcIds == null || recharge == null)
            return hits;
        Set<Long> packages = new HashSet<>();
        for(JsonElement element : array(object(recharge, "packages"), "bought")) {
            if(!element.isJsonObject())
                continue;
            long id = longValue(element.getAsJsonObject().get("limit_id"), Long.MIN_VALUE);
            if(id != Long.MIN_VALUE) packages.add(id);
        }
        Set<Long> timedTiers = new HashSet<>();
        JsonObject timed = objectOrNull(recharge, "timed");
        if(timed != null) {
            for(JsonElement element : array(timed, "tiers")) {
                if(!element.isJsonObject())
                    continue;
                JsonObject tier = element.getAsJsonObject();
                long id = longValue(tier.get("id"), Long.MIN_VALUE);
                if(id != Long.MIN_VALUE && bool(tier, "reached"))
                    timedTiers.add(id);
            }
        }
        Set<Long> festivals = new HashSet<>();
        for(JsonElement element : array(object(recharge, "festival"), "reached")) {
            if(!element.isJsonObject())
                continue;
            long id = longValue(element.getAsJsonObject().get("achievement_id"),
                    Long.MIN_VALUE);
            if(id != Long.MIN_VALUE) festivals.add(id);
        }
        Set<Long> passes = new HashSet<>();
        for(JsonElement element : array(recharge, "passes")) {
            if(!element.isJsonObject())
                continue;
            JsonObject pass = element.getAsJsonObject();
            long id = longValue(pass.get("reward_type"), Long.MIN_VALUE);
            if(id != Long.MIN_VALUE && bool(pass, "paid")) passes.add(id);
        }
        for(Map.Entry<String, JsonElement> entry : rcIds.entrySet()) {
            if(!entry.getValue().isJsonObject())
                continue;
            JsonObject mapping = entry.getValue().getAsJsonObject();
            String kind = string(mapping, "kind");
            long id = longValue(mapping.get("id"), Long.MIN_VALUE);
            if(kind == null || id == Long.MIN_VALUE)
                continue;
            boolean owned;
            if("package".equals(kind)) owned = packages.contains(id);
            else if("timed_tier".equals(kind)) owned = timedTiers.contains(id);
            else if("festival".equals(kind)) owned = festivals.contains(id);
            else if("pass".equals(kind)) owned = passes.contains(id);
            else owned = false;
            if(owned) hits.add(entry.getKey());
        }
        return hits;
    }

    private static Set<String> ownedItems(JsonObject raw) {
        Set<String> out = new HashSet<>();
        JsonObject items = objectOrNull(raw, "items");
        if(items == null)
            return out;
        for(String type : ITEM_TYPES) {
            JsonObject section = objectOrNull(items, type);
            if(section == null)
                continue;
            for(JsonElement element : array(section, "owned")) {
                if(!element.isJsonObject())
                    continue;
                long id = longValue(element.getAsJsonObject().get("id"), Long.MIN_VALUE);
                if(id != Long.MIN_VALUE) out.add(type + ":" + id);
            }
        }
        return out;
    }

    /** The web puts its deco type before the middle dot, in its own display names. */
    private static String decoItemType(String name) {
        int dot = name.indexOf('·');
        if(dot <= 0)
            return null;
        switch(name.substring(0, dot)) {
            case "动作": return "poses";
            case "相框": return "photo_frames";
            case "场景": return "scenes";
            case "萌拍": return "cute_shots";
            case "特效": return "effects";
            case "头像": return "avatars";
            case "头像框": return "avatar_frames";
            case "气泡": return "chat_bubbles";
            case "家具": return "furniture";
            default: return null;
        }
    }

    private static JsonObject setObject(boolean done, boolean tz, List<String> parts,
                                        List<String> dye, List<String> qh) {
        JsonObject out = new JsonObject();
        out.addProperty("done", done);
        out.addProperty("tz", tz);
        out.add("parts", strings(parts));
        out.add("dye", strings(dye));
        out.add("qh", strings(qh));
        return out;
    }

    private static JsonObject recordFor(Map<String, JsonObject> records, String gid) {
        JsonObject record = records.get(gid);
        if(record != null)
            return record;
        record = new JsonObject();
        record.addProperty("pulls", 0);
        record.add("sets", new JsonObject());
        record.add("deco", new JsonArray());
        record.add("decoDye", new JsonArray());
        record.add("decoQh", new JsonArray());
        record.addProperty("note", "");
        record.addProperty("ts", 0);
        records.put(gid, record);
        return record;
    }

    private static JsonObject objectToJson(Map<String, JsonObject> records) {
        JsonObject out = new JsonObject();
        for(Map.Entry<String, JsonObject> entry : records.entrySet())
            out.add(entry.getKey(), entry.getValue());
        return out;
    }

    private static List<String> pickSlots(JsonArray slots, List<String> names, List<String> webParts) {
        List<String> out = new ArrayList<>();
        for(JsonElement slotElement : slots) {
            long slot = longValue(slotElement, Long.MIN_VALUE);
            if(slot < 0 || slot >= names.size())
                continue;
            String name = names.get((int) slot);
            if(webParts.contains(name) && !out.contains(name))
                out.add(name);
        }
        return out;
    }

    private static boolean nameOwned(String name, JsonObject nameToIds, Map<Long, Rec> recs) {
        if(name == null)
            return false;
        JsonArray ids = arrayOrNull(nameToIds, name);
        if(ids == null)
            return false;
        for(JsonElement element : ids) {
            long id = longValue(element, Long.MIN_VALUE);
            if(id != Long.MIN_VALUE && recs.containsKey(id))
                return true;
        }
        return false;
    }

    private static boolean anyEvolution(List<Long> ids, Map<Long, Rec> recs, int level) {
        for(long id : ids) {
            Rec rec = recs.get(id);
            if(rec != null && rec.evolution != null && rec.evolution >= level)
                return true;
        }
        return false;
    }

    private static boolean containsString(JsonArray array, String value) {
        for(JsonElement element : array)
            if(element.isJsonPrimitive() && value.equals(element.getAsString()))
                return true;
        return false;
    }

    private static JsonArray strings(List<String> values) {
        JsonArray out = new JsonArray();
        for(String value : values) out.add(value);
        return out;
    }

    private static List<String> stringList(JsonArray array) {
        List<String> out = new ArrayList<>();
        for(JsonElement element : array)
            if(element != null && element.isJsonPrimitive())
                out.add(element.getAsString());
        return out;
    }

    private static List<Long> ownedOf(JsonArray ids, Set<Long> owned) {
        List<Long> out = new ArrayList<>();
        for(JsonElement element : ids) {
            long id = longValue(element, Long.MIN_VALUE);
            if(id != Long.MIN_VALUE && owned.contains(id))
                out.add(id);
        }
        return out;
    }

    private static int poolStatus(JsonObject p, Set<Long> owned,
                                  Map<Long, Rec> recs, boolean full) {
        if(!mainItemOwned(p, owned) || !statusMeta(p))
            return 0;
        List<JsonObject> ex = expandable(p);
        List<JsonObject> main = mainExpandable(p);
        boolean me = allEvolution(main, recs, 1);
        boolean mt = allEvolution(main, recs, 2);
        if(!full)
            return me ? 3 : 1;
        boolean ae = allEvolution(ex, recs, 1);
        boolean at = allEvolution(ex, recs, 2);
        boolean ac = allColors(ex, recs);
        if(at) return 7;
        if(ac && mt) return 6;
        if(ac) return 5;
        if(ae && mt) return 10;
        if(ae) return 4;
        if(mt) return 9;
        if(me) return 3;
        return 2;
    }

    private static boolean mainItemOwned(JsonObject p, Set<Long> owned) {
        if(!isVerified(string(p, "mapping_confidence")))
            return false;
        JsonArray ids = array(p, "main_fashion_ids");
        if(ids.size() == 0)
            return false;
        boolean allRequired = "all".equals(string(p, "main_requirement"));
        boolean any = false;
        for(JsonElement element : ids) {
            long id = longValue(element, Long.MIN_VALUE);
            boolean has = id != Long.MIN_VALUE && owned.contains(id);
            any |= has;
            if(allRequired && !has)
                return false;
        }
        return allRequired || any;
    }

    private static boolean isVerified(String value) {
        return value != null && VERIFIED.contains(value);
    }

    private static List<JsonObject> expandable(JsonObject p) {
        List<JsonObject> out = new ArrayList<>();
        for(JsonElement element : array(p, "status_fashions")) {
            if(!element.isJsonObject())
                continue;
            JsonObject item = element.getAsJsonObject();
            if(longValue(item.get("fashion_evolution_item_id"), 0) > 0
                    && longValue(item.get("color_plate_count"), 0) > 1)
                out.add(item);
        }
        return out;
    }

    private static List<JsonObject> mainExpandable(JsonObject p) {
        Set<Long> mainIds = new HashSet<>();
        for(JsonElement element : array(p, "main_fashion_ids"))
            mainIds.add(longValue(element, Long.MIN_VALUE));
        List<JsonObject> out = new ArrayList<>();
        for(JsonObject item : expandable(p)) {
            long id = longValue(item.get("fashion_id"), Long.MIN_VALUE);
            if(mainIds.contains(id))
                out.add(item);
        }
        return out;
    }

    private static boolean singleMeta(JsonObject p) {
        if(!bool(p, "single_fashion_status"))
            return false;
        JsonArray main = array(p, "main_fashion_ids");
        JsonArray st = array(p, "status_fashions");
        if(main.size() != 1 || st.size() != 1 || !st.get(0).isJsonObject())
            return false;
        long mainId = longValue(main.get(0), Long.MIN_VALUE);
        long statusId = longValue(st.get(0).getAsJsonObject().get("fashion_id"), Long.MIN_VALUE);
        return mainId > 0 && mainId == statusId;
    }

    private static boolean statusMeta(JsonObject p) {
        if(singleMeta(p))
            return true;
        Set<Long> st = new HashSet<>();
        for(JsonElement element : array(p, "status_fashions")) {
            if(element.isJsonObject())
                st.add(longValue(element.getAsJsonObject().get("fashion_id"), Long.MIN_VALUE));
        }
        if("verified".equals(string(p, "suite_mapping_confidence"))) {
            Set<Long> suite = idSet(array(p, "suite_fashion_ids"));
            return !suite.isEmpty() && suite.equals(st);
        }
        if("verified_complete".equals(string(p, "piece_mapping_confidence"))) {
            Set<Long> pieces = idSet(array(p, "piece_fashion_ids"));
            return !pieces.isEmpty() && pieces.equals(st);
        }
        return false;
    }

    private static Set<Long> idSet(JsonArray array) {
        Set<Long> out = new HashSet<>();
        for(JsonElement element : array) {
            long id = longValue(element, Long.MIN_VALUE);
            if(id != Long.MIN_VALUE) out.add(id);
        }
        return out;
    }

    private static boolean allEvolution(List<JsonObject> items, Map<Long, Rec> recs, int level) {
        if(items.isEmpty())
            return false;
        for(JsonObject item : items) {
            Rec rec = recs.get(longValue(item.get("fashion_id"), Long.MIN_VALUE));
            if(rec == null || rec.evolution == null || rec.evolution < level)
                return false;
        }
        return true;
    }

    private static boolean allColors(List<JsonObject> items, Map<Long, Rec> recs) {
        if(items.isEmpty())
            return false;
        for(JsonObject item : items) {
            Rec rec = recs.get(longValue(item.get("fashion_id"), Long.MIN_VALUE));
            long expected = longValue(item.get("color_plate_count"), 0);
            if(rec == null || expected <= 1 || rec.plates == null
                    || rec.plates != expected || rec.mask == null || rec.mask < 0
                    || Long.bitCount(rec.mask) != expected)
                return false;
        }
        return true;
    }

    private static String utcStamp(long millis) {
        SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(new Date(millis)) + ".000Z";
    }

    private static final class Rec {
        final Integer plates;
        final Long mask;
        final Integer evolution;

        Rec(JsonObject item) {
            this.plates = integerOrNull(item.get("unlocked_plate_count"));
            this.mask = longOrNull(item.get("unlocked_plate_mask"));
            this.evolution = integerOrNull(item.get("evolution"));
        }
    }

    private static Integer integerOrNull(JsonElement element) {
        if(element == null || !element.isJsonPrimitive())
            return null;
        try { return element.getAsInt(); } catch(RuntimeException e) { return null; }
    }

    private static Long longOrNull(JsonElement element) {
        if(element == null || !element.isJsonPrimitive())
            return null;
        try { return element.getAsLong(); } catch(RuntimeException e) { return null; }
    }

    private static boolean hasNumber(JsonObject object, String key) {
        JsonElement value = object.get(key);
        return value != null && value.isJsonPrimitive()
                && value.getAsJsonPrimitive().isNumber();
    }

    private static long longValue(JsonElement element, long fallback) {
        if(element == null || !element.isJsonPrimitive())
            return fallback;
        try { return element.getAsLong(); } catch(RuntimeException error) { return fallback; }
    }

    private static String string(JsonObject object, String key) {
        JsonElement value = object == null ? null : object.get(key);
        return value != null && value.isJsonPrimitive() ? value.getAsString() : null;
    }

    private static boolean bool(JsonObject object, String key) {
        return boolDefault(object, key, false);
    }

    private static boolean boolDefault(JsonObject object, String key, boolean fallback) {
        JsonElement value = object == null ? null : object.get(key);
        if(value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isBoolean())
            return fallback;
        return value.getAsBoolean();
    }

    private static JsonObject object(JsonObject parent, String key) {
        JsonElement value = parent == null ? null : parent.get(key);
        return value != null && value.isJsonObject() ? value.getAsJsonObject() : new JsonObject();
    }

    private static JsonObject objectOrNull(JsonObject parent, String key) {
        if(parent == null || key == null)
            return null;
        JsonElement value = parent.get(key);
        return value != null && value.isJsonObject() ? value.getAsJsonObject() : null;
    }

    private static JsonArray array(JsonObject parent, String key) {
        JsonElement value = parent == null ? null : parent.get(key);
        return value != null && value.isJsonArray() ? value.getAsJsonArray() : new JsonArray();
    }

    private static JsonArray arrayOrNull(JsonObject parent, String key) {
        if(parent == null || key == null)
            return null;
        JsonElement value = parent.get(key);
        return value != null && value.isJsonArray() ? value.getAsJsonArray() : null;
    }
}