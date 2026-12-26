/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.export;

import com.emanuelef.remote_capture.yka.business.YkaAccountFacts;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.util.Calendar;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Turns the item and recharge facts of a report into the sections {@code items} and
 * {@code recharge} of the raw document, with the names of the bundled game tables. An
 * entry that the tables do not know keeps its ID and has no name.
 */
final class YkaAccountExport {
    static final String TABLES_ASSET = "yka/YKAGameItems.json";
    /** Item types whose ownership is one shared map of photo locks. */
    static final String[] PHOTO_TYPES = {
            "poses", "photo_frames", "scenes", "cute_shots", "effects" };
    /** Every item type, in the order of the document. */
    static final String[] ITEM_TYPES = {
            "poses", "photo_frames", "scenes", "cute_shots", "effects",
            YkaAccountFacts.AVATARS, YkaAccountFacts.AVATAR_FRAMES,
            YkaAccountFacts.CHAT_BUBBLES, YkaAccountFacts.FURNITURE };
    private static final int TIMED_RECHARGE_REWARD = 613;
    private static final Pattern PERIOD = Pattern.compile(
            "(\\d{1,2})[/.](\\d{1,2})[~-](\\d{1,2})[/.](\\d{1,2})");

    private final JsonObject mItems;
    private final JsonObject mRecharge;
    private final JsonElement mResource;

    YkaAccountExport(String tablesJson) {
        JsonObject tables = JsonParser.parseString(tablesJson).getAsJsonObject();
        mItems = tables.getAsJsonObject("items");
        mRecharge = tables.getAsJsonObject("recharge");
        mResource = tables.get("game_resource");
    }

    /** Returns null for a report that was saved before the items were read. */
    JsonObject items(JsonObject report) {
        JsonObject facts = object(report, YkaAccountFacts.ITEMS);
        if(facts == null)
            return null;
        JsonObject out = new JsonObject();
        out.add("names_from_game_resource", mResource);
        long now = capturedAt(report);
        if(now > 0) out.addProperty("captured_at", now);

        JsonObject locks = facts.getAsJsonObject(YkaAccountFacts.PHOTO_LOCKS);
        Map<Long, JsonArray> owned = new LinkedHashMap<>();
        for(JsonElement entry : entries(locks))
            if(at(entry, 1) > 0) owned.put(at(entry, 0), entry.getAsJsonArray());
        for(String type : PHOTO_TYPES) {
            JsonArray list = new JsonArray();
            for(JsonElement known : mItems.getAsJsonArray(type)) {
                JsonArray lock = owned.get(at(known, 0));
                if(lock == null) continue;
                JsonObject item = item(at(known, 0), known.getAsJsonArray().get(1));
                if(at(lock, 2) > 0) item.addProperty("unlocked_at", at(lock, 2));
                list.add(item);
            }
            out.add(type, section(locks, list));
        }

        JsonObject avatars = facts.getAsJsonObject(YkaAccountFacts.AVATARS);
        out.add(YkaAccountFacts.AVATARS, section(avatars,
                dated(YkaAccountFacts.AVATARS, avatars, -1)));
        for(String type : new String[] {
                YkaAccountFacts.AVATAR_FRAMES, YkaAccountFacts.CHAT_BUBBLES })
            out.add(type, section(facts.getAsJsonObject(type),
                    dated(type, facts.getAsJsonObject(type), now)));

        JsonObject furniture = facts.getAsJsonObject(YkaAccountFacts.FURNITURE);
        Map<Long, JsonElement> names = names(YkaAccountFacts.FURNITURE);
        JsonArray stock = new JsonArray();
        // The game sends the buildings of the home in the same list. The table does not have
        // them, so they are kept apart, together with furniture that is newer than the table.
        JsonArray unlisted = new JsonArray();
        for(JsonElement entry : entries(furniture)) {
            if(at(entry, 1) <= 0) continue;
            JsonElement name = names.get(at(entry, 0));
            JsonObject item = item(at(entry, 0), name);
            item.addProperty("count", at(entry, 1));
            item.addProperty("placed", at(entry, 2));
            (name == null ? unlisted : stock).add(item);
        }
        JsonObject home = section(furniture, stock);
        if(!unlisted.isEmpty()) home.add("unlisted", unlisted);
        out.add(YkaAccountFacts.FURNITURE, home);
        return out;
    }

    /** Items with an end time. One that had ended at the time of the capture is left out. */
    private JsonArray dated(String type, JsonObject facts, long now) {
        Map<Long, JsonElement> names = names(type);
        JsonArray out = new JsonArray();
        for(JsonElement entry : entries(facts)) {
            JsonObject item = item(at(entry, 0), names.get(at(entry, 0)));
            // The time of an avatar is not an end time, and the game does not test it.
            long end = now < 0 ? 0 : at(entry, 1);
            if(end > 0) {
                if(now > 0 && end < now) continue;
                item.addProperty("expires_at", end);
            }
            out.add(item);
        }
        return out;
    }

    /**
     * Returns null for a report without recharge facts. Only what the game counts is in
     * here: there is no list of single payments, no amount and no date of a purchase.
     */
    JsonObject recharge(JsonObject report) {
        JsonObject facts = object(report, YkaAccountFacts.RECHARGE);
        if(facts == null)
            return null;
        long now = capturedAt(report);
        JsonObject out = new JsonObject();
        out.add("names_from_game_resource", mResource);
        if(now > 0) out.addProperty("captured_at", now);
        JsonObject activityFacts = facts.getAsJsonObject(YkaAccountFacts.ACTIVITIES);
        Set<Long> open = new HashSet<>();
        if(complete(activityFacts))
            for(JsonElement entry : entries(activityFacts)) open.add(at(entry, 0));
        Map<Long, JsonArray> rewards = new HashMap<>();
        for(JsonElement entry : entries(facts.getAsJsonObject(YkaAccountFacts.REWARDS)))
            rewards.put(at(entry, 0), entry.getAsJsonArray());

        out.add("packages", packages(facts.getAsJsonObject(YkaAccountFacts.LIMITS), now));
        out.add("timed", timed(rewards.get((long)TIMED_RECHARGE_REWARD), open));
        out.add("festival", festival(facts.getAsJsonObject(YkaAccountFacts.ACHIEVEMENTS)));
        out.add("month_cards", monthCards(rewards));
        out.add("passes", passes(rewards, open, now));
        JsonArray first = rewards.get(at(mRecharge.getAsJsonArray("first_recharge").get(0), 0));
        if(first == null) out.add("first_recharge", JsonNull.INSTANCE);
        else out.addProperty("first_recharge",
                at(first, 1) != 0 || at(first, 3) > 0);
        JsonObject vip = object(facts, YkaAccountFacts.VIP);
        out.add("vip", vip == null ? JsonNull.INSTANCE : vip.deepCopy());
        return out;
    }

    /** Paid packages with a purchase count. A count that the game has reset is left out. */
    private JsonObject packages(JsonObject limits, long now) {
        Map<Long, JsonArray> counts = new HashMap<>();
        for(JsonElement entry : entries(limits)) counts.put(at(entry, 0), entry.getAsJsonArray());
        JsonArray list = new JsonArray();
        for(JsonElement element : mRecharge.getAsJsonArray("packages")) {
            JsonArray known = element.getAsJsonArray();
            JsonArray count = counts.get(at(known, 0));
            if(count == null || at(count, 2) <= 0) continue;
            long refresh = at(count, 1);
            if(now > 0 && refresh > 0 && refresh < now) continue;
            JsonObject row = new JsonObject();
            row.add("limit_id", known.get(0));
            row.add("gift_id", known.get(1));
            row.add("kind", known.get(2));
            row.add("name", known.get(3));
            row.add("activity_ids", known.get(4).deepCopy());
            row.addProperty("count", at(count, 2));
            if(refresh > 0) row.addProperty("count_resets_at", refresh);
            list.add(row);
        }
        JsonObject out = new JsonObject();
        out.addProperty("complete", complete(limits));
        out.add("bought", list);
        return out;
    }

    /**
     * The cumulative recharge event that is running. One reward type serves every such
     * event, so the points belong to an event only when exactly one of them is open.
     */
    private JsonElement timed(JsonArray reward, Set<Long> open) {
        JsonArray event = null;
        for(JsonElement known : mRecharge.getAsJsonArray("timed")) {
            if(!open.contains(at(known, 0))) continue;
            if(event != null) return JsonNull.INSTANCE;
            event = known.getAsJsonArray();
        }
        if(event == null || reward == null)
            return JsonNull.INSTANCE;
        long points = at(reward, 3);
        JsonObject out = new JsonObject();
        out.add("activity_id", event.get(0));
        out.add("name", event.get(1));
        out.add("period", event.get(2));
        out.addProperty("points", points);
        JsonArray tiers = new JsonArray();
        for(JsonElement known : event.get(3).getAsJsonArray()) {
            JsonObject tier = new JsonObject();
            tier.addProperty("tier", at(known, 0));
            tier.addProperty("id", at(known, 1));
            tier.addProperty("points_needed", at(known, 2));
            tier.addProperty("reached", points >= at(known, 2));
            tiers.add(tier);
        }
        out.add("tiers", tiers);
        return out;
    }

    private JsonObject festival(JsonObject achievements) {
        Map<Long, Long> completed = new HashMap<>();
        for(JsonElement entry : entries(achievements)) completed.put(at(entry, 0), at(entry, 1));
        JsonArray list = new JsonArray();
        for(JsonElement element : mRecharge.getAsJsonArray("festival")) {
            JsonArray known = element.getAsJsonArray();
            if(!completed.containsKey(at(known, 0))) continue;
            JsonObject row = new JsonObject();
            row.add("achievement_id", known.get(0));
            row.add("activity_id", known.get(1));
            row.add("name", known.get(2));
            row.add("period", known.get(3));
            list.add(row);
        }
        JsonObject out = new JsonObject();
        out.addProperty("complete", complete(achievements));
        out.add("reached", list);
        return out;
    }

    private JsonArray monthCards(Map<Long, JsonArray> rewards) {
        JsonArray out = new JsonArray();
        for(JsonElement known : mRecharge.getAsJsonArray("month_cards")) {
            JsonArray reward = rewards.get(at(known, 0));
            if(reward == null) continue;
            JsonObject row = new JsonObject();
            row.addProperty("reward_type", at(known, 0));
            row.add("name", known.getAsJsonArray().get(1));
            // Both are 0 for a card that was never bought.
            row.addProperty("starts_at", at(reward, 2));
            row.addProperty("ends_at", at(reward, 3));
            out.add(row);
        }
        return out;
    }

    /**
     * Passes that were open at the time of the capture. The same reward types come back
     * every season, so a season is named only when its activity or its dates match.
     */
    private JsonArray passes(Map<Long, JsonArray> rewards, Set<Long> open, long now) {
        JsonArray out = new JsonArray();
        for(JsonElement element : mRecharge.getAsJsonArray("passes")) {
            JsonArray known = element.getAsJsonArray();
            JsonArray reward = rewards.get(at(known, 0));
            if(reward == null) continue;
            JsonArray activities = known.get(4).getAsJsonArray();
            boolean signIn = "通行证".equals(known.get(2).getAsString());
            if(signIn) {
                boolean running = false;
                for(JsonElement activity : activities) running |= open.contains(activity.getAsLong());
                if(!running) continue;
            } else if(!inPeriod(known.get(5).getAsString(), now)) {
                continue;
            }
            long high = at(reward, 2);
            // A sign-in pass keeps the free days at the purchase, or a large number without
            // one. The others have 0 or 1, or the activity that the paid track belongs to.
            JsonElement paid = signIn
                    ? bool((at(reward, 3) & 0x7fffffffL) <= 100)
                    : high == 0 ? bool(false) : high == 1 || open.contains(high)
                    ? bool(true) : JsonNull.INSTANCE;
            JsonObject row = new JsonObject();
            row.addProperty("reward_type", at(known, 0));
            row.add("kind", known.get(2));
            row.add("name", known.get(3));
            row.add("activity_ids", activities.deepCopy());
            row.add("period", known.get(5));
            row.add("paid", paid);
            out.add(row);
        }
        return out;
    }

    /** Whether a time is inside a period like {@code 11/24~01/04}, which has no year. */
    static boolean inPeriod(String period, long epochSeconds) {
        Matcher dates = PERIOD.matcher(period);
        if(epochSeconds <= 0 || !dates.matches())
            return false;
        Calendar day = Calendar.getInstance(TimeZone.getTimeZone("Asia/Shanghai"), Locale.US);
        day.setTimeInMillis(epochSeconds * 1000);
        int today = (day.get(Calendar.MONTH) + 1) * 100 + day.get(Calendar.DAY_OF_MONTH);
        int first = Integer.parseInt(dates.group(1)) * 100 + Integer.parseInt(dates.group(2));
        int last = Integer.parseInt(dates.group(3)) * 100 + Integer.parseInt(dates.group(4));
        return first <= last ? today >= first && today <= last
                : today >= first || today <= last;
    }

    private Map<Long, JsonElement> names(String type) {
        Map<Long, JsonElement> out = new HashMap<>();
        for(JsonElement known : mItems.getAsJsonArray(type))
            out.put(at(known, 0), known.getAsJsonArray().get(1));
        return out;
    }

    private static JsonElement bool(boolean value) {
        return new com.google.gson.JsonPrimitive(value);
    }

    private static JsonObject item(long id, JsonElement name) {
        JsonObject out = new JsonObject();
        out.addProperty("id", id);
        if(name != null) out.add("name", name);
        return out;
    }

    private static JsonObject section(JsonObject facts, JsonArray owned) {
        JsonObject out = new JsonObject();
        out.addProperty("complete", complete(facts));
        out.add("owned", owned);
        return out;
    }

    private static boolean complete(JsonObject facts) {
        return facts != null && facts.has("complete") && facts.get("complete").getAsBoolean();
    }

    private static long capturedAt(JsonObject report) {
        JsonObject capture = object(report, "capture");
        JsonElement value = capture == null ? null : capture.get("last_packet_epoch_s");
        return value == null || !value.isJsonPrimitive() ? 0 : value.getAsLong();
    }

    private static JsonArray entries(JsonObject facts) {
        JsonElement value = facts == null ? null : facts.get("entries");
        return value != null && value.isJsonArray() ? value.getAsJsonArray() : new JsonArray();
    }

    private static long at(JsonElement row, int index) {
        return row.getAsJsonArray().get(index).getAsLong();
    }

    private static JsonObject object(JsonObject parent, String name) {
        JsonElement value = parent == null ? null : parent.get(name);
        return value != null && value.isJsonObject() ? value.getAsJsonObject() : null;
    }
}
