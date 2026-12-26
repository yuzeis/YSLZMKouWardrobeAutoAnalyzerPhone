/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.business;

import com.emanuelef.remote_capture.yka.protocol.YkaProtocol;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CancellationException;

/**
 * Reads the items other than clothes and the recharge state of one game connection. The
 * layouts are measured on the CN client only (tools/game_tables/TOOL.md). Nothing here
 * decides whether an import code can be exported, and a message that does not have the
 * measured layout makes its section incomplete instead of changing it.
 */
public final class YkaAccountFacts {
    public static final String ITEMS = "items";
    public static final String RECHARGE = "recharge";
    public static final String PHOTO_LOCKS = "photo_locks";
    public static final String AVATARS = "avatars";
    public static final String AVATAR_FRAMES = "avatar_frames";
    public static final String CHAT_BUBBLES = "chat_bubbles";
    public static final String FURNITURE = "furniture";
    public static final String LIMITS = "limits";
    public static final String REWARDS = "rewards";
    public static final String ACHIEVEMENTS = "achievements";
    public static final String VIP = "vip";
    public static final String ACTIVITIES = "activities";

    // Server commands inside the business wrapper. 148 to 342 are fixed-width records, the
    // others protobuf. 5517 is a frame of its own.
    static final int SIMPLE_ACHIEVEMENT_DATA = 148, ACHIEVEMENT_COMPLETE = 151,
            COMMON_USE_LIMIT_DATA = 341, COMMON_USE_LIMIT_CHANGE = 342,
            AUTO_REWARD_LIST = 512, VIP_INFO = 513, HOMETOWN_OP_RES = 521,
            SELF_DEFINITE_INFO = 544, PLAYER_CHATBOX = 648, CAMPAIGN_INFO = 5517;
    private static final int HOME_DATA = 9, HOME_QUERY = 18;
    /** Home operations that change the stock without saying what is left. */
    private static final Set<Long> HOME_STOCK_CHANGES = Set.of(
            1L, 2L, 6L, 7L, 11L, 15L, 16L, 17L, 22L, 25L);
    /** Photo operations that carry the new count of one lock. */
    private static final Set<Long> PHOTO_COUNT_CHANGES = Set.of(2L, 3L, 4L, 5L, 8L);

    private final TreeMap<Long, long[]> mLocks = new TreeMap<>();
    private final TreeMap<Long, Long> mAvatars = new TreeMap<>();
    private final TreeMap<Long, Long> mFrames = new TreeMap<>();
    private final TreeMap<Long, Long> mBubbles = new TreeMap<>();
    private final TreeMap<Long, long[]> mFurniture = new TreeMap<>();
    private final TreeMap<Long, long[]> mLimits = new TreeMap<>();
    private final TreeMap<Long, long[]> mRewards = new TreeMap<>();
    private final TreeMap<Long, Long> mAchievements = new TreeMap<>();
    private final TreeMap<Long, long[]> mActivities = new TreeMap<>();
    private final Section mLockState = new Section(), mProfileState = new Section(),
            mBubbleState = new Section(), mHomeState = new Section(),
            mLimitState = new Section(), mRewardState = new Section(),
            mAchievementState = new Section(), mActivityState = new Section();
    private Long mRole;
    private Long mVipLevel;
    private Long mVipExperience;

    /** Whether a full list has been read, and nothing afterwards made it unreliable. */
    private static final class Section {
        boolean seen;
        boolean bad;

        void full() { seen = true; bad = false; }
        boolean complete() { return seen && !bad; }
    }

    private YkaAccountFacts() { }

    /**
     * Adds the sections {@code items} and {@code recharge} to the report.
     *
     * @param resolved server frames under their semantic command IDs, for 637 and 740
     * @param server   all server frames of the same connection
     * @param wrappers frame types that wrap a business command
     */
    public static void addTo(JsonObject report, List<YkaProtocol.CompactFrame> resolved,
                             List<YkaProtocol.CompactFrame> server, Collection<Long> wrappers) {
        YkaAccountFacts facts = new YkaAccountFacts();
        for(YkaProtocol.CompactFrame frame : resolved) {
            checkCancelled();
            if(frame.getTypeId() == YkaBusiness.PHOTO_INFO)
                facts.read(facts.mProfileState, () -> facts.profile(frame.getPayload()));
            else if(frame.getTypeId() == YkaBusiness.PHOTO_OPERATE_RE)
                facts.read(facts.mLockState, () -> facts.photo(frame.getPayload()));
        }
        for(YkaProtocol.CompactFrame frame : server) {
            checkCancelled();
            if(frame.getTypeId() == CAMPAIGN_INFO) {
                facts.read(facts.mActivityState, () -> facts.activities(frame.getPayload()));
                continue;
            }
            if(!wrappers.contains(frame.getTypeId()))
                continue;
            YkaContentResolver.Candidate wrapped = YkaContentResolver.unwrap(frame);
            if(wrapped != null)
                facts.command((int)wrapped.commandId, wrapped.payload);
        }
        report.add(ITEMS, facts.items());
        report.add(RECHARGE, facts.recharge());
    }

    private void command(int command, byte[] body) {
        switch(command) {
            case SELF_DEFINITE_INFO:
                read(null, () -> mRole = number(message(body, command), 2, null)); break;
            case PLAYER_CHATBOX: read(mBubbleState, () -> bubbles(body)); break;
            case HOMETOWN_OP_RES: read(mHomeState, () -> home(body)); break;
            case COMMON_USE_LIMIT_DATA: read(mLimitState, () -> limits(body)); break;
            case COMMON_USE_LIMIT_CHANGE: read(mLimitState, () -> limitChange(body)); break;
            case AUTO_REWARD_LIST: read(mRewardState, () -> rewards(body)); break;
            case SIMPLE_ACHIEVEMENT_DATA:
                read(mAchievementState, () -> achievements(body)); break;
            case ACHIEVEMENT_COMPLETE:
                read(mAchievementState, () -> achievement(body)); break;
            case VIP_INFO:
                read(null, () -> {
                    YkaProtocol.ProtobufParseResult vip = message(body, command);
                    mVipLevel = number(vip, 2, mVipLevel);
                    mVipExperience = number(vip, 10, mVipExperience);
                }); break;
            default: break;
        }
    }

    private static void read(Section section, Runnable reader) {
        try {
            reader.run();
        } catch(CancellationException cancelled) {
            throw cancelled;
        } catch(RuntimeException malformed) {
            if(section != null) section.bad = true;
        }
    }

    /** 740: the login list has (lock, count, unlock time), later messages one new count. */
    private void photo(byte[] body) {
        YkaProtocol.ProtobufParseResult message = message(body, null);
        if(number(message, 3, 0L) > 0)
            return;
        Long operation = number(message, 2, null);
        if(operation == null)
            throw new IllegalArgumentException("photo operation is missing");
        if(operation == 1) {
            List<Long> values = numbers(message, 6);
            if(values.size() % 3 != 0)
                throw new IllegalArgumentException("photo lock list is cut off");
            for(int index = 0; index < values.size(); index += 3)
                mLocks.put(positive(values.get(index)),
                        new long[] { values.get(index + 1), values.get(index + 2) });
            mLockState.seen = true;
        } else if(PHOTO_COUNT_CHANGES.contains(operation)) {
            long lock = positive(number(message, 4, null));
            long[] previous = mLocks.get(lock);
            mLocks.put(lock, new long[] { number(message, 5, 0L),
                    previous == null ? 0 : previous[1] });
        }
    }

    /** 637: avatars and avatar frames; field 4 marks a list with changes only. */
    private void profile(byte[] body) {
        YkaProtocol.ProtobufParseResult message = message(body, null);
        // An error response has a code in field 3 where the avatar frames would be.
        if(number(message, 3, 0L) != 0)
            return;
        TreeMap<Long, Long> avatars = datedIds(message, 2);
        TreeMap<Long, Long> frames = datedIds(message, 3);
        if(number(message, 4, 0L) == 0) {
            mAvatars.clear();
            mFrames.clear();
            mProfileState.full();
        }
        mAvatars.putAll(avatars);
        mFrames.putAll(frames);
    }

    private TreeMap<Long, Long> datedIds(YkaProtocol.ProtobufParseResult message, int field) {
        TreeMap<Long, Long> out = new TreeMap<>();
        for(byte[] row : YkaProtocol.protobufBytes(message, field)) {
            YkaProtocol.ProtobufParseResult entry = protobuf(row);
            out.put(positive(number(entry, 1, null)), number(entry, 2, 0L));
        }
        return out;
    }

    /** 648: every message is the whole list. Only type 0 is a bubble. */
    private void bubbles(byte[] body) {
        TreeMap<Long, Long> out = new TreeMap<>();
        for(byte[] row : YkaProtocol.protobufBytes(message(body, PLAYER_CHATBOX), 2)) {
            YkaProtocol.ProtobufParseResult entry = protobuf(row);
            Long index = number(entry, 2, null);
            if(index == null || index < 0)
                throw new IllegalArgumentException("chat decoration has no index");
            if(number(entry, 1, 0L) == 0)
                out.put(index, number(entry, 3, 0L));
        }
        out.put(0L, 0L);
        mBubbles.clear();
        mBubbles.putAll(out);
        mBubbleState.full();
    }

    /** 521: the stock of the account's own home. A visit to another home says nothing. */
    private void home(byte[] body) {
        YkaProtocol.ProtobufParseResult message = message(body, HOMETOWN_OP_RES);
        if(number(message, 3, 0L) != 0)
            return;
        long operation = number(message, 2, 0L);
        if(operation == HOME_DATA) {
            List<byte[]> homes = YkaProtocol.protobufBytes(message, 13);
            if(homes.size() != 1 || mRole == null)
                return;
            YkaProtocol.ProtobufParseResult home = protobuf(homes.get(0));
            if(!mRole.equals(number(home, 1, null)))
                return;
            TreeMap<Long, long[]> stock = stock(home, 2);
            mFurniture.clear();
            mFurniture.putAll(stock);
            mHomeState.full();
        } else if(operation == HOME_QUERY) {
            for(byte[] query : YkaProtocol.protobufBytes(message, 21)) {
                YkaProtocol.ProtobufParseResult own = protobuf(query);
                if(number(own, 2, 0L) != 0)
                    mFurniture.putAll(stock(own, 1));
            }
        } else if(HOME_STOCK_CHANGES.contains(operation)) {
            mHomeState.bad = true;
        }
    }

    private TreeMap<Long, long[]> stock(YkaProtocol.ProtobufParseResult message, int field) {
        TreeMap<Long, long[]> out = new TreeMap<>();
        for(byte[] row : YkaProtocol.protobufBytes(message, field)) {
            YkaProtocol.ProtobufParseResult entry = protobuf(row);
            long placed = number(entry, 3, 0L);
            // The client counts what stands in the home when the total is left out.
            out.put(positive(number(entry, 1, null)),
                    new long[] { number(entry, 2, placed), placed });
        }
        return out;
    }

    /** 512: a list of changed reward states. No message says that all of them were sent. */
    private void rewards(byte[] body) {
        for(byte[] row : YkaProtocol.protobufBytes(message(body, AUTO_REWARD_LIST), 2)) {
            YkaProtocol.ProtobufParseResult entry = protobuf(row);
            Long type = number(entry, 1, null);
            List<BigInteger> data = YkaProtocol.protobufVarints(entry, 3);
            if(type == null || data.size() > 1)
                throw new IllegalArgumentException("reward entry is incomplete");
            long value = data.isEmpty() ? 0 : data.get(0).longValue();
            mRewards.put(type, new long[] { number(entry, 2, 0L),
                    value >>> 32, value & 0xffffffffL });
        }
        mRewardState.seen = true;
    }

    /** 341: the whole map of limited purchases, one row per limit with a count. */
    private void limits(byte[] body) {
        ByteBuffer input = littleEndian(body);
        int rows = input.getShort();
        if(rows < 0)
            throw new IllegalArgumentException("negative limit list length");
        TreeMap<Long, long[]> out = new TreeMap<>();
        for(int index = 0; index < rows; index++)
            out.put((long)input.getInt(), new long[] { input.getInt(), input.getInt() });
        requireEnd(input);
        mLimits.clear();
        mLimits.putAll(out);
        mLimitState.full();
    }

    private void limitChange(byte[] body) {
        ByteBuffer input = littleEndian(body);
        long id = input.getInt();
        long[] value = { input.getInt() & 0xffffffffL, input.getInt() };
        requireEnd(input);
        mLimits.put(id, value);
    }

    /** 148: completed achievements, then two lists of IDs that are still in progress. */
    private void achievements(byte[] body) {
        ByteBuffer input = littleEndian(body);
        TreeMap<Long, Long> out = new TreeMap<>();
        for(int left = input.getShort() & 0xffff; left > 0; left--) {
            out.put((long)input.getInt(), (long)input.getInt());
            input.getInt();
        }
        for(int list = 0; list < 2; list++)
            for(int left = input.getShort() & 0xffff; left > 0; left--) input.getInt();
        requireEnd(input);
        mAchievements.putAll(out);
        mAchievementState.seen = true;
    }

    private void achievement(byte[] body) {
        ByteBuffer input = littleEndian(body);
        long id = input.getInt();
        long time = input.getInt();
        input.getInt();
        requireEnd(input);
        mAchievements.put(id, time);
    }

    /** 5517: mode 0 is the whole list of activities, mode 1 has changes. */
    private void activities(byte[] body) {
        ByteBuffer input = ByteBuffer.wrap(body);
        int mode = input.get();
        YkaProtocol.CompactUIntRead rows = YkaProtocol.readCompactUInt(body, 1);
        input.position(rows.getNextOffset());
        if((mode != 0 && mode != 1) || rows.getValue() * 17 + 4 != input.remaining())
            throw new IllegalArgumentException("activity list has an unknown layout");
        TreeMap<Long, long[]> out = new TreeMap<>();
        for(long left = rows.getValue(); left > 0; left--) {
            int state = input.get();
            long id = input.getInt();
            out.put(id, new long[] { state, input.getInt(), input.getInt() });
            input.getInt();
        }
        if(mode == 0) {
            mActivities.clear();
            mActivityState.full();
        }
        for(Map.Entry<Long, long[]> entry : out.entrySet()) {
            if(entry.getValue()[0] == 0)
                mActivities.put(entry.getKey(), new long[] {
                        entry.getValue()[1], entry.getValue()[2] });
            else
                mActivities.remove(entry.getKey());
        }
    }

    private JsonObject items() {
        JsonObject out = new JsonObject();
        out.add(PHOTO_LOCKS, section(mLockState, rows(mLocks)));
        out.add(AVATARS, section(mProfileState, pairs(mAvatars)));
        out.add(AVATAR_FRAMES, section(mProfileState, pairs(mFrames)));
        out.add(CHAT_BUBBLES, section(mBubbleState, pairs(mBubbles)));
        out.add(FURNITURE, section(mHomeState, rows(mFurniture)));
        return out;
    }

    private JsonObject recharge() {
        JsonObject out = new JsonObject();
        out.add(LIMITS, section(mLimitState, rows(mLimits)));
        out.add(REWARDS, section(mRewardState, rows(mRewards)));
        out.add(ACHIEVEMENTS, section(mAchievementState, pairs(mAchievements)));
        out.add(ACTIVITIES, section(mActivityState, rows(mActivities)));
        if(mVipLevel != null) {
            JsonObject vip = new JsonObject();
            vip.addProperty("level", mVipLevel);
            if(mVipExperience != null) vip.addProperty("experience", mVipExperience);
            out.add(VIP, vip);
        }
        return out;
    }

    private static JsonObject section(Section state, JsonArray entries) {
        JsonObject out = new JsonObject();
        out.addProperty("complete", state.complete());
        out.add("entries", entries);
        return out;
    }

    private static JsonArray rows(Map<Long, long[]> values) {
        JsonArray out = new JsonArray();
        for(Map.Entry<Long, long[]> entry : values.entrySet()) {
            JsonArray row = new JsonArray();
            row.add(entry.getKey());
            for(long value : entry.getValue()) row.add(value);
            out.add(row);
        }
        return out;
    }

    private static JsonArray pairs(Map<Long, Long> values) {
        JsonArray out = new JsonArray();
        for(Map.Entry<Long, Long> entry : values.entrySet()) {
            JsonArray row = new JsonArray();
            row.add(entry.getKey());
            row.add(entry.getValue());
            out.add(row);
        }
        return out;
    }

    /**
     * The report as it may leave the app for a diagnosis. Purchases do not help there, so
     * they are not listed; only the raw data export has them, and only on request.
     */
    public static JsonObject withoutRecharge(JsonObject report) {
        JsonObject out = new JsonObject();
        for(Map.Entry<String, JsonElement> entry : report.entrySet())
            if(!RECHARGE.equals(entry.getKey())) out.add(entry.getKey(), entry.getValue());
        return out;
    }

    /** Whether the report holds the furniture of the account's own home. */
    public static boolean hasFurniture(JsonObject report) {
        JsonElement items = report == null ? null : report.get(ITEMS);
        JsonElement furniture = items == null || !items.isJsonObject()
                ? null : items.getAsJsonObject().get(FURNITURE);
        return furniture != null && furniture.isJsonObject()
                && furniture.getAsJsonObject().get("complete").getAsBoolean();
    }

    private YkaProtocol.ProtobufParseResult message(byte[] body, Integer command) {
        YkaProtocol.ProtobufParseResult parsed = protobuf(body);
        // An empty body parses, but it does not prove an empty list.
        if(parsed.getFields().isEmpty())
            throw new IllegalArgumentException("message is empty");
        // Field 1 repeats the command when it is present.
        if(command != null && number(parsed, 1, (long)command) != (long)command)
            throw new IllegalArgumentException("message names another command");
        return parsed;
    }

    private YkaProtocol.ProtobufParseResult protobuf(byte[] data) {
        // Hundreds of small rows would push the wardrobe out of the shared parse cache.
        YkaProtocol.ProtobufParseResult parsed = YkaProtocol.parseProtobuf(data);
        if(!parsed.isComplete())
            throw new IllegalArgumentException("protobuf is cut off");
        return parsed;
    }

    private static Long number(YkaProtocol.ProtobufParseResult message, int field, Long fallback) {
        List<BigInteger> values = YkaProtocol.protobufVarints(message, field);
        // Protobuf keeps the last of a repeated scalar. Negative int32 values use 64 bits.
        return values.isEmpty() ? fallback : (Long)values.get(values.size() - 1).longValue();
    }

    /** Values of a repeated number, packed or not, in the order of the message. */
    private static List<Long> numbers(YkaProtocol.ProtobufParseResult message, int number) {
        List<Long> out = new ArrayList<>();
        BigInteger wanted = BigInteger.valueOf(number);
        for(YkaProtocol.ProtobufField field : message.getFields()) {
            if(!wanted.equals(field.getNumber()))
                continue;
            if(field.getWireType() == 0) {
                out.add(field.getIntegerValue().longValue());
            } else if(field.getWireType() == 2) {
                byte[] packed = field.getBytesValue();
                for(int offset = 0; offset < packed.length;) {
                    YkaProtocol.VarintRead value = YkaProtocol.readProtobufVarint(packed, offset);
                    out.add(value.getValue().longValue());
                    offset = value.getNextOffset();
                }
            } else {
                throw new IllegalArgumentException("repeated number has another type");
            }
        }
        return out;
    }

    private static long positive(Long value) {
        if(value == null || value <= 0 || value > Integer.MAX_VALUE)
            throw new IllegalArgumentException("ID is missing or out of range");
        return value;
    }

    private static ByteBuffer littleEndian(byte[] body) {
        return ByteBuffer.wrap(body).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static void requireEnd(ByteBuffer input) {
        if(input.hasRemaining())
            throw new IllegalArgumentException("record has trailing bytes");
    }

    private static void checkCancelled() {
        if(Thread.currentThread().isInterrupted())
            throw new CancellationException("YKA item analysis cancelled");
    }
}
