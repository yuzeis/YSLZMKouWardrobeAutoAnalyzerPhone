/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.profile;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.Map;
import java.util.LinkedHashMap;

/** Immutable parser and traffic-locator profile shared with the desktop build. */
public final class YkaCompatibilityProfile {
    private static final String DEFAULT_PROFILE_ID = "yslzm-cn-compact-mppc-v1";
    private static final String[] REQUIRED_BUSINESS_OPCODES = new String[]{
            "fashion_info_ack", "fashion_info", "active_fashion", "fashion_expire",
            "fashion_renew", "photo_info", "diy_fashion_data", "fashion_obtain_suit",
            "luckydraw_operate_re", "photo_operate_re"
    };

    public final String profileId;
    public final Set<Integer> servicePorts;
    public final Set<Long> clientAuthenticationTypeIds;
    public final Set<Long> serverHandshakeTypeIds;
    public final Set<Long> serverBusinessWrapperTypeIds;
    public final Set<Long> keyExchangeTypeIds;
    public final Map<String, Set<Long>> businessOpcodes;
    public static final String UNBOUND_CATALOG_BUNDLE_ID = "00000000";
    public final String catalogBundleId;
    public final int catalogBundleIdValue;
    public final int parserVersion;

    private YkaCompatibilityProfile(String profileId, Set<Integer> servicePorts,
                                    Set<Long> clientAuthenticationTypeIds,
                                    Set<Long> serverHandshakeTypeIds,
                                    Set<Long> serverBusinessWrapperTypeIds,
                                    Set<Long> keyExchangeTypeIds,
                                    Map<String, Set<Long>> businessOpcodes,
                                    String catalogBundleId, int parserVersion) {
        this.profileId = profileId;
        this.servicePorts = Collections.unmodifiableSet(servicePorts);
        this.clientAuthenticationTypeIds = Collections.unmodifiableSet(
                clientAuthenticationTypeIds);
        this.serverHandshakeTypeIds = Collections.unmodifiableSet(serverHandshakeTypeIds);
        this.serverBusinessWrapperTypeIds = Collections.unmodifiableSet(
                serverBusinessWrapperTypeIds);
        this.keyExchangeTypeIds = Collections.unmodifiableSet(keyExchangeTypeIds);
        Map<String, Set<Long>> frozenOpcodes = new LinkedHashMap<>();
        for(Map.Entry<String, Set<Long>> entry : businessOpcodes.entrySet())
            frozenOpcodes.put(entry.getKey(),
                    Collections.unmodifiableSet(new LinkedHashSet<>(entry.getValue())));
        this.businessOpcodes = Collections.unmodifiableMap(frozenOpcodes);
        this.catalogBundleId = catalogBundleId;
        this.catalogBundleIdValue = Integer.parseInt(catalogBundleId);
        this.parserVersion = parserVersion;
    }

    public boolean isKnownServicePort(int port) {
        return servicePorts.contains(port);
    }

    public static YkaCompatibilityProfile load(String json) {
        JsonObject document = JsonParser.parseString(json).getAsJsonObject();
        if(integer(document, "schema_version") != 1)
            throw new IllegalArgumentException("unsupported compatibility profile schema");
        String activeId = string(document, "active_profile_id");
        JsonArray profiles = document.getAsJsonArray("profiles");
        if(activeId == null || profiles == null)
            throw new IllegalArgumentException("compatibility profile registry is incomplete");
        JsonObject active = null;
        for(JsonElement element : profiles) {
            if(element.isJsonObject()
                    && activeId.equals(string(element.getAsJsonObject(), "profile_id"))) {
                active = element.getAsJsonObject();
                break;
            }
        }
        if(active == null)
            throw new IllegalArgumentException("active compatibility profile is missing");
        if(integer(active, "parser_version") != 1
                || !"compact-mppc-v1".equals(string(active, "transport"))
                || !"yslzm-business-v1".equals(string(active, "business_schema_id")))
            throw new IllegalArgumentException("compatibility profile requires an unsupported parser");
        JsonObject signature = active.getAsJsonObject("protocol_signature");
        if(signature == null)
            throw new IllegalArgumentException("compatibility protocol signature is missing");
        String catalogBundleId = string(active, "catalog_bundle_id");
        if(catalogBundleId == null || !catalogBundleId.matches("[0-9]{8}")
                || UNBOUND_CATALOG_BUNDLE_ID.equals(catalogBundleId))
            throw new IllegalArgumentException("compatibility catalog bundle is invalid");
        Set<Integer> servicePorts = integerSet(active.getAsJsonArray("service_ports"),
                "service_ports", 65535);
        Set<Long> authentication = longSet(
                signature.getAsJsonArray("client_authentication_type_ids"),
                "client_authentication_type_ids");
        Set<Long> handshake = longSet(signature.getAsJsonArray("server_handshake_type_ids"),
                "server_handshake_type_ids");
        Set<Long> wrappers = longSet(
                signature.getAsJsonArray("server_business_wrapper_type_ids"),
                "server_business_wrapper_type_ids");
        Set<Long> keyExchange = longSet(signature.getAsJsonArray("key_exchange_type_ids"),
                "key_exchange_type_ids");
        if(overlaps(handshake, wrappers) || overlaps(handshake, keyExchange)
                || overlaps(wrappers, keyExchange))
            throw new IllegalArgumentException("server protocol type ids overlap");
        return new YkaCompatibilityProfile(activeId, servicePorts, authentication,
                handshake, wrappers, keyExchange,
                opcodeMap(active.getAsJsonObject("business_opcodes")),
                catalogBundleId, 1);
    }

    /**
     * Built-in protocol constants used as the fallback race candidate. It carries no
     * catalog binding: it is always paired with the catalogs of an already verified
     * config bundle, whose own profile/catalog binding the verifier has checked. A
     * hard-coded id here broke the fallback every time the remote config moved to a new
     * catalog (it was "00000001" in 1.4 and "00000002" in 1.5).
     */
    public static YkaCompatibilityProfile builtIn() {
        Set<Integer> ports = new LinkedHashSet<>();
        ports.add(9227);
        Set<Long> client = new LinkedHashSet<>();
        client.add(3L);
        Set<Long> handshake = new LinkedHashSet<>();
        handshake.add(1L);
        handshake.add(68L);
        Set<Long> business = new LinkedHashSet<>();
        business.add(34L);
        Set<Long> key = new LinkedHashSet<>(); key.add(2L);
        Map<String, Set<Long>> opcodes = new LinkedHashMap<>();
        for (String[] item : new String[][]{{"fashion_info_ack","143"},{"fashion_info","576"},
                {"active_fashion","577"},{"fashion_expire","609"},{"fashion_renew","610"},
                {"photo_info","637"},{"diy_fashion_data","722"},{"fashion_obtain_suit","734"},
                {"luckydraw_operate_re","737"},{"photo_operate_re","740"}}) {
            Set<Long> values = new LinkedHashSet<>(); values.add(Long.parseLong(item[1])); opcodes.put(item[0], values);
        }
        return new YkaCompatibilityProfile(DEFAULT_PROFILE_ID, ports, client,
                handshake, business, key, opcodes, UNBOUND_CATALOG_BUNDLE_ID, 1);
    }

    /** Whether this profile requires one specific catalog bundle id. */
    public boolean bindsCatalogBundle() {
        return catalogBundleIdValue != 0;
    }

    private static Set<Integer> integerSet(JsonArray array, String field, int maximum) {
        if(array == null || array.isEmpty())
            throw new IllegalArgumentException(field + " must not be empty");
        LinkedHashSet<Integer> values = new LinkedHashSet<>();
        for(JsonElement element : array) {
            if(!element.isJsonPrimitive() || !element.getAsJsonPrimitive().isNumber())
                throw new IllegalArgumentException(field + " contains a non-number");
            int value = exactInteger(element, field);
            if(value <= 0 || value > maximum || !values.add(value))
                throw new IllegalArgumentException(field + " contains an invalid value");
        }
        return values;
    }

    private static Set<Long> longSet(JsonArray array, String field) {
        if(array == null || array.isEmpty())
            throw new IllegalArgumentException(field + " must not be empty");
        LinkedHashSet<Long> values = new LinkedHashSet<>();
        for(JsonElement element : array) {
            if(!element.isJsonPrimitive() || !element.getAsJsonPrimitive().isNumber())
                throw new IllegalArgumentException(field + " contains a non-number");
            long value = exactLong(element, field);
            if(value <= 0 || value > 0xFFFFFFFFL || !values.add(value))
                throw new IllegalArgumentException(field + " contains an invalid value");
        }
        return values;
    }

    private static int integer(JsonObject object, String key) {
        if(!object.has(key) || !object.get(key).isJsonPrimitive()
                || !object.getAsJsonPrimitive(key).isNumber()) return -1;
        try { return exactInteger(object.get(key), key); } catch(RuntimeException e) { return -1; }
    }

    private static int exactInteger(JsonElement element, String field) {
        long value = exactLong(element, field);
        if(value < Integer.MIN_VALUE || value > Integer.MAX_VALUE)
            throw new IllegalArgumentException(field + " contains an invalid integer");
        return (int)value;
    }

    private static long exactLong(JsonElement element, String field) {
        if(!element.isJsonPrimitive() || !element.getAsJsonPrimitive().isNumber())
            throw new IllegalArgumentException(field + " contains a non-number");
        String text = element.getAsString();
        if(!text.matches("-?(0|[1-9][0-9]*)"))
            throw new IllegalArgumentException(field + " contains a non-integer");
        try { return Long.parseLong(text); }
        catch(NumberFormatException e) { throw new IllegalArgumentException(field + " contains an invalid integer"); }
    }

    private static Map<String, Set<Long>> opcodeMap(JsonObject object) {
        if(object == null || object.entrySet().isEmpty())
            throw new IllegalArgumentException("business_opcodes must not be empty");
        Map<String, Set<Long>> result = new LinkedHashMap<>();
        Set<Long> assigned = new LinkedHashSet<>();
        for(String name : REQUIRED_BUSINESS_OPCODES) {
            JsonElement value = object.get(name);
            if(value == null || !value.isJsonArray())
                throw new IllegalArgumentException("business_opcodes." + name + " is missing");
            Set<Long> opcodes = longSet(value.getAsJsonArray(), "business_opcodes." + name);
            for(Long opcode : opcodes)
                if(!assigned.add(opcode))
                    throw new IllegalArgumentException("business opcode " + opcode
                            + " is assigned to more than one semantic");
            result.put(name, opcodes);
        }
        return result;
    }

    private static boolean overlaps(Set<Long> left, Set<Long> right) {
        for(Long value : left)
            if(right.contains(value)) return true;
        return false;
    }

    private static String string(JsonObject object, String key) {
        return object.has(key) && object.get(key).isJsonPrimitive()
                ? object.get(key).getAsString() : null;
    }
}
