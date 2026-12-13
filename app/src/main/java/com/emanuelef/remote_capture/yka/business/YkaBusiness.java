package com.emanuelef.remote_capture.yka.business;

import com.emanuelef.remote_capture.yka.protocol.YkaProtocol;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CancellationException;

/** Evidence preserving business decoder. Unknown commands are never treated as wardrobe deltas. */
public final class YkaBusiness {
    private static final ThreadLocal<YkaProtocol.ProtobufParseCache> ACTIVE_CACHE =
            new ThreadLocal<>();
    public static final int FASHION_INFO_ACK=143, FASHION_INFO=576, ACTIVE_FASHION=577,
            FASHION_EXPIRE=609, FASHION_RENEW=610, DIY_FASHION_DATA=722,
            FASHION_OBTAIN_SUIT=734, LUCKYDRAW_OPERATE_RE=737, PHOTO_INFO=637,
            PHOTO_OPERATE_RE=740;
    private static final Set<Long> DIRECT_COMMAND_IDS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(143L, 576L, 577L, 609L, 610L, 637L,
                    722L, 734L, 737L, 740L)));
    private YkaBusiness() {}

    public static JsonObject analyze(List<YkaProtocol.CompactFrame> frames) {
        return analyze(frames, Collections.<YkaProtocol.CompactFrame>emptyList());
    }

    /** Analyze server responses and correlate terminal 143 client acknowledgements. */
    public static JsonObject analyze(List<YkaProtocol.CompactFrame> serverFrames,
                                     List<YkaProtocol.CompactFrame> clientFrames) {
        return analyze(serverFrames, clientFrames, null);
    }

    /** Analyze using a per-capture protobuf cache shared with content resolution. */
    public static JsonObject analyze(List<YkaProtocol.CompactFrame> serverFrames,
                                     List<YkaProtocol.CompactFrame> clientFrames,
                                     YkaProtocol.ProtobufParseCache cache) {
        YkaProtocol.ProtobufParseCache previous = ACTIVE_CACHE.get();
        if (cache != null) ACTIVE_CACHE.set(cache);
        try {
            return analyzeInternal(serverFrames, clientFrames);
        } finally {
            if (previous == null) ACTIVE_CACHE.remove();
            else ACTIVE_CACHE.set(previous);
        }
    }

    private static JsonObject analyzeInternal(
            List<YkaProtocol.CompactFrame> serverFrames,
            List<YkaProtocol.CompactFrame> clientFrames) {
        checkCancelled();
        List<YkaProtocol.CompactFrame> server = YkaProtocol.normalizeGameFrames(
                serverFrames == null ? Collections.emptyList() : serverFrames,
                DIRECT_COMMAND_IDS);
        List<YkaProtocol.CompactFrame> client = YkaProtocol.normalizeGameFrames(
                clientFrames == null ? Collections.emptyList() : clientFrames,
                DIRECT_COMMAND_IDS);
        checkCancelled();
        JsonObject wardrobe = wardrobe(server, client);
        checkCancelled();
        JsonObject lottery = lottery(server);
        checkCancelled();
        JsonObject photo = photo(server);
        checkCancelled();
        JsonObject shot = shotSrcUnlocks(server);
        JsonObject coverage = new JsonObject();
        coverage.add("wardrobe_presence", wardrobe);
        coverage.add("draw_count", lottery.get("draw_count"));
        coverage.add("gacha_history", lottery.get("gacha_history"));
        coverage.add("pool_presence", lottery.get("pool_presence"));
        coverage.add("photo_info", photo);
        coverage.add("shot_src_unlocks", shot);
        JsonObject root = new JsonObject(); root.addProperty("schema_version", 1);
        root.add("data_coverage", coverage); root.add("wardrobe_presence", wardrobe);
        root.add("lottery", lottery); root.add("photo_info", photo);
        root.add("shot_src_unlocks", shot);
        JsonObject counts = new JsonObject();
        for (YkaProtocol.CompactFrame f : server) {
            checkCancelled();
            String k=Long.toString(f.getTypeId());
            counts.addProperty(k, counts.has(k)?counts.get(k).getAsInt()+1:1);
        }
        JsonObject protocol = new JsonObject(); protocol.add("game_message_counts", counts); root.add("protocol_decode", protocol);
        return root;
    }

    private static JsonObject wardrobe(List<YkaProtocol.CompactFrame> frames, List<YkaProtocol.CompactFrame> clients) {
        List<Batch> batches = new ArrayList<>(); Batch pending = null; int snapshots=0;
        List<YkaProtocol.CompactFrame> wardrobeMessages = new ArrayList<>();
        List<String> errors = new ArrayList<>();
        for (int ordinal = 0; ordinal < frames.size(); ordinal++) {
            checkCancelled();
            YkaProtocol.CompactFrame f = frames.get(ordinal);
            long id=f.getTypeId();
            if (id==FASHION_INFO) {
                snapshots++; wardrobeMessages.add(f); if (pending==null) { pending=new Batch(); pending.startOrdinal=ordinal; } pending.fragments++;
                YkaProtocol.ProtobufParseResult p=parse(f.getPayload());
                if (!p.isComplete()) { pending.complete=false; errors.add("576:"+p.getError()); }
                List<byte[]> raw=YkaProtocol.protobufBytes(p,2); String rev="current_field2";
                if (raw.isEmpty()) { raw=YkaProtocol.protobufBytes(p,4); rev="legacy_field4"; }
                pending.schema=rev;
                for (byte[] b:raw) { checkCancelled(); YkaProtocol.ProtobufParseResult d=parse(b); Long idx=first(d,1); if(idx==null||!d.isComplete()){pending.complete=false; errors.add("576 detail"); continue;} pending.fashions.put(idx,fashionDetail(d,idx,FASHION_INFO)); }
                List<BigInteger> c=YkaProtocol.protobufVarints(p,32); pending.cursor=c.isEmpty()?0:signed(c.get(0));
                if (!c.isEmpty() && pending.cursor==0) { pending.terminal=true; pending.endOrdinal=ordinal; batches.add(pending); pending=null; }
            } else if (id==DIY_FASHION_DATA) { wardrobeMessages.add(f); }
            else if (id==ACTIVE_FASHION || id==FASHION_EXPIRE || id==FASHION_RENEW || id==FASHION_OBTAIN_SUIT) wardrobeMessages.add(f);
        }
        Batch selected=null; for(int i=batches.size()-1;i>=0;i--) { checkCancelled(); if(batches.get(i).complete){selected=batches.get(i);break;} }
        if(selected!=null) {
            YkaProtocol.CompactFrame latestDiy=null;
            for(YkaProtocol.CompactFrame frame:frames) {
                checkCancelled();
                if(frame.getTypeId()==DIY_FASHION_DATA) latestDiy=frame;
            }
            if(latestDiy!=null) parseDiy(selected,latestDiy,errors);
        }
        Map<Long,JsonObject> fashions=new HashMap<>(); if(selected!=null) fashions.putAll(selected.fashions);
        JsonArray deltas=new JsonArray(); Set<Long> partialIds=new HashSet<>(); int inc=0, completeInc=0;
        boolean standardStatePartial;
        if(selected==null) {
            standardStatePartial=pending!=null || !batches.isEmpty();
        } else {
            standardStatePartial=pending!=null && pending.startOrdinal>selected.endOrdinal;
            for(Batch batch:batches) {
                checkCancelled();
                if(!batch.complete && batch.endOrdinal>selected.endOrdinal) standardStatePartial=true;
            }
        }
        boolean statePartial=standardStatePartial || (selected!=null&&selected.diyPartial);
        if(selected!=null) for(int ordinal=0;ordinal<frames.size();ordinal++){checkCancelled(); YkaProtocol.CompactFrame f=frames.get(ordinal); long id=f.getTypeId(); if(ordinal<=selected.endOrdinal||id!=ACTIVE_FASHION&&id!=FASHION_EXPIRE&&id!=FASHION_RENEW&&id!=FASHION_OBTAIN_SUIT) continue;
            inc++; YkaProtocol.ProtobufParseResult p=parse(f.getPayload()); JsonObject d=new JsonObject(); d.addProperty("command_id",id); d.addProperty("frame_offset",f.getOffset());
            if(id==FASHION_EXPIRE){Long idx=first(p,2); d.addProperty("operation","expire_candidate"); if(idx!=null){d.addProperty("fashion_index",idx);partialIds.add(idx);} statePartial=true; deltas.add(d); continue;}
            long field=id==FASHION_OBTAIN_SUIT?4:2; List<byte[]> raw=YkaProtocol.protobufBytes(p,field); Long resultCode=id==FASHION_OBTAIN_SUIT?first(p,2):null; if(resultCode!=null&&resultCode!=0) raw=Collections.emptyList();
            boolean bad=!p.isComplete()||raw.isEmpty(); for(byte[] b:raw){checkCancelled(); YkaProtocol.ProtobufParseResult q=parse(b); Long idx=first(q,1); if(idx==null||!q.isComplete()||first(q,5)==null){bad=true;continue;} fashions.put(idx,fashionDetail(q,idx,id));}
            d.addProperty("operation","upsert"); if(bad){statePartial=true;} else {completeInc++;} deltas.add(d);
        }
        boolean ack=false; JsonArray ackCursors=new JsonArray(); for(YkaProtocol.CompactFrame f:clients) { checkCancelled(); if(f.getTypeId()==FASHION_INFO_ACK){Long c=first(parse(f.getPayload()),2); if(c!=null){ackCursors.add(c);if(c==0)ack=true;}} }
        boolean snap=selected!=null; boolean complete=snap&&!statePartial&&selected.terminal; boolean standardComplete=snap&&!standardStatePartial&&selected.terminal; String status=!snap&&!wardrobeMessages.isEmpty()?"partial":!snap?"unobserved":statePartial?"partial":fashions.isEmpty()?"observed_absent":"observed_present";
        JsonObject out=new JsonObject(); out.addProperty("status",status); out.addProperty("snapshot_observed",snap); out.addProperty("snapshot_complete",complete); out.addProperty("terminal_cursor_seen",snap&&selected.terminal); out.addProperty("terminal_ack_seen",ack); out.add("ack_cursors",ackCursors);
        int completeBatches=0;for(Batch batch:batches){checkCancelled();if(batch.complete)completeBatches++;}
        out.addProperty("standard_wardrobe_complete",standardComplete&&ack); out.addProperty("full_wardrobe_complete",complete&&ack&&selected.diySeen&&!selected.diyPartial); out.addProperty("snapshot_messages",snapshots); out.addProperty("complete_snapshot_messages",completeBatches); out.addProperty("snapshot_fragments",selected==null?0:selected.fragments); out.addProperty("snapshot_schema_revision",selected==null?null:selected.schema); out.addProperty("incremental_messages",inc); out.addProperty("complete_incremental_messages",completeInc); out.addProperty("fashion_count",fashions.size());
        JsonArray fa=new JsonArray();int standardCount=0;for(Long k:new java.util.TreeSet<>(fashions.keySet())){checkCancelled();JsonObject fashion=fashions.get(k);fa.add(fashion);if("standard".equals(fashion.get("kind").getAsString()))standardCount++;} out.add("fashions",fa); out.addProperty("standard_fashion_count",standardCount);
        String diyStatus=selected==null||!selected.diySeen?"unobserved":selected.diyPartial?"partial":selected.diyCount==0?"observed_absent":"observed_present";
        if("observed_absent".equals(diyStatus)||"observed_present".equals(diyStatus))out.addProperty("diy_fashion_count",selected.diyCount);else out.add("diy_fashion_count",JsonNull.INSTANCE);
        out.addProperty("diy_snapshot_observed",selected!=null&&selected.diySeen&&!selected.diyPartial);out.addProperty("diy_status",diyStatus); out.add("deltas",deltas); JsonArray pi=new JsonArray(); for(Long k:partialIds){checkCancelled();pi.add(k);} out.add("partial_fashion_indices",pi); out.add("parse_errors",array(errors));
        JsonObject catalog=new JsonObject(); catalog.addProperty("status","unavailable"); catalog.add("fashion_catalog_count",JsonNull.INSTANCE); catalog.addProperty("reason","catalog_not_bound_at_business_decode_stage"); out.add("catalog",catalog); out.addProperty("semantics","Only 577/609/610/734 are incremental; partial captures never imply absence."); return out;
    }

    private static void parseDiy(Batch b,YkaProtocol.CompactFrame f,List<String> errors){YkaProtocol.ProtobufParseResult p=parse(f.getPayload()); if(!p.isComplete()){b.diyPartial=true;errors.add("722:"+p.getError());} List<byte[]> raw=YkaProtocol.protobufBytes(p,2); for(byte[] x:raw){checkCancelled();YkaProtocol.ProtobufParseResult d=parse(x);Long id=first(d,3);if(id==null||!d.isComplete()){b.diyPartial=true;errors.add("722 detail");continue;} long idx=id|0x40000000L; b.fashions.put(idx,fashionDetail(d,idx,DIY_FASHION_DATA));b.diyCount++;} b.diySeen=true;}
    private static JsonObject fashionDetail(YkaProtocol.ProtobufParseResult p,long id,long command){JsonObject o=new JsonObject();o.addProperty("fashion_index",id);o.addProperty("kind",command==DIY_FASHION_DATA?"diy_instance":"standard");o.addProperty("entry_present",true);o.addProperty("owned",true);Long c=first(p,5);if(c!=null){o.addProperty("count",c);o.addProperty("ui_owned",c>0);}Long plates=first(p,3),mask=first(p,4),modeling=first(p,7),evolution=first(p,10);if(plates!=null)o.addProperty("unlocked_plate_count",plates);if(mask!=null)o.addProperty("unlocked_plate_mask",mask);if(modeling!=null)o.addProperty("modeling_unlock_mask",modeling);if(evolution==null){o.add("evolution",JsonNull.INSTANCE);o.addProperty("evolution_status","unobserved");}else{o.addProperty("evolution",evolution);o.addProperty("evolution_status","observed");}o.addProperty("source_command",command);JsonArray fields=new JsonArray();for(YkaProtocol.ProtobufField f:p.getFields()){checkCancelled();fields.add(f.getNumber());}o.add("observed_fields",fields);return o;}

    private static JsonObject lottery(List<YkaProtocol.CompactFrame> frames) {
        JsonArray records = new JsonArray();
        Map<Long, JsonObject> selectedPools = null;
        JsonArray missingAmounts = null;
        Map<Long, JsonObject> diagnosticPools = new TreeMap<>();
        Set<Long> diagnosticDuplicates = new HashSet<>();
        Set<String> selectedSnapshotSources = new HashSet<>();
        boolean seen = false;
        boolean snapshotObserved = false;
        boolean drawObserved = false;
        boolean malformedEvidence = false;
        int errorResponses = 0;
        int drawCount = 0;
        // Successful draws seen after the selected op=1 snapshot: its amounts are stale.
        long drawsAfterSelectedSnapshot = 0;

        for(YkaProtocol.CompactFrame frame : frames) {
            checkCancelled();
            if(frame.getTypeId() != LUCKYDRAW_OPERATE_RE)
                continue;
            seen = true;
            YkaProtocol.ProtobufParseResult parsed = parse(
                    frame.getPayload());
            if(!parsed.isComplete()) {
                malformedEvidence = true;
                continue;
            }
            Long operation = first(parsed, 2);
            Long statusCode = first(parsed, 3);
            Long poolId = first(parsed, 4);
            Long requestedCount = first(parsed, 5);
            if(operation != null && operation == 1)
                snapshotObserved = true;
            if(statusCode != null && statusCode != 0) {
                errorResponses++;
                continue;
            }

            if(operation != null && operation == 1) {
                Map<Long, JsonObject> candidatePools = new TreeMap<>();
                Set<Long> candidateDuplicates = new HashSet<>();
                // normalizeGameFrames prefixes the resolver's transport with "direct:".
                boolean seaPartial = frame.getTransport().startsWith(
                        "direct:" + YkaContentResolver.SEA_PARTIAL_DRAW + ":");
                JsonArray candidateMissing = seaPartial ? new JsonArray() : null;
                boolean candidateComplete = true;
                for(byte[] bytes : YkaProtocol.protobufBytes(parsed, 7)) {
                    checkCancelled();
                    YkaProtocol.ProtobufParseResult row = parse(bytes);
                    Long id = first(row, 1);
                    Long amount = first(row, 5);
                    if(id == null || id <= 0 || amount == null || amount < 0
                            || !row.isComplete()) {
                        if(seaPartial && id != null && amount == null)
                            candidateMissing.add(id);
                        candidateComplete = false;
                        continue;
                    }
                    if(candidatePools.containsKey(id))
                        candidateDuplicates.add(id);
                    JsonObject value = new JsonObject();
                    value.addProperty("id", id);
                    value.addProperty("amount", amount);
                    candidatePools.put(id, value);
                }
                if(!candidateDuplicates.isEmpty())
                    candidateComplete = false;
                diagnosticPools = candidatePools;
                diagnosticDuplicates = candidateDuplicates;
                // A newer, structurally verified SEA snapshot supersedes older counts.
                // Keep the missing amounts unknown and strict export blocked.
                if(candidateComplete || seaPartial) {
                    selectedPools = candidatePools;
                    missingAmounts = candidateMissing;
                    selectedSnapshotSources = new HashSet<>();
                    selectedSnapshotSources.add(evidenceSource(frame));
                    drawsAfterSelectedSnapshot = 0;
                    malformedEvidence = !candidateComplete;
                } else {
                    malformedEvidence = true;
                }
                continue;
            }

            if(operation != null && (operation == 2 || operation == 4)) {
                List<Long> values = completedDrawResults(parsed);
                if(values == null) {
                    malformedEvidence = true;
                    continue;
                }
                JsonObject record = new JsonObject();
                record.addProperty("operation", operation);
                if(poolId != null)
                    record.addProperty("pool_id", poolId);
                record.addProperty("requested_count", requestedCount);
                JsonArray results = new JsonArray();
                for(int index = 0; index < values.size(); index += 2) {
                    JsonObject result = new JsonObject();
                    result.addProperty("type", values.get(index));
                    result.addProperty("id", values.get(index + 1));
                    results.add(result);
                }
                record.add("results", results);
                records.add(record);
                drawObserved = true;
                drawCount += requestedCount;
                if(selectedPools != null)
                    drawsAfterSelectedSnapshot += requestedCount;
            } else if(operation == null) {
                malformedEvidence = true;
            }
        }

        boolean snapshotComplete = selectedPools != null && !malformedEvidence;
        Map<Long, JsonObject> pools = selectedPools != null
                ? selectedPools : diagnosticPools;
        Set<Long> duplicates = snapshotComplete
                ? Collections.emptySet() : diagnosticDuplicates;
        String status;
        if(!seen)
            status = "unobserved";
        else if(snapshotComplete)
            status = pools.isEmpty() ? "observed_absent" : "observed_present";
        else if(malformedEvidence || !duplicates.isEmpty())
            status = "partial";
        else if(drawObserved)
            status = "observed_present";
        else if(errorResponses > 0)
            status = "observed_error";
        else
            status = "unobserved";

        JsonObject output = new JsonObject();
        output.addProperty("status", status);
        output.addProperty("snapshot_observed", snapshotObserved);
        output.addProperty("draw_observed", drawObserved);
        output.addProperty("snapshot_complete", snapshotComplete);
        output.addProperty("ignored_error_responses", errorResponses);
        output.add("records", records);

        JsonObject drawCountEvidence = metric(snapshotComplete
                ? (pools.isEmpty() ? "observed_absent" : "observed_present")
                : status, snapshotComplete ? pools.size() : null);
        addEvidenceMetadata(drawCountEvidence, selectedSnapshotSources);
        JsonObject byPoolId = new JsonObject();
        for(Map.Entry<Long, JsonObject> entry : pools.entrySet()) {
            checkCancelled();
            if(entry.getValue().has("amount"))
                byPoolId.add(Long.toString(entry.getKey()),
                        entry.getValue().get("amount"));
        }
        drawCountEvidence.add("by_pool_id", byPoolId);
        if(missingAmounts != null)
            drawCountEvidence.add("missing_amount_pool_ids", missingAmounts);
        drawCountEvidence.addProperty("snapshot_complete", snapshotComplete);
        drawCountEvidence.addProperty("draws_after_snapshot", drawsAfterSelectedSnapshot);
        drawCountEvidence.addProperty("scope", snapshotComplete
                ? "server_pool_snapshot" : "capture_only");
        if(drawObserved)
            drawCountEvidence.addProperty("captured_draw_count", drawCount);
        else
            drawCountEvidence.add("captured_draw_count", JsonNull.INSTANCE);
        drawCountEvidence.addProperty("captured_draw_count_status",
                drawObserved ? "observed" : "unobserved");
        drawCountEvidence.addProperty("evidence_messages",
                snapshotComplete ? 1 : 0);
        JsonArray duplicatePoolIds = new JsonArray();
        for(Long id : new java.util.TreeSet<>(duplicates)) {
            checkCancelled();
            duplicatePoolIds.add(id);
        }
        drawCountEvidence.add("duplicate_pool_ids", duplicatePoolIds);
        drawCountEvidence.addProperty("completeness", snapshotComplete);
        if(snapshotComplete)
            drawCountEvidence.addProperty("source_field",
                    "gp_luckydraw_operate_re.pool_info.amount (protobuf field 5)");
        output.add("draw_count", drawCountEvidence);
        output.add("gacha_history", metric(
                drawObserved ? "observed_present" : "unobserved",
                drawObserved ? drawCount : null));

        JsonObject poolPresence = metric(status,
                snapshotComplete ? pools.size() : null);
        JsonArray poolValues = new JsonArray();
        for(JsonObject value : pools.values()) {
            checkCancelled();
            poolValues.add(value);
        }
        poolPresence.add("pools", poolValues);
        poolPresence.addProperty("duplicate_pool_ids", duplicates.size());
        poolPresence.addProperty("completeness", snapshotComplete);
        output.add("pool_presence", poolPresence);
        return output;
    }

    static List<Long> completedDrawResults(YkaProtocol.ProtobufParseResult parsed) {
        Long count = first(parsed, 5);
        if(count == null || count <= 0 || YkaProtocol.protobufVarints(parsed, 5).size() != 1)
            return null;
        for(YkaProtocol.ProtobufField field : parsed.getFields()) {
            checkCancelled();
            if(BigInteger.valueOf(6).equals(field.getNumber())
                    && field.getWireType() != 0 && field.getWireType() != 2)
                return null;
        }
        RepeatedValues results = repeatedInt32(parsed, 6);
        return results.complete && results.values.size() == count * 2
                ? results.values : null;
    }

    private static JsonObject photo(List<YkaProtocol.CompactFrame> frames) {
        JsonArray records = new JsonArray();
        boolean seen = false, partial = false, error = false;
        for(YkaProtocol.CompactFrame frame : frames) {
            checkCancelled();
            if(frame.getTypeId() != PHOTO_INFO)
                continue;
            seen = true;
            YkaProtocol.ProtobufParseResult parsed =
                    parse(frame.getPayload());
            if(!parsed.isComplete()) {
                partial = true;
                continue;
            }
            if(YkaProtocol.protobufBytes(parsed, 3).isEmpty()) {
                Long errorCode = first(parsed, 3);
                if(errorCode != null && errorCode != 0) {
                    error = true;
                    continue;
                }
            }
            Long flag = first(parsed, 4);
            boolean recordComplete = flag == null || flag == 0;
            if(!recordComplete)
                partial = true;
            JsonObject record = new JsonObject();
            JsonArray ids = new JsonArray(), decorations = new JsonArray();
            for(long field : new long[]{2, 3}) {
                checkCancelled();
                for(byte[] bytes : YkaProtocol.protobufBytes(parsed, field)) {
                    checkCancelled();
                    YkaProtocol.ProtobufParseResult row =
                            parse(bytes);
                    Long id = first(row, 1);
                    if(id == null || !row.isComplete()) {
                        partial = true;
                        recordComplete = false;
                        continue;
                    }
                    if(field == 2)
                        ids.add(id);
                    else
                        decorations.add(id);
                }
            }
            record.add("ids", ids);
            record.add("photo_ids", ids);
            record.add("photo_decos", decorations);
            record.addProperty("partial_flag", flag == null ? 0 : flag);
            record.addProperty("complete", recordComplete);
            records.add(record);
        }
        String status = !seen ? "unobserved"
                : error && !partial ? "observed_error"
                : partial ? "partial" : "observed_present";
        JsonObject output = new JsonObject();
        output.addProperty("status", status);
        output.addProperty("completeness", seen && !partial && !error);
        output.addProperty("partial_flag", partial ? 1 : 0);
        output.add("records", records);
        output.addProperty("count", records.size());
        output.addProperty("semantics", "Command 637 contains portrait/photo IDs and frame/decorations only; it is never used for background ownership.");
        return output;
    }

    private static RepeatedValues repeatedInt32(
            YkaProtocol.ProtobufParseResult parsed, long field) {
        List<Long> values = new ArrayList<>();
        for(BigInteger value : YkaProtocol.protobufVarints(parsed, field)) {
            checkCancelled();
            values.add(signed(value));
        }
        boolean complete = true;
        for(byte[] packed : YkaProtocol.protobufBytes(parsed, field)) {
            checkCancelled();
            int position = 0;
            while(position < packed.length) {
                checkCancelled();
                try {
                    YkaProtocol.VarintRead value = YkaProtocol.readProtobufVarint(
                            packed, position);
                    values.add(signed(value.getValue()));
                    position = value.getNextOffset();
                } catch(CancellationException cancelled) {
                    throw cancelled;
                } catch(RuntimeException error) {
                    complete = false;
                    break;
                }
            }
        }
        return new RepeatedValues(values, complete);
    }
    private static String evidenceSource(YkaProtocol.CompactFrame frame){String transport=frame.getTransport();int separator=transport.indexOf(':');return separator<0?transport:transport.substring(0,separator);}
    private static void addEvidenceMetadata(JsonObject target,Set<String> sourceSet){List<String> sources=new ArrayList<>(sourceSet);Collections.sort(sources);JsonArray values=new JsonArray();boolean anyCandidate=false,allCandidate=!sources.isEmpty();for(String source:sources){checkCancelled();values.add(source);boolean candidate=source.endsWith("candidate");anyCandidate|=candidate;allCandidate&=candidate;}String level=sources.isEmpty()?"none":allCandidate?"candidate":anyCandidate?"mixed":sources.size()==1&&"direct".equals(sources.get(0))?"direct":"other";target.addProperty("evidence_level",level);target.add("evidence_sources",values);}
    private static Long first(YkaProtocol.ProtobufParseResult p,long f){List<BigInteger> a=YkaProtocol.protobufVarints(p,f);return a.isEmpty()?null:signed(a.get(0));}
    private static long signed(BigInteger v){long x=v.longValue()&0xffffffffL;return (x&0x80000000L)!=0?x-0x100000000L:x;}
    private static JsonObject metric(String status,Integer value){JsonObject o=new JsonObject();o.addProperty("status",status);if(value==null)o.add("value",JsonNull.INSTANCE);else o.addProperty("value",value);return o;}
    private static JsonArray array(List<String> xs){JsonArray a=new JsonArray();for(String s:xs){checkCancelled();a.add(s);}return a;}
    private static YkaProtocol.ProtobufParseResult parse(byte[] data) {
        checkCancelled();
        YkaProtocol.ProtobufParseCache cache = ACTIVE_CACHE.get();
        return cache == null ? YkaProtocol.parseProtobuf(data) : cache.parse(data);
    }
    private static void checkCancelled() {
        if(Thread.currentThread().isInterrupted())
            throw new CancellationException("YKA business analysis cancelled");
    }
    private static final class RepeatedValues{final List<Long> values;final boolean complete;RepeatedValues(List<Long> values,boolean complete){this.values=values;this.complete=complete;}}
    private static final class Batch{Map<Long,JsonObject> fashions=new HashMap<>();int fragments,diyCount,startOrdinal,endOrdinal;long cursor;boolean terminal,complete=true,diySeen,diyPartial;String schema;}
    private static JsonObject shotSrcUnlocks(List<YkaProtocol.CompactFrame> frames) {
        JsonArray frameRecords = new JsonArray();
        JsonArray parseErrors = new JsonArray();
        Set<Long> duplicateIds = new HashSet<>();
        Set<String> evidenceSources = new HashSet<>();
        int observedFrames = 0;
        int op1Frames = 0;
        int completeFrames = 0;
        int field6ValueCount = 0;
        int recordCount = 0;
        JsonObject selectedRecord = null;
        String selectedEvidenceSource = null;
        int selectedField6ValueCount = 0;
        int selectedRecordCount = 0;

        for(YkaProtocol.CompactFrame frame : frames) {
            checkCancelled();
            if(frame.getTypeId() != PHOTO_OPERATE_RE)
                continue;
            observedFrames++;
            evidenceSources.add(evidenceSource(frame));
            YkaProtocol.ProtobufParseResult parsed = parse(
                    frame.getPayload());
            boolean singularWireError = false;
            for (YkaProtocol.ProtobufField field : parsed.getFields()) {
                if ((field.getNumber().intValue() == 2 || field.getNumber().intValue() == 3)
                        && field.getWireType() != 0) singularWireError = true;
            }
            List<BigInteger> opTypes = YkaProtocol.protobufVarints(parsed, 2);
            List<BigInteger> errorCodes = YkaProtocol.protobufVarints(parsed, 3);
            Long opType = opTypes.isEmpty() ? null : signed(opTypes.get(0));
            Long errorCode = errorCodes.isEmpty() ? null : signed(errorCodes.get(0));
            if(opType != null && opType == 1)
                op1Frames++;

            boolean complete = parsed.isComplete() && !singularWireError
                    && opTypes.size() == 1 && errorCodes.size() <= 1
                    && opType != null && opType == 1
                    && (errorCode == null || errorCode == 0);
            boolean field6Error = false;
            List<Long> values = new ArrayList<>();
            for(BigInteger value : YkaProtocol.protobufVarints(parsed, 6))
                values.add(signed(value));
            for(byte[] packed : YkaProtocol.protobufBytes(parsed, 6)) {
                checkCancelled();
                int position = 0;
                while(position < packed.length) {
                    checkCancelled();
                    try {
                        YkaProtocol.VarintRead value = YkaProtocol.readProtobufVarint(
                                packed, position);
                        values.add(signed(value.getValue()));
                        position = value.getNextOffset();
                    } catch(RuntimeException error) {
                        complete = false;
                        field6Error = true;
                        break;
                    }
                }
            }

            JsonArray triples = new JsonArray();
            Set<Long> frameIds = new HashSet<>();
            if(values.size() % 3 != 0) {
                complete = false;
            } else {
                for(int index = 0; index < values.size(); index += 3) {
                    checkCancelled();
                    long id = values.get(index);
                    long count = values.get(index + 1);
                    long unlockTime = values.get(index + 2);
                    if(id <= 0 || count < 0 || unlockTime < 0) {
                        complete = false;
                        continue;
                    }
                    if(!frameIds.add(id)) {
                        complete = false;
                        duplicateIds.add(id);
                        continue;
                    }
                    JsonObject triple = new JsonObject();
                    triple.addProperty("tmp_id", id);
                    triple.addProperty("count", count);
                    triple.addProperty("unlock_time", unlockTime);
                    triples.add(triple);
                }
            }

            if(complete)
                completeFrames++;
            else if(opType != null && opType == 1)
                parseErrors.add("gp_photo_operate_re at " + frame.getOffset()
                        + " invalid snapshot");
            field6ValueCount += values.size();
            recordCount += triples.size();

            JsonObject record = new JsonObject();
            record.addProperty("frame_offset", frame.getOffset());
            if(opType == null) record.add("op_type", com.google.gson.JsonNull.INSTANCE);
            else record.addProperty("op_type", opType);
            if(errorCode == null) record.add("errcode", com.google.gson.JsonNull.INSTANCE);
            else record.addProperty("errcode", errorCode);
            record.addProperty("complete", complete);
            record.addProperty("field6_value_count", values.size());
            record.addProperty("source_command", PHOTO_OPERATE_RE);
            record.addProperty("source_field", 6);
            record.addProperty("field6_error", field6Error);
            record.add("triples", triples);
            frameRecords.add(record);
            if(complete) {
                selectedRecord = record;
                selectedEvidenceSource = evidenceSource(frame);
                selectedField6ValueCount = values.size();
                selectedRecordCount = triples.size();
            }
        }

        boolean snapshotComplete = selectedRecord != null;
        JsonArray selectedRecords = new JsonArray();
        if(selectedRecord != null)
            selectedRecords.add(selectedRecord);
        else
            for(JsonElement record : frameRecords)
                selectedRecords.add(record);
        Set<String> selectedEvidenceSources = evidenceSources;
        if(selectedEvidenceSource != null) {
            selectedEvidenceSources = new HashSet<>();
            selectedEvidenceSources.add(selectedEvidenceSource);
        }
        JsonObject output = new JsonObject();
        output.addProperty("status", observedFrames == 0 ? "unobserved"
                : !snapshotComplete ? "partial"
                : selectedRecordCount == 0 ? "observed_absent" : "observed_present");
        addEvidenceMetadata(output, selectedEvidenceSources);
        output.addProperty("observed_frames", observedFrames);
        output.addProperty("complete_frames", completeFrames);
        output.addProperty("ignored_frames", snapshotComplete
                ? Math.max(0, observedFrames - 1) : 0);
        output.addProperty("field6_value_count", snapshotComplete
                ? selectedField6ValueCount : field6ValueCount);
        output.addProperty("record_count", snapshotComplete
                ? selectedRecordCount : recordCount);
        JsonArray duplicates = new JsonArray();
        if(!snapshotComplete)
            for(Long id : new java.util.TreeSet<>(duplicateIds)) duplicates.add(id);
        output.add("duplicate_tmp_ids", duplicates);
        output.addProperty("source_command", PHOTO_OPERATE_RE);
        output.addProperty("op_type", 1);
        output.addProperty("source_field", "gp_photo_operate_re.param3 (protobuf field 6 triples)");
        output.addProperty("snapshot_observed", op1Frames > 0);
        output.addProperty("snapshot_complete", snapshotComplete);
        output.addProperty("completeness", snapshotComplete);
        JsonArray ownedIds = new JsonArray();
        if(snapshotComplete) {
            for(JsonElement element : selectedRecord
                    .getAsJsonArray("triples")) {
                JsonObject triple = element.getAsJsonObject();
                if(triple.get("count").getAsLong() > 0)
                    ownedIds.add(triple.get("tmp_id"));
            }
        }
        output.add("owned_tmp_ids", ownedIds);
        output.add("records", selectedRecords);
        output.add("parse_errors", snapshotComplete ? new JsonArray() : parseErrors);
        output.add("ignored_parse_errors",
                snapshotComplete ? parseErrors : new JsonArray());
        JsonArray ignoredDuplicates = new JsonArray();
        if(snapshotComplete)
            for(Long id : new java.util.TreeSet<>(duplicateIds))
                ignoredDuplicates.add(id);
        output.add("ignored_duplicate_tmp_ids", ignoredDuplicates);
        output.addProperty("semantics", "Command 740 op_type=1 field 6 lists owned photo-source tmp_ids; each tmp_id directly equals shot_cfg.Scene.lock_id and count > 0 means owned.");
        return output;
    }
}
