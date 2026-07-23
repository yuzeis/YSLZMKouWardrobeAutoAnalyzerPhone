package com.emanuelef.remote_capture.yka.business;

import com.emanuelef.remote_capture.yka.protocol.YkaProtocol;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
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

/** Evidence preserving business decoder. Unknown commands are never treated as wardrobe deltas. */
public final class YkaBusiness {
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
        List<YkaProtocol.CompactFrame> server = YkaProtocol.normalizeGameFrames(
                serverFrames == null ? Collections.emptyList() : serverFrames,
                DIRECT_COMMAND_IDS);
        List<YkaProtocol.CompactFrame> client = YkaProtocol.normalizeGameFrames(
                clientFrames == null ? Collections.emptyList() : clientFrames,
                DIRECT_COMMAND_IDS);
        JsonObject wardrobe = wardrobe(server, client);
        JsonObject lottery = lottery(server);
        JsonObject photo = photo(server);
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
        for (YkaProtocol.CompactFrame f : server) { String k=Long.toString(f.getTypeId()); counts.addProperty(k, counts.has(k)?counts.get(k).getAsInt()+1:1); }
        JsonObject protocol = new JsonObject(); protocol.add("game_message_counts", counts); root.add("protocol_decode", protocol);
        return root;
    }

    private static JsonObject wardrobe(List<YkaProtocol.CompactFrame> frames, List<YkaProtocol.CompactFrame> clients) {
        List<Batch> batches = new ArrayList<>(); Batch pending = null; int snapshots=0;
        List<YkaProtocol.CompactFrame> wardrobeMessages = new ArrayList<>();
        List<String> errors = new ArrayList<>();
        for (int ordinal = 0; ordinal < frames.size(); ordinal++) {
            YkaProtocol.CompactFrame f = frames.get(ordinal);
            long id=f.getTypeId();
            if (id==FASHION_INFO) {
                snapshots++; wardrobeMessages.add(f); if (pending==null) { pending=new Batch(); pending.startOrdinal=ordinal; } pending.fragments++;
                YkaProtocol.ProtobufParseResult p=YkaProtocol.parseProtobuf(f.getPayload());
                if (!p.isComplete()) { pending.complete=false; errors.add("576:"+p.getError()); }
                List<byte[]> raw=YkaProtocol.protobufBytes(p,2); String rev="current_field2";
                if (raw.isEmpty()) { raw=YkaProtocol.protobufBytes(p,4); rev="legacy_field4"; }
                pending.schema=rev;
                for (byte[] b:raw) { YkaProtocol.ProtobufParseResult d=YkaProtocol.parseProtobuf(b); Long idx=first(d,1); if(idx==null||!d.isComplete()){pending.complete=false; errors.add("576 detail"); continue;} pending.fashions.put(idx,fashionDetail(d,idx,FASHION_INFO)); }
                List<BigInteger> c=YkaProtocol.protobufVarints(p,32); pending.cursor=c.isEmpty()?0:signed(c.get(0));
                if (!c.isEmpty() && pending.cursor==0) { pending.terminal=true; pending.endOrdinal=ordinal; batches.add(pending); pending=null; }
            } else if (id==DIY_FASHION_DATA) { wardrobeMessages.add(f); }
            else if (id==ACTIVE_FASHION || id==FASHION_EXPIRE || id==FASHION_RENEW || id==FASHION_OBTAIN_SUIT) wardrobeMessages.add(f);
        }
        Batch selected=null; for(int i=batches.size()-1;i>=0;i--) if(batches.get(i).complete){selected=batches.get(i);break;}
        if(selected!=null) {
            YkaProtocol.CompactFrame latestDiy=null;
            for(YkaProtocol.CompactFrame frame:frames)
                if(frame.getTypeId()==DIY_FASHION_DATA) latestDiy=frame;
            if(latestDiy!=null) parseDiy(selected,latestDiy,errors);
        }
        Map<Long,JsonObject> fashions=new HashMap<>(); if(selected!=null) fashions.putAll(selected.fashions);
        JsonArray deltas=new JsonArray(); Set<Long> partialIds=new HashSet<>(); int inc=0, completeInc=0;
        boolean standardStatePartial;
        if(selected==null) {
            standardStatePartial=pending!=null || !batches.isEmpty();
        } else {
            standardStatePartial=pending!=null && pending.startOrdinal>selected.endOrdinal;
            for(Batch batch:batches)
                if(!batch.complete && batch.endOrdinal>selected.endOrdinal) standardStatePartial=true;
        }
        boolean statePartial=standardStatePartial || (selected!=null&&selected.diyPartial);
        if(selected!=null) for(int ordinal=0;ordinal<frames.size();ordinal++){YkaProtocol.CompactFrame f=frames.get(ordinal); long id=f.getTypeId(); if(ordinal<=selected.endOrdinal||id!=ACTIVE_FASHION&&id!=FASHION_EXPIRE&&id!=FASHION_RENEW&&id!=FASHION_OBTAIN_SUIT) continue;
            inc++; YkaProtocol.ProtobufParseResult p=YkaProtocol.parseProtobuf(f.getPayload()); JsonObject d=new JsonObject(); d.addProperty("command_id",id); d.addProperty("frame_offset",f.getOffset());
            if(id==FASHION_EXPIRE){Long idx=first(p,2); d.addProperty("operation","expire_candidate"); if(idx!=null){d.addProperty("fashion_index",idx);partialIds.add(idx);} statePartial=true; deltas.add(d); continue;}
            long field=id==FASHION_OBTAIN_SUIT?4:2; List<byte[]> raw=YkaProtocol.protobufBytes(p,field); if(id==FASHION_OBTAIN_SUIT&&first(p,2)!=null&&first(p,2)!=0) raw=Collections.emptyList();
            boolean bad=!p.isComplete()||raw.isEmpty(); for(byte[] b:raw){YkaProtocol.ProtobufParseResult q=YkaProtocol.parseProtobuf(b); Long idx=first(q,1); if(idx==null||!q.isComplete()||first(q,5)==null){bad=true;continue;} fashions.put(idx,fashionDetail(q,idx,id));}
            d.addProperty("operation","upsert"); if(bad){statePartial=true;} else {completeInc++;} deltas.add(d);
        }
        boolean ack=false; JsonArray ackCursors=new JsonArray(); List<YkaProtocol.CompactFrame> ackFrames=clients.isEmpty()?frames:clients; for(YkaProtocol.CompactFrame f:ackFrames) if(f.getTypeId()==FASHION_INFO_ACK){Long c=first(YkaProtocol.parseProtobuf(f.getPayload()),2); if(c!=null){ackCursors.add(c);if(c==0)ack=true;}}
        boolean snap=selected!=null; boolean complete=snap&&!statePartial&&selected.terminal; boolean standardComplete=snap&&!standardStatePartial&&selected.terminal; String status=!snap&&!wardrobeMessages.isEmpty()?"partial":!snap?"unobserved":statePartial?"partial":fashions.isEmpty()?"observed_absent":"observed_present";
        JsonObject out=new JsonObject(); out.addProperty("status",status); out.addProperty("snapshot_observed",snap); out.addProperty("snapshot_complete",complete); out.addProperty("terminal_cursor_seen",snap&&selected.terminal); out.addProperty("terminal_ack_seen",ack); out.add("ack_cursors",ackCursors);
        int completeBatches=0;for(Batch batch:batches)if(batch.complete)completeBatches++;
        out.addProperty("standard_wardrobe_complete",standardComplete&&ack); out.addProperty("full_wardrobe_complete",complete&&ack&&selected.diySeen&&!selected.diyPartial); out.addProperty("snapshot_messages",snapshots); out.addProperty("complete_snapshot_messages",completeBatches); out.addProperty("snapshot_fragments",selected==null?0:selected.fragments); out.addProperty("snapshot_schema_revision",selected==null?null:selected.schema); out.addProperty("incremental_messages",inc); out.addProperty("complete_incremental_messages",completeInc); out.addProperty("fashion_count",fashions.size());
        JsonArray fa=new JsonArray();int standardCount=0;for(Long k:new java.util.TreeSet<>(fashions.keySet())){JsonObject fashion=fashions.get(k);fa.add(fashion);if("standard".equals(fashion.get("kind").getAsString()))standardCount++;} out.add("fashions",fa); out.addProperty("standard_fashion_count",standardCount); out.addProperty("diy_fashion_count",selected==null?0:selected.diyCount);out.addProperty("diy_snapshot_observed",selected!=null&&selected.diySeen&&!selected.diyPartial);out.addProperty("diy_status",selected==null||!selected.diySeen?"unobserved":selected.diyPartial?"partial":selected.diyCount==0?"observed_absent":"observed_present"); out.add("deltas",deltas); JsonArray pi=new JsonArray(); for(Long k:partialIds)pi.add(k); out.add("partial_fashion_indices",pi); out.add("parse_errors",array(errors));
        JsonObject catalog=new JsonObject(); catalog.addProperty("status","unavailable"); catalog.addProperty("fashion_catalog_count",0); out.add("catalog",catalog); out.addProperty("semantics","Only 577/609/610/734 are incremental; partial captures never imply absence."); return out;
    }

    private static void parseDiy(Batch b,YkaProtocol.CompactFrame f,List<String> errors){YkaProtocol.ProtobufParseResult p=YkaProtocol.parseProtobuf(f.getPayload()); if(!p.isComplete()){b.diyPartial=true;errors.add("722:"+p.getError());} List<byte[]> raw=YkaProtocol.protobufBytes(p,2); for(byte[] x:raw){YkaProtocol.ProtobufParseResult d=YkaProtocol.parseProtobuf(x);Long id=first(d,3);if(id==null||!d.isComplete()){b.diyPartial=true;errors.add("722 detail");continue;} long idx=id|0x40000000L; b.fashions.put(idx,fashionDetail(d,idx,DIY_FASHION_DATA));b.diyCount++;} b.diySeen=true;}
    private static JsonObject fashionDetail(YkaProtocol.ProtobufParseResult p,long id,long command){JsonObject o=new JsonObject();o.addProperty("fashion_index",id);o.addProperty("kind",command==DIY_FASHION_DATA?"diy_instance":"standard");o.addProperty("entry_present",true);o.addProperty("owned",true);Long c=first(p,5);if(c!=null){o.addProperty("count",c);o.addProperty("ui_owned",c>0);}Long plates=first(p,3),mask=first(p,4),modeling=first(p,7),evolution=first(p,10);if(plates!=null)o.addProperty("unlocked_plate_count",plates);if(mask!=null)o.addProperty("unlocked_plate_mask",mask);if(modeling!=null)o.addProperty("modeling_unlock_mask",modeling);o.addProperty("evolution",evolution==null?0:evolution);o.addProperty("source_command",command);JsonArray fields=new JsonArray();for(YkaProtocol.ProtobufField f:p.getFields())fields.add(f.getNumber());o.add("observed_fields",fields);return o;}

    private static JsonObject lottery(List<YkaProtocol.CompactFrame> frames){JsonArray records=new JsonArray();Map<Long,JsonObject> pools=new TreeMap<>();Set<Long> dup=new HashSet<>();Set<String> snapshotSources=new HashSet<>();boolean seen=false,snapshot=false,draw=false,partial=false,error=false,amountsComplete=true;int drawCount=0,snapshotMessages=0;
        for(YkaProtocol.CompactFrame f:frames)if(f.getTypeId()==LUCKYDRAW_OPERATE_RE){seen=true;YkaProtocol.ProtobufParseResult p=YkaProtocol.parseProtobuf(f.getPayload());if(!p.isComplete()){partial=true;continue;}Long op=first(p,2),st=first(p,3),pool=first(p,4),req=first(p,5);if(st!=null&&st!=0){error=true;continue;}if(op!=null&&op==1){snapshot=true;snapshotMessages++;snapshotSources.add(evidenceSource(f));for(byte[] b:YkaProtocol.protobufBytes(p,7)){YkaProtocol.ProtobufParseResult q=YkaProtocol.parseProtobuf(b);Long id=first(q,1),amt=first(q,5);if(id==null||!q.isComplete()){partial=true;continue;}if(amt==null)amountsComplete=false;if(pools.containsKey(id))dup.add(id);JsonObject x=new JsonObject();x.addProperty("id",id);if(amt!=null)x.addProperty("amount",amt);pools.put(id,x);}}if(op!=null&&(op==2||op==4)){draw=true;RepeatedValues repeated=repeatedInt32(p,6);List<Long> vals=repeated.values;if(!repeated.complete){partial=true;continue;}if(vals.isEmpty())for(byte[] b:YkaProtocol.protobufBytes(p,6)){YkaProtocol.ProtobufParseResult q=YkaProtocol.parseProtobuf(b);Long rid=first(q,1),amt=first(q,5);if(rid!=null&&amt!=null){vals.add(rid);vals.add(amt);}}if(req==null||req<=0||vals.size()!=req*2){partial=true;continue;}JsonObject r=new JsonObject();r.addProperty("operation",op);if(pool!=null)r.addProperty("pool_id",pool);r.addProperty("requested_count",req);JsonArray rs=new JsonArray();for(int i=0;i<vals.size();i+=2){JsonObject z=new JsonObject();z.addProperty("type",vals.get(i));z.addProperty("id",vals.get(i+1));rs.add(z);}r.add("results",rs);records.add(r);drawCount+=req;}}
        boolean snapshotComplete=snapshot&&!partial&&!error&&dup.isEmpty()&&amountsComplete;String status=!seen?"unobserved":error&&!snapshot&&!draw?"observed_error":partial||!dup.isEmpty()?"partial":snapshot?(pools.isEmpty()?"observed_absent":"observed_present"):draw?"observed_present":"unobserved";JsonObject out=new JsonObject();out.addProperty("status",status);out.addProperty("snapshot_observed",snapshot);out.addProperty("draw_observed",draw);out.addProperty("snapshot_complete",snapshotComplete);out.add("records",records);JsonObject dc=metric(snapshotComplete?(pools.isEmpty()?"observed_absent":"observed_present"):status,pools.size());addEvidenceMetadata(dc,snapshotSources);dc.add("by_pool_id",new JsonObject());for(Map.Entry<Long,JsonObject> e:pools.entrySet())if(e.getValue().has("amount"))dc.getAsJsonObject("by_pool_id").add(Long.toString(e.getKey()),e.getValue().get("amount"));dc.addProperty("snapshot_complete",snapshotComplete);dc.addProperty("scope",snapshotComplete?"server_pool_snapshot":"capture_only");dc.addProperty("captured_draw_count",draw?drawCount:0);dc.addProperty("evidence_messages",snapshotMessages);JsonArray duplicatePoolIds=new JsonArray();for(Long id:new java.util.TreeSet<>(dup))duplicatePoolIds.add(id);dc.add("duplicate_pool_ids",duplicatePoolIds);dc.addProperty("completeness",snapshotComplete);if(snapshotComplete)dc.addProperty("source_field","gp_luckydraw_operate_re.pool_info.amount (protobuf field 5)");out.add("draw_count",dc);out.add("gacha_history",metric(draw?"observed_present":"unobserved",drawCount));JsonObject pp=metric(status,pools.size());pp.add("pools",new JsonArray());for(JsonObject x:pools.values())pp.getAsJsonArray("pools").add(x);pp.addProperty("duplicate_pool_ids",dup.size());pp.addProperty("completeness",snapshotComplete);out.add("pool_presence",pp);return out;}

    private static JsonObject photo(List<YkaProtocol.CompactFrame> frames){JsonArray records=new JsonArray();boolean seen=false,partial=false,error=false;for(YkaProtocol.CompactFrame f:frames)if(f.getTypeId()==PHOTO_INFO){seen=true;YkaProtocol.ProtobufParseResult p=YkaProtocol.parseProtobuf(f.getPayload());if(!p.isComplete()){partial=true;continue;}if(YkaProtocol.protobufBytes(p,3).isEmpty()){Long errorCode=first(p,3);if(errorCode!=null&&errorCode!=0){error=true;continue;}}Long flag=first(p,4);boolean recordComplete=flag==null||flag==0;if(!recordComplete)partial=true;JsonObject r=new JsonObject();JsonArray ids=new JsonArray(),decos=new JsonArray();for(long n:new long[]{2,3})for(byte[] b:YkaProtocol.protobufBytes(p,n)){YkaProtocol.ProtobufParseResult q=YkaProtocol.parseProtobuf(b);Long id=first(q,1);if(id==null||!q.isComplete()){partial=true;recordComplete=false;continue;}if(n==2)ids.add(id);else decos.add(id);}r.add("ids",ids);r.add("photo_ids",ids);r.add("photo_decos",decos);r.addProperty("partial_flag",flag==null?0:flag);r.addProperty("complete",recordComplete);records.add(r);}String st=!seen?"unobserved":error&&!partial?"observed_error":partial?"partial":"observed_present";JsonObject o=new JsonObject();o.addProperty("status",st);o.addProperty("completeness",seen&&!partial&&!error);o.addProperty("partial_flag",partial?1:0);o.add("records",records);o.addProperty("count",records.size());o.addProperty("semantics","Command 637 contains portrait/photo IDs and frame/decorations only; it is never used for background ownership.");return o;}

    private static RepeatedValues repeatedInt32(YkaProtocol.ProtobufParseResult p,long field){List<Long> out=new ArrayList<>();for(BigInteger x:YkaProtocol.protobufVarints(p,field))out.add(signed(x));boolean complete=true;for(byte[] b:YkaProtocol.protobufBytes(p,field)){int pos=0;while(pos<b.length){try{YkaProtocol.VarintRead r=YkaProtocol.readProtobufVarint(b,pos);out.add(signed(r.getValue()));pos=r.getNextOffset();}catch(Exception e){complete=false;break;}}}return new RepeatedValues(out,complete);}
    private static String evidenceSource(YkaProtocol.CompactFrame frame){String transport=frame.getTransport();int separator=transport.indexOf(':');return separator<0?transport:transport.substring(0,separator);}
    private static void addEvidenceMetadata(JsonObject target,Set<String> sourceSet){List<String> sources=new ArrayList<>(sourceSet);Collections.sort(sources);JsonArray values=new JsonArray();boolean anyCandidate=false,allCandidate=!sources.isEmpty();for(String source:sources){values.add(source);boolean candidate=source.endsWith("candidate");anyCandidate|=candidate;allCandidate&=candidate;}String level=sources.isEmpty()?"none":allCandidate?"candidate":anyCandidate?"mixed":sources.size()==1&&"direct".equals(sources.get(0))?"direct":"other";target.addProperty("evidence_level",level);target.add("evidence_sources",values);}
    private static Long first(YkaProtocol.ProtobufParseResult p,long f){List<BigInteger> a=YkaProtocol.protobufVarints(p,f);return a.isEmpty()?null:signed(a.get(0));}
    private static long signed(BigInteger v){long x=v.longValue()&0xffffffffL;return (x&0x80000000L)!=0?x-0x100000000L:x;}
    private static JsonObject metric(String status,int value){JsonObject o=new JsonObject();o.addProperty("status",status);o.addProperty("value",value);return o;}
    private static JsonArray array(List<String> xs){JsonArray a=new JsonArray();for(String s:xs)a.add(s);return a;}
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

        for(YkaProtocol.CompactFrame frame : frames) {
            if(frame.getTypeId() != PHOTO_OPERATE_RE)
                continue;
            observedFrames++;
            evidenceSources.add(evidenceSource(frame));
            YkaProtocol.ProtobufParseResult parsed = YkaProtocol.parseProtobuf(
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
                int position = 0;
                while(position < packed.length) {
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
        }

        boolean snapshotComplete = observedFrames == 1 && op1Frames == 1
                && completeFrames == 1 && duplicateIds.isEmpty()
                && parseErrors.size() == 0;
        JsonObject output = new JsonObject();
        output.addProperty("status", observedFrames == 0 ? "unobserved"
                : !snapshotComplete ? "partial"
                : recordCount == 0 ? "observed_absent" : "observed_present");
        addEvidenceMetadata(output, evidenceSources);
        output.addProperty("observed_frames", observedFrames);
        output.addProperty("complete_frames", completeFrames);
        output.addProperty("field6_value_count", field6ValueCount);
        output.addProperty("record_count", recordCount);
        JsonArray duplicates = new JsonArray();
        for(Long id : new java.util.TreeSet<>(duplicateIds)) duplicates.add(id);
        output.add("duplicate_tmp_ids", duplicates);
        output.addProperty("source_command", PHOTO_OPERATE_RE);
        output.addProperty("op_type", 1);
        output.addProperty("source_field", "gp_photo_operate_re.param3 (protobuf field 6 triples)");
        output.addProperty("snapshot_observed", op1Frames > 0);
        output.addProperty("snapshot_complete", snapshotComplete);
        output.addProperty("completeness", snapshotComplete);
        JsonArray ownedIds = new JsonArray();
        if(snapshotComplete && frameRecords.size() == 1) {
            for(JsonElement element : frameRecords.get(0).getAsJsonObject()
                    .getAsJsonArray("triples")) {
                JsonObject triple = element.getAsJsonObject();
                if(triple.get("count").getAsLong() > 0)
                    ownedIds.add(triple.get("tmp_id"));
            }
        }
        output.add("owned_tmp_ids", ownedIds);
        output.add("records", frameRecords);
        output.add("parse_errors", parseErrors);
        output.addProperty("semantics", "Command 740 op_type=1 field 6 lists owned photo-source tmp_ids; each tmp_id directly equals shot_cfg.Scene.lock_id and count > 0 means owned.");
        return output;
    }
}
