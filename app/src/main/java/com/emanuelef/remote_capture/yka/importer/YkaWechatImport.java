package com.emanuelef.remote_capture.yka.importer;

import com.google.gson.*;
import com.emanuelef.remote_capture.yka.pipeline.YkaCompatibilityMode;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

/** Strict producer/validator for the catalog-driven WeChat mini-program import format. */
public final class YkaWechatImport {
    public static final long MAX_SAFE_INTEGER = 9_007_199_254_740_991L;
    private static final Set<Integer> STATUS = new HashSet<>(Arrays.asList(0,1,2,3,4,5,6,7,8,9,10));
    private static final Set<String> VERIFIED = new HashSet<>(Arrays.asList("verified","high","manual_confirmed"));
    private static final Set<String> OBSERVED = new HashSet<>(Arrays.asList("observed_present", "observed_absent"));
    private static final Set<String> DRAW_EVIDENCE_LEVELS = new HashSet<>(Arrays.asList("direct", "candidate", "mixed"));
    private static final String DRAW_SOURCE_FIELD = "gp_luckydraw_operate_re.pool_info.amount (protobuf field 5)";
    private static final int COORD_SCALE = 1_000_000;
    private YkaWechatImport() {}

    public static final class ImportDataError extends IllegalArgumentException {
        public ImportDataError(String message) { super(message); }
    }
    public static final class ImportRecord {
        public final String key; public final long drawCount; public final int status;
        public final boolean background; public final List<Integer> points;
        public ImportRecord(String key,long drawCount,int status,boolean background,List<Integer> points) {
            this.key=key; this.drawCount=drawCount; this.status=status; this.background=background;
            this.points=points==null?Collections.emptyList():Collections.unmodifiableList(new ArrayList<>(points));
        }
        public JsonArray row() {
            JsonArray a=new JsonArray(); a.add(key); a.add(drawCount);
            if (background) return a;
            a.add(status); if (!points.isEmpty()) { a.add(""); JsonArray p=new JsonArray(); for(int n:points)p.add(n); a.add(p); }
            return a;
        }
    }
    public static final class ImportResult {
        public final String code; public final List<ImportRecord> records; public final List<String> warnings;
        public ImportResult(String code,List<ImportRecord> records,List<String> warnings){this.code=code;this.records=records;this.warnings=warnings;}
    }
    private static final class Pool { String key; boolean bg; JsonObject o; Pool(String k,boolean b,JsonObject x){key=k;bg=b;o=x;} }
    private static final class LoadedCatalog {
        final JsonObject root;
        final List<Pool> pools;
        LoadedCatalog(JsonObject r,List<Pool> p){root=r;pools=p;}
    }
    private static final class FashionRecord { Integer plates, mask, evolution; FashionRecord(Integer p,Integer m,Integer e){plates=p;mask=m;evolution=e;} }

    public static List<Pool> loadPoolCatalog(String json) {
        return loadCatalog(json).pools;
    }
    private static LoadedCatalog loadCatalog(String json) {
        JsonObject root=obj(JsonParser.parseString(json),"catalog root");
        if (root.get("schema_version")==null || root.get("pools")==null) throw err("卡池目录缺少 pools");
        long schema = num(root.get("schema_version"), 2, 5, "schema_version");
        JsonArray a=arr(root.get("pools"),"pools");
        long declaredPoolCount=num(root.get("pool_count"),1,MAX_SAFE_INTEGER,"pool_count");
        if(declaredPoolCount!=a.size())throw err("卡池目录 pool_count 与 pools 不一致");
        Set<String> seen=new HashSet<>(); Set<Long> seenSceneIds=new HashSet<>(); Set<Long> seenShotIds=new HashSet<>(); List<Pool> out=new ArrayList<>();
        for(JsonElement e:a){
            JsonObject p=obj(e,"pool"); String k=str(p.get("key"),"key");
            if(k.isEmpty()||!seen.add(k))throw err("卡池 key 重复或为空："+k);
            if(isBg(p)) {
                JsonArray scenes=arr(p.get("scene_ids"),"scene_ids"); Set<Long> localScenes=new HashSet<>();
                for(JsonElement id:scenes){ long value=num(id,1,Integer.MAX_VALUE,"scene_id"); if(!localScenes.add(value)||!seenSceneIds.add(value))throw err("背景 scene_ids 重复："+k); }
                JsonArray ids=arr(p.get("shot_src_ids"),"shot_src_ids"); Set<Long> localShotIds=new HashSet<>();
                for(JsonElement id:ids){ long value=num(id,1,Integer.MAX_VALUE,"shot_src_id"); if(!localShotIds.add(value)||!seenShotIds.add(value))throw err("背景 shot_src_ids 重复："+k); }
                boolean unavailable;
                if(!p.has("unavailable_in_installed_version") || p.get("unavailable_in_installed_version").isJsonNull()) unavailable=false;
                else { if(!p.get("unavailable_in_installed_version").isJsonPrimitive() || !p.getAsJsonPrimitive("unavailable_in_installed_version").isBoolean()) throw err("背景版本可用性标记无效："+k); unavailable=p.get("unavailable_in_installed_version").getAsBoolean(); }
                if(schema>=5&&!unavailable){
                    JsonObject evidence=obj(p.get("mapping_evidence"),"mapping_evidence");
                    JsonArray evidenceIds=arr(evidence.get("source_lock_ids"),"mapping_evidence.source_lock_ids");
                    if(evidenceIds.size()!=ids.size())throw err("背景映射证据数量不一致："+k);
                    for(int i=0;i<ids.size();i++) if(num(evidenceIds.get(i),1,Integer.MAX_VALUE,"source_lock_id")!=num(ids.get(i),1,Integer.MAX_VALUE,"shot_src_id")) throw err("背景映射证据与 shot_src_ids 不一致："+k);
                }
                if(unavailable ? (!scenes.isEmpty()||!ids.isEmpty()) : (!VERIFIED.contains(primitive(p,"mapping_confidence")) || scenes.isEmpty() || ids.isEmpty())) throw err("背景场景映射无效："+k);
            }
            out.add(new Pool(k,isBg(p),p));
        }
        return new LoadedCatalog(root,out);
    }
    public static void validateImportCode(String code) { validateImportCode(code,null,true); }
    public static void validateImportCode(String code, Set<String> knownPoolKeys, Set<String> knownBackgroundKeys, boolean requireAllKnownKeys) {
        validateImportCode(code, knownPoolKeys, requireAllKnownKeys);
        if (knownBackgroundKeys == null) return;
        JsonArray rows = arr(JsonParser.parseString(code), "导入码根节点");
        for (JsonElement element : rows) {
            JsonArray row = element.getAsJsonArray(); String key = row.get(0).getAsString();
            boolean backgroundRow = row.size() == 2;
            if (backgroundRow != knownBackgroundKeys.contains(key)) throw err("普通/背景行类型与目录不一致：" + key);
        }
    }
    public static void validateImportCode(String code, Set<String> knownKeys, boolean requireAll) {
        JsonElement root; try { root=JsonParser.parseString(code); } catch(RuntimeException e){throw err("导入码不是有效 JSON");}
        JsonArray rows=arr(root,"导入码根节点"); Set<String> seen=new HashSet<>();
        for(int i=0;i<rows.size();i++){
            JsonArray r=arr(rows.get(i),"第"+(i+1)+"行"); if(r.size()!=2&&r.size()!=3&&r.size()!=5)throw err("第"+(i+1)+"行结构无效");
            String k=str(r.get(0),"卡池 key"); if(!seen.add(k))throw err("卡池重复："+k); if(knownKeys!=null&&!knownKeys.contains(k))throw err("未知卡池："+k);
            long count=num(r.get(1),0,MAX_SAFE_INTEGER,"抽数");
            if(r.size()==2){ if(count!=0&&count!=1)throw err("背景所有权必须为0/1"); }
            else { long s=num(r.get(2),0,10,"状态"); if(!STATUS.contains((int)s))throw err("状态超出范围"); if(r.size()==5){if(!"".equals(str(r.get(3),"备注")))throw err("备注必须为空"); JsonArray p=arr(r.get(4),"坐标"); if(p.size()<2||p.size()%2!=0)throw err("坐标必须为偶数项"); for(JsonElement x:p)num(x,Integer.MIN_VALUE,Integer.MAX_VALUE,"坐标");}}
        }
        if(requireAll&&knownKeys!=null&&!seen.containsAll(knownKeys))throw err("导入码未覆盖全部卡池");
    }
    public static ImportResult generateImportCodeFromReport(JsonObject report,String catalogJson){return generateImportCodeFromReport(report,catalogJson,261,null,false);}
    public static ImportResult generateImportCodeFromReport(String reportJson, String catalogJson) {
        return generateImportCodeFromReport(obj(JsonParser.parseString(reportJson), "report"), catalogJson);
    }
    public static ImportResult generateImportCodeFromReport(JsonObject report, String catalogJson, boolean compatibilityMode) {
        JsonObject projected = YkaCompatibilityMode.apply(report, compatibilityMode);
        if (isProjectedCompatibilityReport(projected)) {
            LoadedCatalog catalog = loadCatalog(catalogJson);
            return generateCompatibility(projected, catalog, 261);
        }
        return generateImportCodeFromReport(projected, catalogJson, 261, null, false);
    }
    /** Consumes a report already projected by YkaCompatibilityMode without re-applying it. */
    public static ImportResult generateImportCodeFromProjectedCompatibilityReport(
            JsonObject projectedReport, String catalogJson) {
        if (!isProjectedCompatibilityReport(projectedReport))
            throw err("projected compatibility report is required");
        if (!"readable".equals(primitive(projectedReport,"analysis_status"))
                || !bool(projectedReport,"export_allowed"))
            throw err("报告未通过可读性与导出门槛，拒绝生成");
        LoadedCatalog catalog = loadCatalog(catalogJson);
        return generateCompatibility(projectedReport, catalog, 261);
    }
    /** allowPartial only maps unresolved pool status to 0; it never bypasses report evidence gates. */
    public static ImportResult generateImportCodeFromReport(JsonObject report,String catalogJson,int width,Map<String,Boolean> backgroundOwnership,boolean allowPartial){
        if(width<120||width>1200)throw err("详情图宽度必须在120到1200之间");
        if(backgroundOwnership!=null)throw err("外部背景所有权映射已禁用；必须使用命令740场景锁快照");
        if(!"readable".equals(primitive(report,"analysis_status"))||!bool(report,"export_allowed"))
            throw err("报告未通过可读性与导出门槛，拒绝生成");
        LoadedCatalog catalog=loadCatalog(catalogJson);
        return generateImportCodeFromReport(report,catalog,width,allowPartial);
    }
    private static ImportResult generateImportCodeFromReport(JsonObject report,LoadedCatalog catalog,int width,boolean allowPartial){
        List<Pool> pools=catalog.pools;
        JsonObject cov=obj(report.get("data_coverage"),"data_coverage");
        JsonObject wardrobe=obj(cov.get("wardrobe_presence"),"wardrobe_presence");
        if(!OBSERVED.contains(primitive(wardrobe,"status"))||!bool(wardrobe,"snapshot_complete")||!bool(wardrobe,"standard_wardrobe_complete"))
            throw err("576标准衣柜快照不完整，拒绝生成");
        JsonObject game=obj(catalog.root.get("game_catalog"),"game_catalog");
        String sha=str(game.get("sha256"),"catalog sha256");
        long catalogCount=num(game.get("fashion_catalog_count"),1,MAX_SAFE_INTEGER,"catalog count");
        JsonObject wardrobeCatalog=obj(wardrobe.get("catalog"),"wardrobe catalog");
        if(!"loaded".equals(primitive(wardrobeCatalog,"status")))throw err("报告的游戏服装目录未成功加载");
        String reportSha=firstString(wardrobeCatalog,"sha256","catalog_sha256");
        if(reportSha==null||!sha.equalsIgnoreCase(reportSha))throw err("游戏服装目录 SHA 缺失或不匹配");
        long reportCatalogCount=catalogCount(wardrobeCatalog);
        if(reportCatalogCount!=catalogCount)throw err("服装目录数量不匹配");
        Set<Long> shotIds=shotSnapshotIds(cov.get("shot_src_unlocks"));
        List<String> warnings=new ArrayList<>();
        Map<String,Long> draws=drawCounts(cov,pools,warnings);
        Map<Long,FashionRecord> fashionRecords=new HashMap<>();
        Set<Long> owned=ownedIds(wardrobe,fashionRecords);
        long expectedOwned=num(wardrobe.get("standard_fashion_count"),0,MAX_SAFE_INTEGER,"标准衣柜数量");
        if(owned.size()!=expectedOwned)throw err("衣柜数量自检失败：列表 "+owned.size()+"，报告摘要 "+expectedOwned);
        if(expectedOwned>catalogCount)throw err("标准衣柜数量超过服装目录总数");
        if("observed_absent".equals(primitive(wardrobe,"status"))&&expectedOwned!=0)throw err("空衣柜状态与服装列表冲突");
        List<ImportRecord> records=new ArrayList<>();
        for(Pool p:pools){ if(p.bg){boolean own=false; if(!(p.o.has("unavailable_in_installed_version")&&p.o.get("unavailable_in_installed_version").getAsBoolean())) {if(shotIds!=null)own=matchesOwnedByCatalogIds(shotIds,p.o,"shot_src_ids"); else throw err("命令740背景资源快照不完整，拒绝把未知所有权写成未拥有");} records.add(new ImportRecord(p.key,own?1:0,0,true,null)); continue; }
            boolean known=p.o.has("mapping_confidence")&&VERIFIED.contains(p.o.get("mapping_confidence").getAsString()); boolean main=mainItemOwned(p.o,owned); boolean metadata=statusMetadataComplete(p.o); Integer status=null; if(main&&metadata) status=inferPoolStatus(p.o,owned,fashionRecords,fullSetOwned(p.o,owned)); else if(!main&&known) status=0; if(status==null&&!allowPartial)throw err("普通池状态无法确定："+p.key); if(status==null){status=0; warnings.add("状态未确定，保守输出0："+p.key);} List<Integer> pts=markCoordinates(p.o,owned,width); records.add(new ImportRecord(p.key,draws.containsKey(p.key)?draws.get(p.key):0,status,false,pts)); }
        JsonArray rows=new JsonArray(); for(ImportRecord r:records)rows.add(r.row()); String code=rows.toString(); validateImportCode(code,new HashSet<>(keys(pools)),true); return new ImportResult(code,records,warnings);
    }
    private static boolean isProjectedCompatibilityReport(JsonObject report) {
        if (report == null || !report.has("compatibility_mode")
                || !report.get("compatibility_mode").isJsonObject())
            return false;
        JsonObject marker = report.getAsJsonObject("compatibility_mode");
        return marker.has("enabled") && marker.get("enabled").isJsonPrimitive()
                && marker.getAsJsonPrimitive("enabled").isBoolean()
                && marker.get("enabled").getAsBoolean()
                && marker.has("applied") && marker.get("applied").isJsonPrimitive()
                && marker.getAsJsonPrimitive("applied").isBoolean();
    }
    private static ImportResult generateCompatibility(JsonObject report, LoadedCatalog catalog, int width) {
        if(width<120||width>1200)throw err("详情图宽度必须在120到1200之间");
        List<Pool> pools=catalog.pools;
        JsonObject verdict=report.has("verdict")&&report.get("verdict").isJsonObject()?report.getAsJsonObject("verdict"):new JsonObject();
        if(!"readable".equals(primitive(report,"analysis_status"))||!bool(report,"export_allowed")||verdict.has("blockers")&&verdict.getAsJsonArray("blockers").size()>0)throw err("报告仍包含不可放宽的阻断项");
        JsonObject cov=obj(report.get("data_coverage"),"data_coverage"); JsonObject wardrobe=obj(cov.get("wardrobe_presence"),"wardrobe_presence");
        JsonObject gameCatalog=obj(catalog.root.get("game_catalog"),"game_catalog");
        JsonObject wc=wardrobe.has("catalog")&&wardrobe.get("catalog").isJsonObject()?wardrobe.getAsJsonObject("catalog"):null;
        if(wc==null||!"loaded".equals(primitive(wc,"status")))throw err("报告的游戏服装目录未成功加载");
        String expectedSha=firstString(gameCatalog,"sha256");
        String reportSha=firstString(wc,"sha256","catalog_sha256");
        if(expectedSha==null||reportSha==null||!expectedSha.equalsIgnoreCase(reportSha))throw err("游戏服装目录 SHA 缺失或不匹配");
        if(catalogCount(wc)!=catalogCount(gameCatalog))throw err("服装目录数量不匹配");
        List<String> warnings=new ArrayList<>(); warnings.add("兼容模式：缺失或冲突的衣柜值按0输出；冲突采用最后一个成功解析值。");
        Map<String,Long> draws=drawCountsCompatibility(cov,pools,warnings);
        Map<Long,FashionRecord> fashionRecords=new HashMap<>(); Set<Long> owned=ownedIdsCompatibility(wardrobe,fashionRecords,warnings); Set<Long> shotIds=shotSnapshotIdsCompatibility(cov.get("shot_src_unlocks"),warnings);
        List<ImportRecord> records=new ArrayList<>();
        for(Pool p:pools){
            if(p.bg){boolean own=shotIds!=null&&matchesOwnedByCatalogIds(shotIds,p.o,"shot_src_ids");records.add(new ImportRecord(p.key,own?1:0,0,true,null));continue;}
            int status=0; try{if(mainItemOwned(p.o,owned)&&statusMetadataComplete(p.o))status=inferPoolStatus(p.o,owned,fashionRecords,fullSetOwned(p.o,owned));}catch(RuntimeException ignored){}
            List<Integer> points;try{points=markCoordinates(p.o,owned,width);}catch(RuntimeException ignored){points=Collections.emptyList();}
            records.add(new ImportRecord(p.key,draws.containsKey(p.key)?draws.get(p.key):0,status,false,points));
        }
        JsonArray rows=new JsonArray();for(ImportRecord r:records)rows.add(r.row());String code=rows.toString();validateImportCode(code,new HashSet<>(keys(pools)),true);return new ImportResult(code,records,warnings);
    }
    private static long catalogCount(JsonObject catalog){
        JsonElement e=catalog.has("fashion_catalog_count")?catalog.get("fashion_catalog_count"):catalog.get("catalog_fashion_count");
        return num(e,1,MAX_SAFE_INTEGER,"服装目录数量");
    }
    private static Map<String,Long> drawCounts(JsonObject coverage,List<Pool> pools,List<String> warnings){
        JsonObject companion=coverage.has("pool_presence")&&coverage.get("pool_presence").isJsonObject()?coverage.getAsJsonObject("pool_presence"):null;
        JsonElement raw=coverage.get("draw_count");
        if(raw==null||raw.isJsonNull()){
            rejectDrawConflict(companion);
            warnings.add("未观测到737服务器抽数快照；普通池抽数保留0，这不代表实际抽数为0。");
            return Collections.emptyMap();
        }
        JsonObject draw=obj(raw,"draw_count");
        String status=primitive(draw,"status");
        rejectDrawConflict(draw); rejectDrawConflict(companion);
        if("partial".equals(status)||"observed_error".equals(status)||"instrumentation_unreadable".equals(status))
            throw err("737抽数证据截断或解析冲突，拒绝生成");
        boolean complete=bool(draw,"snapshot_complete");
        if(!complete){
            if(bool(draw,"snapshot_observed")||"server_pool_snapshot".equals(primitive(draw,"scope")))
                throw err("737服务器快照已出现但不完整，拒绝生成");
            if(status!=null&&!"unobserved".equals(status)&&!OBSERVED.contains(status))throw err("737抽数状态无效："+status);
            warnings.add("未取得结构完整的737服务器抽数快照；普通池抽数保留0，这不代表实际抽数为0。");
            return Collections.emptyMap();
        }
        if(!OBSERVED.contains(status)||!"server_pool_snapshot".equals(primitive(draw,"scope")))
            throw err("完整737抽数快照的状态或范围无效");
        if(draw.has("completeness")&&!bool(draw,"completeness"))throw err("737抽数快照完整性自检失败");
        validateDrawEvidence(draw);
        JsonObject byId=obj(draw.get("by_pool_id"),"draw_count.by_pool_id");
        Map<String,Long> canonicalById=countMap(byId,"by_pool_id",true);
        Long observed=optionalCount(draw,"observed_pool_count","value");
        if(observed!=null&&observed!=canonicalById.size())throw err("737抽数卡池数量自检失败");
        if("observed_absent".equals(status)&&!canonicalById.isEmpty())throw err("空737抽数快照不应包含卡池数据");
        if("observed_present".equals(status)&&canonicalById.isEmpty())throw err("737抽数状态与空快照冲突");
        if("observed_absent".equals(status)) return Collections.emptyMap();

        Map<String,List<String>> keysById=new HashMap<>(); Set<String> ordinaryKeys=new HashSet<>();
        for(Pool pool:pools){
            if(pool.bg)continue;
            ordinaryKeys.add(pool.key);
            if(pool.o.has("lottery_pool_id")&&!pool.o.get("lottery_pool_id").isJsonNull()){
                long id=num(pool.o.get("lottery_pool_id"),1,MAX_SAFE_INTEGER,"卡池目录 lottery_pool_id");
                keysById.computeIfAbsent(Long.toString(id),ignored->new ArrayList<>()).add(pool.key);
            }
        }
        Map<String,Long> expectedByKey=new HashMap<>();
        Map<String,Long> expectedUnmappedById=new HashMap<>();
        for(Map.Entry<String,Long> e:canonicalById.entrySet()){
            List<String> mapped=keysById.get(e.getKey());
            if(mapped==null){
                expectedUnmappedById.put(e.getKey(),e.getValue());
                warnings.add("737抽数池 ID "+e.getKey()+" 不在"+pools.size()+"行目录中，未写入导入码；原始值为 "+e.getValue()+"。");
                continue;
            }
            for(String key:mapped)expectedByKey.put(key,e.getValue());
        }
        if(draw.has("by_pool_key")){
            Map<String,Long> reported=countMap(obj(draw.get("by_pool_key"),"draw_count.by_pool_key"),"by_pool_key",false);
            if(!ordinaryKeys.containsAll(reported.keySet()))throw err("抽数证据包含当前卡池目录不存在的 key");
            if(!reported.equals(expectedByKey))throw err("报告抽数映射与当前卡池目录不一致");
        }
        if(draw.has("unmapped_by_pool_id")){
            Map<String,Long> reported=countMap(obj(draw.get("unmapped_by_pool_id"),"draw_count.unmapped_by_pool_id"),"unmapped_by_pool_id",true);
            if(!reported.equals(expectedUnmappedById))throw err("报告未映射抽数与服务器快照不一致");
        } else if(!expectedUnmappedById.isEmpty())throw err("报告缺少未映射抽数明细");
        if(draw.has("pool_id_to_key_catalog")){
            JsonObject summary=obj(draw.get("pool_id_to_key_catalog"),"pool_id_to_key_catalog");
            if(!"loaded".equals(primitive(summary,"status"))||num(summary.get("mapped_pool_count"),0,MAX_SAFE_INTEGER,"mapped_pool_count")!=expectedByKey.size()||num(summary.get("unmapped_pool_count"),0,MAX_SAFE_INTEGER,"unmapped_pool_count")!=expectedUnmappedById.size())
                throw err("737抽数目录映射摘要自检失败");
        }
        int ordinary=pools.size(); for(Pool pool:pools)if(pool.bg)ordinary--;
        warnings.add("已从完整737服务器快照写入 "+expectedByKey.size()+"/"+ordinary+" 个普通池抽数；其余普通池保留0。");
        return expectedByKey;
    }
    private static void rejectDrawConflict(JsonObject evidence){
        if(evidence==null)return;
        String status=primitive(evidence,"status");
        if("partial".equals(status)||"observed_error".equals(status)||"instrumentation_unreadable".equals(status))throw err("737抽数证据截断或解析冲突，拒绝生成");
        if(nonEmpty(evidence.get("duplicate_pool_ids"))||nonEmpty(evidence.get("conflicts"))||nonEmpty(evidence.get("parse_errors")))throw err("737抽数证据包含重复或冲突，拒绝生成");
    }
    private static void validateDrawEvidence(JsonObject draw){
        String level=primitive(draw,"evidence_level");
        if(!DRAW_EVIDENCE_LEVELS.contains(level))throw err("完整737抽数快照的证据级别无效："+level);
        JsonArray sourceArray=arr(draw.get("evidence_sources"),"evidence_sources");
        if(sourceArray.size()==0)throw err("完整737抽数快照的证据来源无效");
        Set<String> sources=new HashSet<>();
        for(JsonElement element:sourceArray){String source=str(element,"evidence source");if(source.isEmpty())throw err("完整737抽数快照的证据来源无效");sources.add(source);}
        int candidate=0;for(String source:sources)if(source.endsWith("candidate"))candidate++;
        String derived=candidate==sources.size()?"candidate":candidate>0?"mixed":sources.size()==1&&sources.contains("direct")?"direct":"other";
        if(!level.equals(derived))throw err("完整737抽数快照的证据级别与来源不一致");
        if(!DRAW_SOURCE_FIELD.equals(primitive(draw,"source_field")))throw err("完整737抽数快照的来源字段无效");
        if(num(draw.get("evidence_messages"),1,MAX_SAFE_INTEGER,"evidence_messages")!=1)throw err("抽数导入只接受单个结构完整的737响应");
        JsonArray duplicates=arr(draw.get("duplicate_pool_ids"),"duplicate_pool_ids");
        if(duplicates.size()!=0)throw err("完整737抽数快照包含重复卡池 ID");
    }
    private static void validateShotEvidence(JsonObject shot){
        String status=primitive(shot,"status");
        long observedFrames=num(shot.get("observed_frames"),1,MAX_SAFE_INTEGER,
                "shot observed_frames");
        long completeFrames=num(shot.get("complete_frames"),1,MAX_SAFE_INTEGER,
                "shot complete_frames");
        long ignoredFrames=shot.has("ignored_frames")
                ? num(shot.get("ignored_frames"),0,MAX_SAFE_INTEGER,
                        "shot ignored_frames")
                : observedFrames-1;
        if((!"observed_present".equals(status)&&!"observed_absent".equals(status))
                ||!bool(shot,"snapshot_observed")||!bool(shot,"snapshot_complete")
                ||!bool(shot,"completeness")
                ||num(shot.get("source_command"),740,740,"shot source_command")!=740
                ||num(shot.get("op_type"),1,1,"shot op_type")!=1
                ||completeFrames>observedFrames
                ||ignoredFrames!=observedFrames-1)
            throw err("740背景资源快照不完整");
        if(!"gp_photo_operate_re.param3 (protobuf field 6 triples)".equals(
                primitive(shot,"source_field")))
            throw err("740背景资源快照来源字段无效");
        JsonArray evidenceSources=arr(shot.get("evidence_sources"),"shot evidence_sources");
        if(evidenceSources.size()==0||primitive(shot,"evidence_level")==null)
            throw err("740背景资源快照证据来源无效");
        if(nonEmpty(shot.get("duplicate_tmp_ids"))||nonEmpty(shot.get("parse_errors")))
            throw err("740背景资源快照包含重复或解析错误");

        JsonArray frames=arr(shot.get("records"),"shot_src_unlocks.records");
        if(frames.size()!=1)throw err("740背景资源快照帧数无效");
        JsonObject frame=obj(frames.get(0),"shot frame");
        if(!bool(frame,"complete")||bool(frame,"field6_error")
                ||num(frame.get("frame_offset"),0,MAX_SAFE_INTEGER,
                        "frame offset")<0
                ||num(frame.get("source_command"),740,740,"frame source_command")!=740
                ||num(frame.get("source_field"),6,6,"frame source_field")!=6
                ||num(frame.get("op_type"),1,1,"frame op_type")!=1)
            throw err("740背景资源快照帧不完整");
        if(frame.has("errcode")&&!frame.get("errcode").isJsonNull()
                &&num(frame.get("errcode"),0,0,"frame errcode")!=0)
            throw err("740背景资源快照返回错误");

        JsonArray triples=arr(frame.get("triples"),"shot frame triples");
        long expectedValues=Math.multiplyExact((long)triples.size(),3L);
        if(num(frame.get("field6_value_count"),0,MAX_SAFE_INTEGER,
                "frame field6_value_count")!=expectedValues
                ||num(shot.get("field6_value_count"),0,MAX_SAFE_INTEGER,
                "shot field6_value_count")!=expectedValues
                ||num(shot.get("record_count"),0,MAX_SAFE_INTEGER,
                "shot record_count")!=triples.size())
            throw err("740背景资源快照数量摘要不一致");
        Set<Long> ids=new HashSet<>();Set<Long> owned=new HashSet<>();
        for(JsonElement element:triples){JsonObject triple=obj(element,"shot triple");long id=num(triple.get("tmp_id"),1,Integer.MAX_VALUE,"tmp_id");long count=num(triple.get("count"),0,Integer.MAX_VALUE,"count");num(triple.get("unlock_time"),0,Integer.MAX_VALUE,"unlock_time");if(!ids.add(id))throw err("740背景资源 ID 重复");if(count>0)owned.add(id);}
        JsonArray reportedOwned=arr(shot.get("owned_tmp_ids"),"owned_tmp_ids");Set<Long> ownedSummary=new HashSet<>();for(JsonElement element:reportedOwned)if(!ownedSummary.add(num(element,1,Integer.MAX_VALUE,"owned tmp_id")))throw err("740背景资源拥有摘要重复");if(!ownedSummary.equals(owned))throw err("740背景资源拥有摘要不一致");
        if(("observed_absent".equals(status))!=triples.isEmpty())
            throw err("740背景资源快照状态与记录冲突");
    }
    private static boolean nonEmpty(JsonElement e){
        if(e==null||e.isJsonNull())return false;
        if(e.isJsonArray())return e.getAsJsonArray().size()>0;
        if(e.isJsonObject())return e.getAsJsonObject().size()>0;
        if(e.isJsonPrimitive()&&e.getAsJsonPrimitive().isNumber())return num(e,0,MAX_SAFE_INTEGER,"冲突计数")!=0;
        if(e.isJsonPrimitive()&&e.getAsJsonPrimitive().isBoolean())return e.getAsBoolean();
        throw err("737抽数冲突字段无效");
    }
    private static Map<String,Long> countMap(JsonObject object,String label,boolean numericKeys){
        Map<String,Long> out=new HashMap<>();
        for(Map.Entry<String,JsonElement> e:object.entrySet()){
            String key=e.getKey(); if(key.isEmpty())throw err("抽数证据的 "+label+" 包含空 key");
            if(numericKeys){long id;try{id=Long.parseLong(key);}catch(NumberFormatException x){throw err("抽数证据包含无效卡池 ID："+key);}if(id<=0||!Long.toString(id).equals(key))throw err("抽数证据包含无效卡池 ID："+key);}
            out.put(key,num(e.getValue(),0,MAX_SAFE_INTEGER,"抽数"));
        }
        return out;
    }
    private static Long optionalCount(JsonObject o,String...keys){for(String key:keys)if(o.has(key))return num(o.get(key),0,MAX_SAFE_INTEGER,key);return null;}
    private static Set<Long> ownedIds(JsonObject w,Map<Long,FashionRecord> records){
        JsonArray a=arr(w.get("fashions"),"wardrobe fashions"); Set<Long>s=new HashSet<>();
        for(JsonElement e:a){
            JsonObject o=obj(e,"fashion"); if(o.has("kind")&&!"standard".equals(primitive(o,"kind")))continue; if(!bool(o,"owned")||!bool(o,"ui_owned"))continue;
            String k=firstString(o,"fashion_index","fashion_id"); long id; try{id=Long.parseLong(k==null?"":k);}catch(NumberFormatException x){throw err("标准衣柜服装 ID 无效");}
            if(id<=0||!s.add(id))throw err("标准衣柜服装 ID 重复或无效："+id);
            records.put(id,new FashionRecord(intOrNull(o,"unlocked_plate_count"),intOrNull(o,"unlocked_plate_mask"),intOrNull(o,"evolution")));
        }
        return s;
    }
    private static Set<Long> ownedIdsCompatibility(JsonObject w,Map<Long,FashionRecord> records,List<String> warnings){
        Set<Long> out=new LinkedHashSet<>(); JsonElement raw=w.get("fashions");
        if(raw==null||!raw.isJsonArray()){warnings.add("衣柜服装列表缺失，普通池状态按0输出。");return out;}
        for(JsonElement e:raw.getAsJsonArray()){
            if(!e.isJsonObject())continue; JsonObject o=e.getAsJsonObject(); if(o.has("kind")&&!"standard".equals(primitive(o,"kind")))continue;
            if(!booleanPrimitive(o,"owned")||!booleanPrimitive(o,"ui_owned"))continue; String k=firstString(o,"fashion_index","fashion_id"); long id;
            try{id=Long.parseLong(k==null?"":k);}catch(RuntimeException ignored){continue;} if(id<=0)continue;
            if(bool(o,"owned")&&bool(o,"ui_owned")){
                out.remove(id); out.add(id); records.put(id,new FashionRecord(intOrNull(o,"unlocked_plate_count"),intOrNull(o,"unlocked_plate_mask"),intOrNull(o,"evolution")));
            }else{
                out.remove(id); records.remove(id);
            }
        }
        return out;
    }
    private static Map<String,Long> drawCountsCompatibility(JsonObject coverage,List<Pool> pools,List<String> warnings){
        JsonElement raw=coverage.get("draw_count"); if(raw==null||!raw.isJsonObject()){warnings.add("未观测到抽数快照，抽数按0输出。");return Collections.emptyMap();}
        JsonObject draw=raw.getAsJsonObject(); Map<String,Long> out=new LinkedHashMap<>();
        Map<String,List<String>> keysById=new LinkedHashMap<>(); Set<String> knownKeys=new HashSet<>();
        for(Pool pool:pools){
            if(pool.bg)continue; knownKeys.add(pool.key);
            if(pool.o.has("lottery_pool_id")&&!pool.o.get("lottery_pool_id").isJsonNull()){
                try{long id=num(pool.o.get("lottery_pool_id"),1,MAX_SAFE_INTEGER,"卡池目录 lottery_pool_id");keysById.computeIfAbsent(Long.toString(id),ignored->new ArrayList<>()).add(pool.key);}catch(RuntimeException ignored){}
            }
        }
        JsonElement by=draw.get("by_pool_id");
        if(by!=null&&by.isJsonObject())for(Map.Entry<String,JsonElement> e:by.getAsJsonObject().entrySet()){
            try{long id=Long.parseLong(e.getKey());if(id<=0)continue;long value=num(e.getValue(),0,MAX_SAFE_INTEGER,"抽数");List<String> keys=keysById.get(Long.toString(id));if(keys!=null)for(String key:keys)out.put(key,value);}catch(RuntimeException ignored){}
        }
        JsonElement byKey=draw.get("by_pool_key");
        if(byKey!=null&&byKey.isJsonObject())for(Map.Entry<String,JsonElement> e:byKey.getAsJsonObject().entrySet()){
            if(!knownKeys.contains(e.getKey())||out.containsKey(e.getKey()))continue;
            try{out.put(e.getKey(),num(e.getValue(),0,MAX_SAFE_INTEGER,"抽数"));}catch(RuntimeException ignored){}
        }
        if(out.isEmpty())warnings.add("抽数快照缺失或冲突，普通池抽数按0输出。");
        return out;
    }
    private static boolean booleanPrimitive(JsonObject object,String key){return object.has(key)&&object.get(key).isJsonPrimitive()&&object.getAsJsonPrimitive(key).isBoolean();}
    private static Integer intOrNull(JsonObject o,String key){if(!o.has(key)||!o.get(key).isJsonPrimitive()||!o.get(key).getAsJsonPrimitive().isNumber())return null; try{return o.get(key).getAsInt();}catch(Exception e){return null;}}
    private static boolean mainItemOwned(JsonObject p,Set<Long> owned){if(!VERIFIED.contains(primitive(p,"mapping_confidence")))return false; JsonArray a=p.has("main_fashion_ids")&&p.get("main_fashion_ids").isJsonArray()?p.getAsJsonArray("main_fashion_ids"):new JsonArray(); if(a.size()==0)return false; boolean all="all".equals(primitive(p,"main_requirement")); boolean any=false; for(JsonElement e:a){if(!e.isJsonPrimitive()||!e.getAsJsonPrimitive().isNumber())return false; boolean has=owned.contains(e.getAsLong()); any|=has; if(all&&!has)return false;} return all?true:any;}
    private static List<JsonObject> expandable(JsonObject p){List<JsonObject> out=new ArrayList<>(); if(!p.has("status_fashions")||!p.get("status_fashions").isJsonArray())return out; for(JsonElement e:p.getAsJsonArray("status_fashions")){if(!e.isJsonObject())continue; JsonObject x=e.getAsJsonObject(); if(intVal(x,"fashion_evolution_item_id",0)>0&&intVal(x,"color_plate_count",0)>1)out.add(x);} return out;}
    private static List<JsonObject> mainExpandable(JsonObject p){Set<Long> ids=new HashSet<>(); if(p.has("main_fashion_ids"))for(JsonElement e:p.getAsJsonArray("main_fashion_ids"))ids.add(e.getAsLong()); List<JsonObject> out=new ArrayList<>(); for(JsonObject x:expandable(p))if(ids.contains((long)intVal(x,"fashion_id",-1)))out.add(x); return out;}
    private static boolean singleFashionStatusMetadata(JsonObject p){if(!booleanPrimitive(p,"single_fashion_status")||!p.get("single_fashion_status").getAsBoolean())return false; JsonArray main=p.has("main_fashion_ids")&&p.get("main_fashion_ids").isJsonArray()?p.getAsJsonArray("main_fashion_ids"):new JsonArray(); JsonArray status=p.has("status_fashions")&&p.get("status_fashions").isJsonArray()?p.getAsJsonArray("status_fashions"):new JsonArray(); if(main.size()!=1||status.size()!=1||!main.get(0).isJsonPrimitive()||!main.get(0).getAsJsonPrimitive().isNumber()||!status.get(0).isJsonObject())return false; JsonElement statusId=status.get(0).getAsJsonObject().get("fashion_id"); return statusId!=null&&statusId.isJsonPrimitive()&&statusId.getAsJsonPrimitive().isNumber()&&main.get(0).getAsLong()>0&&main.get(0).getAsLong()==statusId.getAsLong();}
    private static boolean statusMetadataComplete(JsonObject p){if(singleFashionStatusMetadata(p))return true; Set<Long> status=new HashSet<>(); if(p.has("status_fashions")&&p.get("status_fashions").isJsonArray())for(JsonElement e:p.getAsJsonArray("status_fashions"))status.add((long)intVal(e.getAsJsonObject(),"fashion_id",-1)); if("verified".equals(primitive(p,"suite_mapping_confidence"))){Set<Long>s=longSet(p,"suite_fashion_ids"); return !s.isEmpty()&&s.equals(status);} if("verified_complete".equals(primitive(p,"piece_mapping_confidence"))){Set<Long>s=longSet(p,"piece_fashion_ids"); return !s.isEmpty()&&s.equals(status);} return false;}
    private static Set<Long> longSet(JsonObject o,String key){Set<Long>s=new HashSet<>(); if(o.has(key)&&o.get(key).isJsonArray())for(JsonElement e:o.getAsJsonArray(key))if(e.isJsonPrimitive()&&e.getAsJsonPrimitive().isNumber())s.add(e.getAsLong()); return s;}
    private static boolean evolutionAtLeast(FashionRecord r,int n){return r!=null&&r.evolution!=null&&r.evolution>=n;}
    private static boolean fullColors(FashionRecord r,int expected){return r!=null&&expected>1&&r.plates!=null&&r.plates==expected&&r.mask!=null&&r.mask>=0&&Integer.bitCount(r.mask)==expected;}
    private static boolean allEvolution(List<JsonObject> fs,Map<Long,FashionRecord> rec,int n){if(fs.isEmpty())return false; for(JsonObject x:fs)if(!evolutionAtLeast(rec.get((long)intVal(x,"fashion_id",-1)),n))return false; return true;}
    private static boolean allColors(List<JsonObject> fs,Map<Long,FashionRecord> rec){if(fs.isEmpty())return false; for(JsonObject x:fs)if(!fullColors(rec.get((long)intVal(x,"fashion_id",-1)),intVal(x,"color_plate_count",0)))return false; return true;}
    private static int inferPoolStatus(JsonObject p,Set<Long> owned,Map<Long,FashionRecord> rec,boolean full){if(!mainItemOwned(p,owned)||!statusMetadataComplete(p))return 0; List<JsonObject> ex=expandable(p), main=mainExpandable(p); boolean me=allEvolution(main,rec,1), mt=allEvolution(main,rec,2); if(!full)return me?3:1; boolean ae=allEvolution(ex,rec,1), at=allEvolution(ex,rec,2), ac=allColors(ex,rec); if(at)return 7; if(ac&&mt)return 6; if(ac)return 5; if(ae&&mt)return 10; if(ae)return 4; if(mt)return 9; if(me)return 3; return 2;}
    private static boolean fullSetOwned(JsonObject p,Set<Long> owned){if(singleFashionStatusMetadata(p))return owned.contains(p.getAsJsonArray("main_fashion_ids").get(0).getAsLong()); if("verified".equals(primitive(p,"suite_mapping_confidence"))){Set<Long>s=longSet(p,"suite_fashion_ids"); if(!s.isEmpty()){for(long id:s)if(!owned.contains(id))return false; return true;}} if("verified_complete".equals(primitive(p,"piece_mapping_confidence"))&&p.has("piece_count")){JsonArray m=p.has("piece_marks")?p.getAsJsonArray("piece_marks"):new JsonArray(); return(m.size()==intVal(p,"piece_count",-1)&&ownedMarks(p,owned).size()==m.size());} return false;}
    private static List<JsonObject> ownedMarks(JsonObject p,Set<Long> owned){List<JsonObject> out=new ArrayList<>(); if(!p.has("piece_marks"))return out; for(JsonElement e:p.getAsJsonArray("piece_marks")){JsonObject m=e.getAsJsonObject(); if(m.has("fashion_ids"))for(JsonElement id:m.getAsJsonArray("fashion_ids"))if(owned.contains(id.getAsLong())){out.add(m);break;}} return out;}
    private static List<Integer> markCoordinates(JsonObject p,Set<Long> owned,int width){if(!"verified_complete".equals(primitive(p,"piece_mapping_confidence")))return Collections.emptyList(); List<JsonObject> marks=ownedMarks(p,owned); if(marks.isEmpty())return Collections.emptyList(); JsonObject g=obj(p.get("image_geometry"),"image_geometry"); int sw=intVal(g,"source_width",0), sh=intVal(g,"source_height",0); if(sw<=0||sh<=0)throw err("卡池详情图尺寸无效"); int ms=sw/20; List<Integer> out=new ArrayList<>(); for(JsonObject m:marks){int slot=intVal(m,"slot_index",-1); JsonArray centers=arr(g.get("slot_centers"),"slot_centers"); if(slot<0||slot>=centers.size())throw err("卡池槽位索引无效"); JsonArray c=arr(centers.get(slot),"slot center"); int cx=scaled(c.get(0),p.get("key").getAsString()), cy=scaled(c.get(1),p.get("key").getAsString()); out.add(roundHalf(2L*cx*width-(long)ms*COORD_SCALE,2L*COORD_SCALE)); out.add(roundHalf(2L*cy*sh*width-(long)ms*COORD_SCALE*sw,2L*COORD_SCALE*sw)); } return out;}
    private static int scaled(JsonElement e,String key){if(e==null||!e.isJsonPrimitive()||!e.getAsJsonPrimitive().isNumber())throw err("卡池 "+key+" 的槽位中心无效"); try{BigDecimal d=new BigDecimal(e.toString()); if(d.signum()<0||d.compareTo(BigDecimal.ONE)>0||d.scale()>6)throw err("卡池 "+key+" 的槽位中心无效"); return d.movePointRight(6).setScale(0,RoundingMode.UNNECESSARY).intValueExact();}catch(Exception x){throw err("卡池 "+key+" 的槽位中心无效");}}
    private static int roundHalf(long n,long d){if(d<=0)throw err("详情图几何尺寸无效"); return Math.toIntExact(Math.floorDiv(n+d/2,d));}
    private static int intVal(JsonObject o,String k,int fallback){if(o==null||!o.has(k)||!o.get(k).isJsonPrimitive()||!o.get(k).getAsJsonPrimitive().isNumber())return fallback; try{return o.get(k).getAsInt();}catch(Exception e){return fallback;}}
    private static Set<Long> photoSnapshotIds(JsonElement raw){
        if(raw==null||!raw.isJsonObject())return null;
        JsonObject photo=raw.getAsJsonObject();
        if(!"observed_present".equals(primitive(photo,"status"))||!bool(photo,"completeness")
                ||!zeroPartialFlag(photo.get("partial_flag")))return null;
        try{
            Set<Long> ids=new HashSet<>();
            JsonArray records=arr(photo.get("records"),"photo_info.records");
            for(JsonElement element:records){
                JsonObject record=obj(element,"photo_info record");
                if(!bool(record,"complete")||!zeroPartialFlag(record.get("partial_flag")))return null;
                JsonElement values=record.has("photo_ids")?record.get("photo_ids"):record.get("field2_photo_info");
                for(JsonElement value:arr(values,"photo_info.photo_ids")){
                    long id;
                    if(value.isJsonObject()){
                        JsonObject item=value.getAsJsonObject();
                        JsonElement idValue=item.has("id")?item.get("id"):item.get("photo_id");
                        id=num(idValue,1,Integer.MAX_VALUE,"photo_id");
                    }else id=num(value,1,Integer.MAX_VALUE,"photo_id");
                    ids.add(id);
                }
            }
            return ids;
        }catch(ImportDataError error){
            return null;
        }
    }
    private static Set<Long> shotSnapshotIds(JsonElement raw){
        if(raw==null||!raw.isJsonObject())return null;
        JsonObject shot=raw.getAsJsonObject();
        try{validateShotEvidence(shot);}catch(ImportDataError error){return null;}
        Set<Long> owned=new HashSet<>();
        JsonObject frame=shot.getAsJsonArray("records").get(0).getAsJsonObject();
        for(JsonElement element:frame.getAsJsonArray("triples")){
            JsonObject triple=element.getAsJsonObject();
            if(triple.get("count").getAsLong()>0)owned.add(triple.get("tmp_id").getAsLong());
        }
        return owned;
    }
    private static Set<Long> shotSnapshotIdsCompatibility(JsonElement raw,List<String> warnings){
        if(raw==null||!raw.isJsonObject()){warnings.add("背景快照缺失，背景所有权按0输出。");return null;}
        Map<Long,Long> latest=new LinkedHashMap<>();
        JsonObject shot=raw.getAsJsonObject();JsonElement records=shot.get("records");
        if(records!=null&&records.isJsonArray())for(JsonElement re:records.getAsJsonArray()){
            if(!re.isJsonObject())continue;JsonObject record=re.getAsJsonObject();
            if(!bool(record,"complete")||intVal(record,"source_command",-1)!=740
                    ||intVal(record,"op_type",-1)!=1||bool(record,"field6_error"))continue;
            JsonElement errcode=record.get("errcode");
            if(errcode!=null&&!errcode.isJsonNull()){
                try{if(num(errcode,0,Integer.MAX_VALUE,"背景快照 errcode")!=0)continue;}catch(RuntimeException ignored){continue;}
            }
            JsonElement triples=record.get("triples");if(triples==null||!triples.isJsonArray())continue;
            Map<Long,Long> decoded=new LinkedHashMap<>();boolean valid=true;
            for(JsonElement te:triples.getAsJsonArray()){
                if(!te.isJsonObject()){valid=false;break;}JsonObject t=te.getAsJsonObject();
                try{String idValue=firstString(t,"tmp_id","id");long id=Long.parseLong(idValue==null?"":idValue);long count=num(t.get("count"),0,Integer.MAX_VALUE,"背景资源 count");num(t.get("unlock_time"),0,MAX_SAFE_INTEGER,"背景资源 unlock_time");if(id<=0||id>Integer.MAX_VALUE){valid=false;break;}decoded.put(id,count);}catch(RuntimeException ignored){valid=false;break;}
            }
            if(valid)latest.putAll(decoded);
        }
        Set<Long> owned=new LinkedHashSet<>();for(Map.Entry<Long,Long> entry:latest.entrySet())if(entry.getValue()>0)owned.add(entry.getKey());
        if(latest.isEmpty())warnings.add("背景资源记录缺失或冲突，背景所有权按0输出。"); return latest.isEmpty()?null:owned;
    }
    private static boolean zeroPartialFlag(JsonElement value){
        if(value==null||!value.isJsonPrimitive())return false;
        JsonPrimitive primitive=value.getAsJsonPrimitive();
        return (primitive.isBoolean()&&!primitive.getAsBoolean())
                ||(primitive.isNumber()&&"0".equals(value.toString()));
    }
    private static boolean matchesOwnedByCatalogIds(Set<Long> owned, JsonObject p, String fieldName){
        if(owned==null)return false;
        JsonArray ids=arr(p.get(fieldName),fieldName);
        for(JsonElement e:ids)if(owned.contains(e.getAsLong()))return true;
        return false;
    }
    private static boolean isBg(JsonObject p){return "background".equalsIgnoreCase(primitive(p,"pool_type"))||"attbg".equalsIgnoreCase(primitive(p,"att_type"));}
    private static List<String> keys(List<Pool> ps){List<String>x=new ArrayList<>();for(Pool p:ps)x.add(p.key);return x;}
    private static JsonObject obj(JsonElement e,String n){if(e==null||!e.isJsonObject())throw err(n+" 必须是对象");return e.getAsJsonObject();}
    private static JsonArray arr(JsonElement e,String n){if(e==null||!e.isJsonArray())throw err(n+" 必须是数组");return e.getAsJsonArray();}
    private static String str(JsonElement e,String n){if(e==null||!e.isJsonPrimitive()||!e.getAsJsonPrimitive().isString())throw err(n+" 必须是字符串");return e.getAsString();}
    private static long num(JsonElement e,long lo,long hi,String n){if(e==null||!e.isJsonPrimitive()||!e.getAsJsonPrimitive().isNumber()||!e.toString().matches("-?(0|[1-9][0-9]*)"))throw err(n+" 必须是整数");long v;try{v=e.getAsLong();}catch(Exception x){throw err(n+" 无效");}if(v<lo||v>hi)throw err(n+" 超出范围");return v;}
    private static boolean bool(JsonObject o,String k){return o.has(k)&&o.get(k).isJsonPrimitive()&&o.get(k).getAsJsonPrimitive().isBoolean()&&o.get(k).getAsBoolean();}
    private static String primitive(JsonObject o,String k){return o.has(k)&&o.get(k).isJsonPrimitive()?o.get(k).getAsString():null;}
    private static String firstString(JsonObject o,String... ks){for(String k:ks)if(o.has(k)&&o.get(k).isJsonPrimitive())return o.get(k).getAsString();return null;}
    private static ImportDataError err(String m){return new ImportDataError(m);}
}
