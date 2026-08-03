/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.export;

import com.google.gson.JsonArray;
import com.google.gson.JsonParser;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.zip.CRC32;

/** Bit-exact implementation of the C1-D2-OE-v1 codec profile. */
final class YkaCompactCodec4 {
    static final int ID = 4;
    private static final byte[] DOMAIN = "YSLZM-WIRE-H1".getBytes(StandardCharsets.US_ASCII);
    private static final int NONE = 0, ALL = 1, MIXED = 2, NA = 3;

    private YkaCompactCodec4() {}

    static byte[] encode(String text, YkaCompactCodec.Catalog catalog, Integer requestedWidth) {
        int width = requestedWidth == null ? catalog.defaultWidth : requestedWidth;
        if(width < YkaCompactCodec.MIN_WIDTH || width > YkaCompactCodec.MAX_WIDTH)
            throw YkaCompactCodec.failure("detail image width must be between 120 and 1200");
        String canonical = YkaExportCodec.canonicalizeJsonText(text);
        YkaCompactCodec.ParsedRows rows = YkaCompactCodec.parseRows(
                JsonParser.parseString(canonical).getAsJsonArray(), catalog, width);
        YkaCompactCodec.BitWriter out = new YkaCompactCodec.BitWriter();
        out.writeLong(width == catalog.defaultWidth ? 0 : 1, 1);
        if(width != catalog.defaultWidth) out.writeLong(width - YkaCompactCodec.MIN_WIDTH, 11);
        writeStatuses(out, rows.statuses, catalog.statusCount);
        int[] modes = writeSlots(out, catalog, rows.statuses, rows.subsets);
        writeDraws(out, rows.draws, modes);
        writeBackgrounds(out, rows.backgrounds);
        byte[] payload = out.toByteArray();
        byte[] prefix = catalogBytes(catalog.catalogId);
        prefix = Arrays.copyOf(prefix, 5); prefix[4] = ID;
        CRC32 crc = new CRC32(); crc.update(DOMAIN); crc.update(prefix); crc.update(payload);
        byte[] wire = new byte[9 + payload.length];
        System.arraycopy(prefix, 0, wire, 0, 5);
        long v = crc.getValue();
        for(int i = 0; i < 4; i++) wire[5 + i] = (byte)(v >>> (24 - 8 * i));
        System.arraycopy(payload, 0, wire, 9, payload.length);
        if(wire.length > YkaExportCodec.MAX_WIRE_BYTES) throw YkaCompactCodec.failure("C1 wire exceeds the safety limit");
        return wire;
    }

    static String decode(byte[] wire, YkaCompactCodec.Catalog c) {
        if(wire == null || wire.length < 9 || wire.length > YkaExportCodec.MAX_WIRE_BYTES || (wire[4] & 255) != ID)
            throw YkaCompactCodec.failure("C1 codec4 wire is invalid");
        if(!c.catalogId.equals(decodeCatalog(Arrays.copyOf(wire, 4)))) throw YkaCompactCodec.failure("C1 catalog_id does not match the local catalog");
        CRC32 crc = new CRC32(); crc.update(DOMAIN); crc.update(wire, 0, 5); crc.update(wire, 9, wire.length - 9);
        long got = 0; for(int i = 0; i < 4; i++) got = (got << 8) | (wire[5 + i] & 255L);
        if(crc.getValue() != got) throw YkaCompactCodec.failure("C1 CRC32 check failed");
        YkaCompactCodec.BitReader in = new YkaCompactCodec.BitReader(Arrays.copyOfRange(wire, 9, wire.length));
        int width = c.defaultWidth;
        if(in.readInt(1) != 0) { width = YkaCompactCodec.MIN_WIDTH + in.readInt(11); if(width > YkaCompactCodec.MAX_WIDTH || width == c.defaultWidth) throw YkaCompactCodec.failure("C1 width override is invalid"); }
        int[] statuses = readStatuses(in, c.ordinary.size(), c.statusCount);
        List<List<Integer>> subsets = readSlots(in, c, statuses);
        long[] draws = readDraws(in, c.ordinary.size(), slotModes(c, subsets));
        int[] bg = readBackgrounds(in, c.backgrounds.size());
        in.requireZeroPadding();
        JsonArray rows = new JsonArray();
        for(int i = 0; i < c.ordinary.size(); i++) {
            YkaCompactCodec.OrdinaryPool p = c.ordinary.get(i); JsonArray row = new JsonArray();
            row.add(p.key); row.add(draws[i]); row.add(statuses[i]);
            if(!subsets.get(i).isEmpty()) { row.add(""); JsonArray xy = new JsonArray();
                List<int[]> points = YkaCompactCodec.slotPoints(p, width, c.scale);
                for(int slot : subsets.get(i)) { xy.add(points.get(slot)[0]); xy.add(points.get(slot)[1]); } row.add(xy); }
            rows.add(row);
        }
        if(bg != null) for(int i = 0; i < bg.length; i++) { JsonArray row = new JsonArray(); row.add(c.backgrounds.get(i)); row.add(bg[i]); rows.add(row); }
        String canonical = YkaExportCodec.canonicalJson(rows);
        if(!Arrays.equals(encode(canonical, c, width), wire)) throw YkaCompactCodec.failure("C1 wire is not canonical codec4");
        return canonical;
    }

    private static void writeStatuses(YkaCompactCodec.BitWriter w, int[] s, int n) {
        List<Integer> used = new ArrayList<>(); for(int x : s) if(!used.contains(x)) used.add(x); Collections.sort(used);
        int upper = Math.min(s.length, n); tr(w, used.size(), upper + 1); tr(w, rank(n, used), C(n, used.size())); if(used.isEmpty()) return;
        int[] counts = new int[used.size()], symbols = new int[s.length];
        for(int i = 0; i < s.length; i++) { symbols[i] = used.indexOf(s[i]); counts[symbols[i]]++; }
        BigInteger h = YkaCompactCodec.rankHistogram(dec(counts), s.length - used.size(), used.size());
        BigInteger q = YkaCompactCodec.rankSequence(symbols, counts);
        int direct = 0; for(int x : symbols) direct += tl(x, used.size());
        int ranked = tl(h, C(s.length - 1, used.size() - 1)) + tl(q, YkaCompactCodec.permutations(counts));
        w.writeLong(direct <= ranked ? 0 : 1, 1);
        if(direct <= ranked) for(int x : symbols) tr(w, x, used.size());
        else { tr(w, h, C(s.length - 1, used.size() - 1)); tr(w, q, YkaCompactCodec.permutations(counts)); }
    }
    private static int[] readStatuses(YkaCompactCodec.BitReader r, int pools, int n) {
        int k = YkaCompactCodec.intValueExact(rt(r, Math.min(pools, n) + 1)); if((pools > 0 && k == 0) || k > Math.min(pools, n)) throw YkaCompactCodec.failure("status alphabet is invalid");
        List<Integer> used = unrank(n, k, rt(r, C(n, k))); if(k == 0) return new int[0]; int[] symbols;
        if(r.readInt(1) == 0) { symbols = new int[pools]; for(int i=0;i<pools;i++) symbols[i]=YkaCompactCodec.intValueExact(rt(r,k)); }
        else { int[] x=YkaCompactCodec.unrankHistogram(pools-k,k,rt(r,C(pools-1,k-1))); for(int i=0;i<x.length;i++)x[i]++; symbols=YkaCompactCodec.unrankSequence(x,rt(r,YkaCompactCodec.permutations(x))); }
        int[] out=new int[pools]; for(int i=0;i<pools;i++) { if(symbols[i] >= k) throw YkaCompactCodec.failure("status symbol is invalid"); out[i]=used.get(symbols[i]); } return out;
    }
    private static int[] writeSlots(YkaCompactCodec.BitWriter w, YkaCompactCodec.Catalog c, int[] s, List<List<Integer>> sets) {
        int[] modes=slotModes(c,sets);
        for(int st=0;st<c.statusCount;st++) { List<Integer> ix=indices(c,s,modes,st,-1,false); if(ix.isEmpty()) continue; int[] v=new int[ix.size()], cnt=new int[3]; for(int i=0;i<v.length;i++){v[i]=modes[ix.get(i)];cnt[v[i]]++;} tr(w,YkaCompactCodec.rankHistogram(cnt,v.length,3),C(v.length+2,2)); tr(w,YkaCompactCodec.rankSequence(v,cnt),YkaCompactCodec.permutations(cnt)); }
        for(int n : slotSizes(c)) { List<Integer> ix=indices(c,s,modes,-1,n,true); if(ix.isEmpty())continue; int[] v=new int[ix.size()],cnt=new int[n-1]; for(int i=0;i<v.length;i++){v[i]=sets.get(ix.get(i)).size()-1;cnt[v[i]]++;} tr(w,YkaCompactCodec.rankHistogram(cnt,v.length,n-1),C(v.length+n-2,n-2)); tr(w,YkaCompactCodec.rankSequence(v,cnt),YkaCompactCodec.permutations(cnt)); for(int x:ix){List<Integer> set=sets.get(x);BigInteger q=rank(n,set), z=C(n,set.size());boolean compact=tl(q,z)<=n;w.writeLong(compact?0:1,1);if(compact)tr(w,q,z);else bitmap(w,n,set);} }
        return modes;
    }
    private static List<List<Integer>> readSlots(YkaCompactCodec.BitReader r,YkaCompactCodec.Catalog c,int[] s) {
        List<List<Integer>> out=new ArrayList<>();int[] modes=new int[c.ordinary.size()];for(int i=0;i<modes.length;i++){modes[i]=c.ordinary.get(i).slotCount==0?NA:NONE;out.add(new ArrayList<>());}
        for(int st=0;st<c.statusCount;st++){List<Integer> ix=indices(c,s,modes,st,-1,false);if(ix.isEmpty())continue;int[] cnt=YkaCompactCodec.unrankHistogram(ix.size(),3,rt(r,C(ix.size()+2,2)));int[] v=YkaCompactCodec.unrankSequence(cnt,rt(r,YkaCompactCodec.permutations(cnt)));for(int i=0;i<ix.size();i++){int at=ix.get(i);modes[at]=v[i];if(v[i]==ALL)out.set(at,range(c.ordinary.get(at).slotCount));if(v[i]==MIXED&&c.ordinary.get(at).slotCount<=1)throw YkaCompactCodec.failure("one-slot pool cannot be MIXED");}}
        for(int n:slotSizes(c)){List<Integer>ix=indices(c,s,modes,-1,n,true);if(ix.isEmpty())continue;int[]cnt=YkaCompactCodec.unrankHistogram(ix.size(),n-1,rt(r,C(ix.size()+n-2,n-2)));int[] ks=YkaCompactCodec.unrankSequence(cnt,rt(r,YkaCompactCodec.permutations(cnt)));for(int i=0;i<ix.size();i++){int k=ks[i]+1;BigInteger total=C(n,k);List<Integer> set;if(r.readInt(1)==0)set=unrank(n,k,rt(r,total));else{set=new ArrayList<>();BigInteger bm=r.read(n);for(int q=0;q<n;q++)if(bm.testBit(n-q-1))set.add(q);if(set.size()!=k)throw YkaCompactCodec.failure("raw MIXED subset disagrees with k");}out.set(ix.get(i),set);}}
        return out;
    }
    private static void writeDraws(YkaCompactCodec.BitWriter w,long[] d,int[] modes){List<Integer>nz=new ArrayList<>();for(int i=0;i<d.length;i++)if(d[i]!=0)nz.add(i);w.writeLong(nz.isEmpty()?0:1,1);if(nz.isEmpty())return;int pairs=d.length/2;int[] state=new int[pairs];for(int i=0;i<pairs;i++)state[i]=(d[2*i]!=0?2:0)|(d[2*i+1]!=0?1:0);for(int a=0;a<4;a++)for(int b=0;b<4;b++){List<Integer>ix=pairIndices(modes,a,b);if(ix.isEmpty())continue;int[]v=new int[ix.size()],cnt=new int[4];for(int i=0;i<v.length;i++){v[i]=state[ix.get(i)];cnt[v[i]]++;}tr(w,YkaCompactCodec.rankHistogram(cnt,v.length,4),C(v.length+3,3));tr(w,YkaCompactCodec.rankSequence(v,cnt),YkaCompactCodec.permutations(cnt));}int single=d.length&1;w.writeLong(single!=0&&d[d.length-1]!=0?1:0,single);List<Long>a=new ArrayList<>();for(int i:nz)if(!a.contains(d[i]))a.add(d[i]);Collections.sort(a);int t=a.size();tr(w,t-1,nz.size());long max=a.get(t-1);List<Long>pre=new ArrayList<>();for(int i=0;i<t-1;i++)pre.add(a.get(i)-1);BigInteger q=rankLong(max-1,pre),total=C(max-1,t-1);int cb=2*(64-Long.numberOfLeadingZeros(max))-1+tl(q,total),db=0;long prev=0;for(long x:a){long z=x-prev;db+=2*(64-Long.numberOfLeadingZeros(z))-1;prev=x;}boolean bounded=cb<=db;w.writeLong(bounded?1:0,1);if(bounded){YkaCompactCodec.writeGamma(w,max);tr(w,q,total);}else{prev=0;for(long x:a){YkaCompactCodec.writeGamma(w,x-prev);prev=x;}}List<Integer>anchors=new ArrayList<>(),eligible=new ArrayList<>();for(int i=0;i<pairs;i++){if((state[i]&2)!=0)anchors.add(a.indexOf(d[2*i]));else if((state[i]&1)!=0)anchors.add(a.indexOf(d[2*i+1]));if(state[i]==3)eligible.add(i);}if(single!=0&&d[d.length-1]!=0)anchors.add(a.indexOf(d[d.length-1]));writeSymbols(w,anchors,t);List<Integer>over=new ArrayList<>();for(int p:eligible)if(d[2*p]!=d[2*p+1])over.add(p);tr(w,over.size(),eligible.size()+1);List<Integer>oi=new ArrayList<>();for(int p:over)oi.add(eligible.indexOf(p));tr(w,rank(eligible.size(),oi),C(eligible.size(),oi.size()));for(int p:over)tr(w,a.indexOf(d[2*p+1]),t);}
    private static long[] readDraws(YkaCompactCodec.BitReader r,int n,int[] modes){long[]d=new long[n];if(r.readInt(1)==0)return d;int pairs=n/2;int[]st=new int[pairs];for(int a=0;a<4;a++)for(int b=0;b<4;b++){List<Integer>ix=pairIndices(modes,a,b);if(ix.isEmpty())continue;int[]cnt=YkaCompactCodec.unrankHistogram(ix.size(),4,rt(r,C(ix.size()+3,3)));int[]v=YkaCompactCodec.unrankSequence(cnt,rt(r,YkaCompactCodec.permutations(cnt)));for(int i=0;i<ix.size();i++)st[ix.get(i)]=v[i];}int single=(n&1)!=0?r.readInt(1):0, non=single;for(int x:st)non+=(x>>1)+(x&1);if(non==0)throw YkaCompactCodec.failure("D=1 encodes no draw");int t=YkaCompactCodec.intValueExact(rt(r,non))+1;List<Long>a=new ArrayList<>();if(r.readInt(1)!=0){long max=YkaCompactCodec.readGamma(r);if(max<t)throw YkaCompactCodec.failure("draw alphabet maximum is too small");for(long x:unrankLong(max-1,t-1,rt(r,C(max-1,t-1))))a.add(x+1);a.add(max);}else{long p=0;for(int i=0;i<t;i++){p+=YkaCompactCodec.readGamma(r);a.add(p);}}if(a.size()!=t||!strict(a))throw YkaCompactCodec.failure("draw alphabet is invalid");List<Integer>pos=new ArrayList<>(),eligible=new ArrayList<>();for(int i=0;i<pairs;i++){if((st[i]&2)!=0)pos.add(2*i);else if((st[i]&1)!=0)pos.add(2*i+1);if(st[i]==3)eligible.add(i);}if(single!=0)pos.add(n-1);List<Integer>anchors=readSymbols(r,pos.size(),t);for(int i=0;i<pos.size();i++)d[pos.get(i)]=a.get(anchors.get(i));for(int p:eligible)d[2*p+1]=d[2*p];int oc=YkaCompactCodec.intValueExact(rt(r,eligible.size()+1));for(int p:unrank(eligible.size(),oc,rt(r,C(eligible.size(),oc)))){int sym=YkaCompactCodec.intValueExact(rt(r,t)),pair=eligible.get(p);if(a.get(sym)==d[2*pair])throw YkaCompactCodec.failure("draw override must differ");d[2*pair+1]=a.get(sym);}return d;}
    private static void writeBackgrounds(YkaCompactCodec.BitWriter w,int[] b){if(b==null){w.writeLong(0,2);return;}int sum=0;for(int x:b)sum+=x;if(sum==0){w.writeLong(1,2);return;}if(sum==b.length){w.writeLong(2,2);return;}w.writeLong(3,2);List<Integer>s=new ArrayList<>();for(int i=0;i<b.length;i++)if(b[i]!=0)s.add(i);int sparse=tl(s.size()-1,b.length-1)+tl(rank(b.length,s),C(b.length,s.size()));boolean raw=b.length<=sparse;w.writeLong(raw?0:1,1);if(raw)for(int x:b)w.writeLong(x,1);else{tr(w,s.size()-1,b.length-1);tr(w,rank(b.length,s),C(b.length,s.size()));}}
    private static int[] readBackgrounds(YkaCompactCodec.BitReader r,int n){int state=r.readInt(2);if(state==0)return null;int[]b=new int[n];if(state==1)return b;if(state==2){Arrays.fill(b,1);return b;}if(n==0)throw YkaCompactCodec.failure("MIXED background requires a non-empty catalog");if(r.readInt(1)==0)for(int i=0;i<n;i++)b[i]=r.readInt(1);else{int k=YkaCompactCodec.intValueExact(rt(r,n-1))+1;for(int i:unrank(n,k,rt(r,C(n,k))))b[i]=1;}int sum=0;for(int x:b)sum+=x;if(sum==0||sum==n)throw YkaCompactCodec.failure("MIXED background is not mixed");return b;}
    private static void writeSymbols(YkaCompactCodec.BitWriter w,List<Integer>x,int n){int[]cnt=new int[n];for(int z:x)cnt[z]++;BigInteger h=YkaCompactCodec.rankHistogram(cnt,x.size(),n),q=YkaCompactCodec.rankSequence(x.stream().mapToInt(Integer::intValue).toArray(),cnt);int direct=0;for(int z:x)direct+=tl(z,n);int ranked=tl(h,C(x.size()+n-1,n-1))+tl(q,YkaCompactCodec.permutations(cnt));w.writeLong(direct<=ranked?0:1,1);if(direct<=ranked)for(int z:x)tr(w,z,n);else{tr(w,h,C(x.size()+n-1,n-1));tr(w,q,YkaCompactCodec.permutations(cnt));}}
    private static List<Integer> readSymbols(YkaCompactCodec.BitReader r,int q,int n){if(r.readInt(1)==0){List<Integer>o=new ArrayList<>();for(int i=0;i<q;i++)o.add(YkaCompactCodec.intValueExact(rt(r,n)));return o;}int[]c=YkaCompactCodec.unrankHistogram(q,n,rt(r,C(q+n-1,n-1)));return box(YkaCompactCodec.unrankSequence(c,rt(r,YkaCompactCodec.permutations(c))));}
    private static int[] slotModes(YkaCompactCodec.Catalog c,List<List<Integer>> sets){int[]m=new int[c.ordinary.size()];for(int i=0;i<m.length;i++){int n=c.ordinary.get(i).slotCount,k=sets.get(i).size();if(n==0){if(k!=0)throw YkaCompactCodec.failure("zero-slot pool has an ownership subset");m[i]=NA;}else if(k==0)m[i]=NONE;else if(k==n)m[i]=ALL;else if(n>1)m[i]=MIXED;else throw YkaCompactCodec.failure("one-slot pool cannot be MIXED");}return m;}
    private static List<Integer> indices(YkaCompactCodec.Catalog c,int[]s,int[]m,int status,int n,boolean mixed){List<Integer>o=new ArrayList<>();for(int i=0;i<c.ordinary.size();i++)if((status<0||(c.ordinary.get(i).slotCount>0&&s[i]==status))&&(n<0||c.ordinary.get(i).slotCount==n)&&(!mixed||m[i]==MIXED))o.add(i);return o;}
    private static List<Integer> pairIndices(int[]m,int a,int b){List<Integer>o=new ArrayList<>();for(int i=0;i+1<m.length;i+=2)if(m[i]==a&&m[i+1]==b)o.add(i/2);return o;}
    private static List<Integer> slotSizes(YkaCompactCodec.Catalog c){List<Integer>o=new ArrayList<>();for(YkaCompactCodec.OrdinaryPool p:c.ordinary)if(p.slotCount>1&&!o.contains(p.slotCount))o.add(p.slotCount);Collections.sort(o);return o;}
    private static BigInteger C(int n,int k){return YkaCompactCodec.combination(n,k);} private static BigInteger C(long n,int k){if(n<0||k<0||(long)k>n)return BigInteger.ZERO;int reduced=(int)Math.min((long)k,n-k);BigInteger value=BigInteger.ONE;for(int i=1;i<=reduced;i++)value=value.multiply(BigInteger.valueOf(n-reduced+i)).divide(BigInteger.valueOf(i));return value;} private static void tr(YkaCompactCodec.BitWriter w,long x,long n){tr(w,BigInteger.valueOf(x),BigInteger.valueOf(n));} private static void tr(YkaCompactCodec.BitWriter w,BigInteger x,BigInteger n){YkaCompactCodec.writeTruncated(w,x,n);} private static BigInteger rt(YkaCompactCodec.BitReader r,long n){return YkaCompactCodec.readTruncated(r,BigInteger.valueOf(n));} private static BigInteger rt(YkaCompactCodec.BitReader r,BigInteger n){return YkaCompactCodec.readTruncated(r,n);} private static int tl(long x,long n){return tl(BigInteger.valueOf(x),BigInteger.valueOf(n));} private static int tl(BigInteger x,BigInteger n){return YkaCompactCodec.truncatedLength(x,n);} private static BigInteger rank(int n,List<Integer>s){return YkaCompactCodec.rankCombination(n,s.size(),s);} private static List<Integer>unrank(int n,int k,BigInteger r){return YkaCompactCodec.unrankCombination(n,k,r);} private static BigInteger rankLong(long n,List<Long>s){if(n<0||s.size()>n)throw YkaCompactCodec.failure("combination indexes are invalid");BigInteger rank=BigInteger.ZERO;long previous=-1;for(int position=0;position<s.size();position++){long current=s.get(position);if(current<=previous||current>=n)throw YkaCompactCodec.failure("combination index is out of range");int remaining=s.size()-position;rank=rank.add(C(n-previous-1,remaining).subtract(C(n-current,remaining)));previous=current;}return rank;} private static List<Long>unrankLong(long n,int k,BigInteger rank){BigInteger total=C(n,k);if(rank.signum()<0||rank.compareTo(total)>=0)throw YkaCompactCodec.failure("combination rank is out of range");List<Long>selected=new ArrayList<>();long previous=-1;for(int position=0;position<k;position++){int remaining=k-position;BigInteger base=C(n-previous-1,remaining);long low=previous+1,high=n-remaining,candidate=low;while(low<=high){long middle=low+(high-low)/2;BigInteger skipped=base.subtract(C(n-middle,remaining));if(skipped.compareTo(rank)<=0){candidate=middle;low=middle+1;}else high=middle-1;}rank=rank.subtract(base.subtract(C(n-candidate,remaining)));selected.add(candidate);previous=candidate;}if(rank.signum()!=0)throw YkaCompactCodec.failure("combination rank has a remainder");return selected;} private static int[]dec(int[]x){int[]o=x.clone();for(int i=0;i<o.length;i++)o[i]--;return o;} private static List<Integer>range(int n){List<Integer>o=new ArrayList<>();for(int i=0;i<n;i++)o.add(i);return o;} private static List<Integer>box(int[]x){List<Integer>o=new ArrayList<>();for(int z:x)o.add(z);return o;} private static boolean strict(List<Long>x){for(int i=1;i<x.size();i++)if(x.get(i)<=x.get(i-1))return false;return true;} private static void bitmap(YkaCompactCodec.BitWriter w,int n,List<Integer>s){BigInteger b=BigInteger.ZERO;for(int x:s)b=b.setBit(n-x-1);w.write(b,n);} static byte[]catalogBytes(String id){if(id==null||id.length()!=8)throw YkaCompactCodec.failure("catalog_id must contain exactly eight decimal digits");byte[]o=new byte[4];for(int i=0;i<8;i+=2){char a=id.charAt(i),b=id.charAt(i+1);if(a<'0'||a>'9'||b<'0'||b>'9')throw YkaCompactCodec.failure("catalog_id must contain exactly eight decimal digits");o[i/2]=(byte)(((a-'0')<<4)|(b-'0'));}return o;} private static String decodeCatalog(byte[]b){StringBuilder o=new StringBuilder();for(byte z:b){int a=(z>>>4)&15,d=z&15;if(a>9||d>9)throw YkaCompactCodec.failure("catalog BCD is invalid");o.append((char)('0'+a)).append((char)('0'+d));}return o.toString();}
}
