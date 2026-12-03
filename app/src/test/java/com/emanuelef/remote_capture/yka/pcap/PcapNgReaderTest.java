package com.emanuelef.remote_capture.yka.pcap;

import com.emanuelef.remote_capture.yka.pipeline.YkaCaptureAnalyzer;
import com.emanuelef.remote_capture.yka.profile.YkaCompatibilityProfile;
import com.google.gson.JsonObject;

import org.junit.Test;
import static org.junit.Assert.*;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;

public class PcapNgReaderTest {
  private static void w(ByteArrayOutputStream o,int v){byte[]b=ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(v).array();o.write(b,0,4);}
  private static void wb(ByteArrayOutputStream o,int v){byte[]b=ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(v).array();o.write(b,0,4);}
  private static byte[] cap(byte[]... packets){ByteArrayOutputStream o=new ByteArrayOutputStream();w(o,0x0A0D0D0A);w(o,28);w(o,0x1A2B3C4D);w(o,1);w(o,-1);w(o,-1);w(o,28);w(o,1);w(o,20);w(o,101);w(o,0);w(o,20);for(byte[]p:packets){int n=(p.length+3)&~3;w(o,6);w(o,32+n);w(o,0);w(o,0);w(o,0);w(o,p.length);w(o,p.length);o.write(p,0,p.length);for(int i=p.length;i<n;i++)o.write(0);w(o,32+n);}return o.toByteArray();}
  private static byte[] ip4(int seq,int srcPort,byte[] body){byte[]p=new byte[20+20+body.length];p[0]=0x45;p[2]=(byte)(p.length>>>8);p[3]=(byte)p.length;p[8]=64;p[9]=6;p[12]=10;p[13]=0;p[14]=0;p[15]=1;p[16]=10;p[17]=0;p[18]=0;p[19]=2;int o=20;p[o]=(byte)(srcPort>>>8);p[o+1]=(byte)srcPort;p[o+2]=0x24;p[o+3]=0x0b;p[o+4]=(byte)(seq>>>24);p[o+5]=(byte)(seq>>>16);p[o+6]=(byte)(seq>>>8);p[o+7]=(byte)seq;p[o+12]=0x50;System.arraycopy(body,0,p,40,body.length);return p;}
  private static byte[] client(int seq,int flags,byte[] body){byte[]p=ip4(seq,40000,body);p[33]=(byte)flags;return p;}
  private static byte[] server(int seq,int flags,byte[] body){byte[]p=ip4(seq,9227,body);p[22]=(byte)(40000>>>8);p[23]=(byte)40000;p[12]=10;p[15]=2;p[16]=10;p[19]=1;p[33]=(byte)flags;return p;}
  private static byte[] bigEndianCap(byte[] packet){ByteArrayOutputStream o=new ByteArrayOutputStream();wb(o,0x0A0D0D0A);wb(o,28);wb(o,0x1A2B3C4D);wb(o,0x00010000);wb(o,-1);wb(o,-1);wb(o,28);wb(o,1);wb(o,20);byte[]idb=ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putShort((short)101).putShort((short)0).array();o.write(idb,0,4);wb(o,0);wb(o,20);int n=(packet.length+3)&~3;wb(o,6);wb(o,32+n);wb(o,0);wb(o,0);wb(o,1);wb(o,packet.length);wb(o,packet.length);o.write(packet,0,packet.length);for(int i=packet.length;i<n;i++)o.write(0);wb(o,32+n);return o.toByteArray();}
  @Test public void reorderedAndDuplicateSegmentsReassemble(){byte[] a=ip4(2,40000,new byte[]{'b','c'}),b=ip4(1,40000,new byte[]{'a'}),d=ip4(1,40000,new byte[]{'a'});try{YkaTcpFlow f=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(a,b,d))).get(0);assertArrayEquals(new byte[]{'a','b','c'},f.clientToServer);}catch(Exception e){fail(e.toString());}}
  @Test(expected=PcapNgException.class) public void conflictingRetransmissionFails()throws Exception{YkaTcpReassembler.reassemble(PcapNgReader.read(cap(ip4(1,40000,new byte[]{'a'}),ip4(1,40000,new byte[]{'x'}))));}
  @Test(expected=PcapNgException.class) public void gapFailsClosed()throws Exception{YkaTcpReassembler.reassemble(PcapNgReader.read(cap(ip4(1,40000,new byte[]{'a'}),ip4(3,40000,new byte[]{'c'}))));}
  @Test(expected=PcapNgException.class) public void forgedCaplenFailsClosed()throws Exception{byte[]x=cap(ip4(1,40000,new byte[]{'a'}));x[68]=100;PcapNgReader.read(x);}
  @Test public void ipv6Non9227Ignored(){try{byte[]p=ip4(1,40001,new byte[]{'a'});p[22]=0x23;p[23]=0x28;assertTrue(YkaTcpReassembler.reassemble(PcapNgReader.read(cap(p))).isEmpty());}catch(Exception e){fail(e.toString());}}
  @Test public void ipv69227IsDecoded(){byte[]p=new byte[40+20+1];p[0]=0x60;p[5]=21;p[6]=6;p[7]=64;p[23]=1;p[39]=2;int o=40;p[o]=(byte)0x9c;p[o+1]=(byte)0x40;p[o+2]=0x24;p[o+3]=0x0b;p[o+7]=1;p[o+12]=0x50;p[60]='z';try{YkaTcpFlow f=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(p))).get(0);assertEquals("0:0:0:0:0:0:0:1",f.clientAddress);assertArrayEquals(new byte[]{'z'},f.clientToServer);}catch(Exception e){fail(e.toString());}}
  @Test public void bigEndianSectionIsAccepted(){try{PcapCapture parsed=PcapNgReader.read(bigEndianCap(ip4(1,40000,new byte[]{'a'})));assertEquals(1,parsed.packets.size());assertEquals(1,YkaTcpReassembler.reassemble(parsed).size());}catch(Exception e){fail(e.toString());}}
  @Test(expected=PcapNgException.class) public void unknownSectionVersionIsRejected()throws Exception{byte[]x=cap();x[12]=0;x[13]=0;x[14]=1;x[15]=0;PcapNgReader.read(x);}
  @Test public void logicalCaptureLengthIgnoresUnusedReusableBufferTail()
          throws Exception {
    byte[] capture=cap(ip4(1,40000,new byte[]{'a'}));
    byte[] reusable=java.util.Arrays.copyOf(capture,capture.length+4096);
    PcapCapture parsed=PcapNgReader.read(reusable,capture.length);
    assertEquals(1,parsed.packets.size());
  }
  @Test public void preparedCaptureReusesOneReassemblyAcrossSemanticPasses()
          throws Exception {
    byte[] bytes=cap(ip4(1,40000,new byte[]{'x'}));
    String originalSha=YkaCaptureAnalyzer.captureSha256(bytes);
    YkaCaptureAnalyzer.PreparedCapture prepared=YkaCaptureAnalyzer.prepare(
            bytes,bytes.length,java.util.Set.of(9227));
    assertEquals(1,prepared.packetCount());
    assertEquals(1,prepared.observedFlowCount());

    java.util.Arrays.fill(bytes,(byte)0);
    JsonObject report=YkaCaptureAnalyzer.analyze(prepared,null,null,null);
    assertEquals("pcapng",report.getAsJsonObject("capture")
            .get("format").getAsString());
    assertEquals(1,report.getAsJsonObject("capture")
            .get("packet_count").getAsInt());
    assertFalse(YkaCaptureAnalyzer.hasRecognizedYkaFrame(
            prepared,YkaCompatibilityProfile.builtIn()));

    JsonObject rejectedProfile=YkaCaptureAnalyzer.analyze(
            prepared,null,null,"{}");
    assertEquals(originalSha,rejectedProfile.getAsJsonObject("capture")
            .get("sha256").getAsString());
  }
  @Test public void configuredPortOrientsMidstreamFlowWithoutSyn() throws Exception {
    byte[] packet=ip4(1,40000,new byte[]{'x'});
    packet[22]=(byte)(9228>>>8);packet[23]=(byte)9228;
    List<YkaTcpFlow> flows=YkaTcpReassembler.reassembleAll(
            PcapNgReader.read(cap(packet)),java.util.Set.of(9228));
    assertEquals(1,flows.size());
    assertEquals(9228,flows.get(0).serverPort);
    assertArrayEquals(new byte[]{'x'},flows.get(0).clientToServer);
  }
  @Test public void spanningRetransmissionMergesWithoutCrashing(){try{YkaTcpFlow f=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(ip4(102,40000,new byte[]{'c','d'}),ip4(100,40000,new byte[]{'a','b','c','d','e','f'})))).get(0);assertArrayEquals(new byte[]{'a','b','c','d','e','f'},f.clientToServer);}catch(Exception e){fail(e.toString());}}
  @Test public void noSynSequenceWrapFailsClosedWithExplicitEvidence() throws Exception {
    byte[] high=new byte[16];
    try {
      YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
              ip4(0xfffffff0,40000,high),ip4(0,40000,new byte[]{'x'}))));
      fail("expected no-SYN sequence wrap rejection");
    } catch(PcapNgException expected) {
      assertTrue(expected.getMessage().contains("wrapped without SYN"));
    }
  }
  @Test public void noSynMidrangeWrapDoesNotMasqueradeAsMissingBytes() throws Exception {
    try {
      YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
              ip4(0x10000000,40000,new byte[]{'a'}),
              ip4(0,40000,new byte[]{'b'}))));
      fail("expected no-SYN sequence wrap rejection");
    } catch(PcapNgException expected) {
      assertTrue(expected.getMessage().contains("wrapped without SYN"));
    }
  }
  @Test(timeout=3000) public void noSynHighBandSegmentsDoNotRescanTheWholeFlow()
          throws Exception {
    byte[][] packets=new byte[20000][];
    int sequence=0xfc000000;
    for(int index=0;index<packets.length;index++)
      packets[index]=ip4(sequence++,40000,new byte[]{(byte)index});
    YkaTcpFlow flow=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(packets))).get(0);
    assertEquals(packets.length,flow.clientToServer.length);
  }
  @Test public void reusedTupleWithNewSynCreatesNewConnection(){try{List<YkaTcpFlow> flows=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(client(100,0x02,new byte[0]),server(500,0x12,new byte[0]),client(101,0x10,new byte[]{'a'}),client(1000,0x02,new byte[0]),server(2000,0x12,new byte[0]),client(1001,0x10,new byte[]{'b'}))));assertEquals(2,flows.size());assertTrue(flows.get(0).handshakeComplete());assertTrue(flows.get(1).handshakeComplete());assertArrayEquals(new byte[]{'a'},flows.get(0).clientToServer);assertArrayEquals(new byte[]{'b'},flows.get(1).clientToServer);}catch(Exception e){fail(e.toString());}}

  @Test public void closedTupleReuseWithSameSynCreatesNewConnection() throws Exception {
    List<YkaTcpFlow> flows=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
            client(100,0x02,new byte[0]),server(500,0x12,new byte[0]),
            client(101,0x10,new byte[]{'a'}),client(102,0x11,new byte[0]),
            client(100,0x02,new byte[0]),server(500,0x12,new byte[0]),
            client(101,0x10,new byte[]{'b'}))));
    assertEquals(2,flows.size());
    assertArrayEquals(new byte[]{'a'},flows.get(0).clientToServer);
    assertArrayEquals(new byte[]{'b'},flows.get(1).clientToServer);
  }

  @Test public void closedTuplePayloadWithoutNewSynStartsMidstreamConnection()
          throws Exception {
    List<YkaTcpFlow> flows=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
            client(100,0x02,new byte[0]),server(500,0x12,new byte[0]),
            client(101,0x18,new byte[]{'o','l','d'}),client(104,0x11,new byte[0]),
            client(5000,0x18,new byte[]{'n','e','w'}))));
    assertEquals(2,flows.size());
    assertArrayEquals(new byte[]{'o','l','d'},flows.get(0).clientToServer);
    assertArrayEquals(new byte[]{'n','e','w'},flows.get(1).clientToServer);
    assertTrue(flows.get(0).finOrResetSeen);
    assertFalse(flows.get(1).handshakeComplete());
  }

  @Test public void delayedRetransmissionFromOldGenerationDoesNotPolluteNewFlow()
          throws Exception {
    List<YkaTcpFlow> flows=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
            client(100,0x02,new byte[0]),server(500,0x12,new byte[0]),
            client(101,0x11,new byte[]{'a'}),
            client(1000,0x02,new byte[0]),server(2000,0x12,new byte[0]),
            client(1001,0x10,new byte[]{'b'}),
            client(101,0x10,new byte[]{'a'}))));
    assertEquals(2,flows.size());
    assertArrayEquals(new byte[]{'a'},flows.get(0).clientToServer);
    assertArrayEquals(new byte[]{'b'},flows.get(1).clientToServer);
  }

  @Test public void reorderedFinKeepsLastDataInClosingConnection() throws Exception {
    List<YkaTcpFlow> flows = YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
            client(100, 0x02, new byte[0]), server(500, 0x12, new byte[0]),
            client(101, 0x18, new byte[]{'a'}), client(103, 0x11, new byte[0]),
            client(102, 0x18, new byte[]{'b'}))));
    assertEquals(1, flows.size());
    assertArrayEquals(new byte[]{'a', 'b'}, flows.get(0).clientToServer);
    assertTrue(flows.get(0).finOrResetSeen);
  }

  @Test public void lateControlPacketsStayWithCompletedGeneration() throws Exception {
    List<YkaTcpFlow> flows = YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
            client(100, 0x02, new byte[0]), server(500, 0x12, new byte[0]),
            client(101, 0x18, new byte[]{'a'}), client(102, 0x11, new byte[0]),
            client(1000, 0x02, new byte[0]), server(500, 0x12, new byte[0]),
            server(2000, 0x12, new byte[0]), client(102, 0x11, new byte[0]),
            client(1001, 0x18, new byte[]{'b'}))));
    assertEquals(2, flows.size());
    assertArrayEquals(new byte[]{'a'}, flows.get(0).clientToServer);
    assertArrayEquals(new byte[]{'b'}, flows.get(1).clientToServer);
    assertTrue(flows.get(1).handshakeComplete());
    assertFalse(flows.get(1).finOrResetSeen);
  }

  @Test public void acceptedNewGenerationPayloadIsNotStolenByHistoricalFlow()
          throws Exception {
    List<YkaTcpFlow> flows=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
            client(100,0x02,new byte[0]),server(500,0x12,new byte[0]),
            client(101,0x11,new byte[]{'x'}),
            client(1000,0x02,new byte[0]),server(2000,0x12,new byte[0]),
            client(1001,0x10,new byte[]{'x'}))));
    assertEquals(2,flows.size());
    assertArrayEquals(new byte[]{'x'},flows.get(1).clientToServer);
  }

  @Test public void unknownOldPacketCannotPoisonReusedSynGeneration()
          throws Exception {
    List<YkaTcpFlow> flows=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
            client(100,0x02,new byte[0]),server(500,0x12,new byte[0]),
            client(101,0x11,new byte[0]),
            client(1000,0x02,new byte[0]),server(2000,0x12,new byte[0]),
            client(1001,0x10,new byte[]{'n'}),
            client(101,0x10,new byte[]{'?' }))));
    assertEquals(2,flows.size());
    assertArrayEquals(new byte[0],flows.get(0).clientToServer);
    assertArrayEquals(new byte[]{'n'},flows.get(1).clientToServer);
  }

  @Test public void nearWindowOldRetransmissionThatWouldGapRoutesToHistory()
          throws Exception {
    List<YkaTcpFlow> flows=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
            client(1100000,0x02,new byte[0]),server(500,0x12,new byte[0]),
            client(1100001,0x11,new byte[]{'o'}),
            client(1000000,0x02,new byte[0]),server(2000,0x12,new byte[0]),
            client(1000001,0x10,new byte[]{'n'}),
            client(1100001,0x10,new byte[]{'o'}))));
    assertEquals(2,flows.size());
    assertArrayEquals(new byte[]{'o'},flows.get(0).clientToServer);
    assertArrayEquals(new byte[]{'n'},flows.get(1).clientToServer);
  }

  @Test public void internalGapOldRetransmissionRoutesToHistory()
          throws Exception {
    List<YkaTcpFlow> flows=YkaTcpReassembler.reassembleAll(PcapNgReader.read(cap(
            client(1001,0x02,new byte[0]),server(500,0x12,new byte[0]),
            client(1002,0x10,new byte[]{'o'}),client(1003,0x11,new byte[0]),
            client(1000,0x02,new byte[0]),server(2000,0x12,new byte[0]),
            client(1001,0x10,new byte[]{'a'}),client(1003,0x10,new byte[]{'c'}),
            client(1002,0x10,new byte[]{'o'}))));
    assertEquals(2,flows.size());
    assertArrayEquals(new byte[]{'o'},flows.get(0).clientToServer);
    assertArrayEquals(new byte[0],flows.get(1).clientToServer);
    assertNotNull(flows.get(1).reassemblyError);
  }

  @Test public void continuousOldRetransmissionRoutesThroughBoundedHistory()
          throws Exception {
    List<YkaTcpFlow> flows=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
            client(1001,0x02,new byte[0]),server(500,0x12,new byte[0]),
            client(1002,0x11,new byte[]{'o'}),
            client(1000,0x02,new byte[0]),server(2000,0x12,new byte[0]),
            client(1001,0x10,new byte[]{'n'}),
            client(1002,0x10,new byte[]{'o'}))));
    assertEquals(2,flows.size());
    assertArrayEquals(new byte[]{'o'},flows.get(0).clientToServer);
    assertArrayEquals(new byte[]{'n'},flows.get(1).clientToServer);
  }

  @Test public void normalContinuousNewDataIsNotStolenByHistory()
          throws Exception {
    List<YkaTcpFlow> flows=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
            client(1001,0x02,new byte[0]),server(500,0x12,new byte[0]),
            client(1002,0x11,new byte[]{'o'}),
            client(1000,0x02,new byte[0]),server(2000,0x12,new byte[0]),
            client(1001,0x10,new byte[]{'n'}),
            client(1002,0x10,new byte[]{'x'}))));
    assertEquals(2,flows.size());
    assertArrayEquals(new byte[]{'o'},flows.get(0).clientToServer);
    assertArrayEquals(new byte[]{'n','x'},flows.get(1).clientToServer);
  }

  @Test public void sharedHistoricalPrefixWithNewTailStaysInActiveFlow()
          throws Exception {
    List<YkaTcpFlow> flows=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
            client(1001,0x02,new byte[0]),server(500,0x12,new byte[0]),
            client(1002,0x11,new byte[]{'a'}),
            client(1000,0x02,new byte[0]),server(2000,0x12,new byte[0]),
            client(1001,0x10,new byte[]{'n'}),
            client(1002,0x10,new byte[]{'a','z'}))));
    assertEquals(2,flows.size());
    assertArrayEquals(new byte[]{'a'},flows.get(0).clientToServer);
    assertArrayEquals(new byte[]{'n','a','z'},flows.get(1).clientToServer);
  }

  @Test public void distantOldRetransmissionDoesNotPolluteNoSynReconnect()
          throws Exception {
    List<YkaTcpFlow> flows=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
            client(100,0x02,new byte[0]),server(500,0x12,new byte[0]),
            client(101,0x11,new byte[]{'o'}),
            client(0x70000000,0x18,new byte[]{'n'}),
            client(101,0x10,new byte[]{'o'}))));
    assertEquals(2,flows.size());
    assertArrayEquals(new byte[]{'o'},flows.get(0).clientToServer);
    assertArrayEquals(new byte[]{'n'},flows.get(1).clientToServer);
  }

  @Test public void oppositeDirectionDataSurvivesSingleDirectionFin()
          throws Exception {
    List<YkaTcpFlow> flows=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
            client(100,0x02,new byte[0]),server(500,0x12,new byte[0]),
            client(101,0x11,new byte[0]),server(501,0x18,new byte[]{'b'}))));
    assertEquals(1,flows.size());
    assertArrayEquals(new byte[]{'b'},flows.get(0).serverToClient);
    assertTrue(flows.get(0).finOrResetSeen);
  }

  @Test public void oppositeDirectionDataSurvivesSingleDirectionRst()
          throws Exception {
    List<YkaTcpFlow> flows=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
            client(100,0x02,new byte[0]),server(500,0x12,new byte[0]),
            client(101,0x14,new byte[0]),server(501,0x18,new byte[]{'b'}))));
    assertEquals(1,flows.size());
    assertArrayEquals(new byte[]{'b'},flows.get(0).serverToClient);
    assertTrue(flows.get(0).finOrResetSeen);
  }

  @Test public void synAnchoredSequenceWrapReassemblesWithinBoundedWindow()
          throws Exception {
    byte[] first=new byte[0x20];
    byte[] second=new byte[0x20];
    java.util.Arrays.fill(first,(byte)'a');
    java.util.Arrays.fill(second,(byte)'b');
    YkaTcpFlow flow=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(
            client(0xfffffff0,0x02,new byte[0]),
            client(0xfffffff1,0x10,first),
            client(0x00000011,0x10,second)))).get(0);
    assertEquals(0x40,flow.clientToServer.length);
    assertEquals((byte)'a',flow.clientToServer[0]);
    assertEquals((byte)'b',flow.clientToServer[0x20]);
  }

  @Test(timeout=6000) public void sequentialFourMibStreamReassemblesWithoutQuadraticMerging() throws Exception {
    int total=4*1024*1024,segmentSize=512,sequence=1,offset=0;
    byte[][] packets=new byte[(total+segmentSize-1)/segmentSize][];
    for(int packetIndex=0;packetIndex<packets.length;packetIndex++){
      int length=Math.min(segmentSize,total-offset);
      byte[] body=new byte[length];
      for(int index=0;index<length;index++)body[index]=(byte)((offset+index)&0xff);
      packets[packetIndex]=ip4(sequence,40000,body);
      sequence+=length;offset+=length;
    }
    YkaTcpFlow flow=YkaTcpReassembler.reassemble(PcapNgReader.read(cap(packets))).get(0);
    assertEquals(total,flow.clientToServer.length);
    assertEquals((byte)0xff,flow.clientToServer[total-1]);
  }

  @Test public void malformedFragmentDoesNotPoisonOtherFlows() throws Exception {
    byte[] fragment=ip4(100,40000,new byte[]{1,2,3});
    fragment[6]=0x20;
    PcapCapture parsed=PcapNgReader.read(
            cap(fragment,ip4(1,40000,new byte[]{'o','k'})));
    List<YkaTcpFlow> flows=YkaTcpReassembler.reassembleAll(parsed);
    assertEquals(1,flows.size());
    assertArrayEquals(new byte[]{'o','k'},flows.get(0).clientToServer);
    assertEquals(1,parsed.packetErrors().size());
  }
  @Test public void packetErrorsAreBoundedAndReportSuppressedCount() {
    PcapCapture capture=new PcapCapture(java.util.Collections.emptyList());
    for(int index=0;index<1000;index++)capture.recordPacketError("packet "+index);
    assertEquals(PcapCapture.MAX_RETAINED_PACKET_ERRORS,capture.packetErrors().size());
    assertEquals(1000,capture.packetErrorTotalCount());
    assertEquals(1000-PcapCapture.MAX_RETAINED_PACKET_ERRORS,
            capture.packetErrorSuppressedCount());
  }

  @Test public void tolerantReassemblyReportsGapAndConflictByteCounts()
          throws Exception {
    PcapCapture gapCapture=PcapNgReader.read(cap(
            ip4(1,40000,new byte[]{'a'}),ip4(3,40000,new byte[]{'c'})));
    YkaTcpFlow gap=YkaTcpReassembler.reassembleAll(gapCapture).get(0);
    assertNotNull(gap.reassemblyError);
    assertEquals(1,gap.clientGapBytes);
    assertEquals(0,gap.clientConflictBytes);

    PcapCapture conflictCapture=PcapNgReader.read(cap(
            ip4(1,40000,new byte[]{'a','b'}),
            ip4(1,40000,new byte[]{'x','y'})));
    YkaTcpFlow conflict=YkaTcpReassembler.reassembleAll(conflictCapture).get(0);
    assertNotNull(conflict.reassemblyError);
    assertEquals(0,conflict.clientGapBytes);
    assertEquals(2,conflict.clientConflictBytes);
  }

  @Test public void snaplenTruncatedPacketIsSkippedWithoutPoisoningCapture() throws Exception {
    byte[] capture=cap(ip4(1,40000,new byte[]{'a'}));
    ByteBuffer.wrap(capture,72,4).order(ByteOrder.LITTLE_ENDIAN).putInt(42);
    PcapCapture parsed=PcapNgReader.read(capture);
    assertTrue(parsed.packets.isEmpty());
    assertEquals(1,parsed.packetErrors().size());
  }
  @Test public void missingInterfaceDescriptionIsRecordedAsPacketEvidence() throws Exception {
    byte[] capture=cap(ip4(1,40000,new byte[]{'a'}));
    ByteBuffer.wrap(capture,56,4).order(ByteOrder.LITTLE_ENDIAN).putInt(1);
    PcapCapture parsed=PcapNgReader.read(capture);
    assertTrue(parsed.packets.isEmpty());
    assertEquals(List.of("packet 0: missing interface description for interface 1"),
            parsed.packetErrors());
  }
  @Test public void unsupportedLinkTypeIsRecordedAsPacketEvidence() throws Exception {
    byte[] capture=cap(ip4(1,40000,new byte[]{'a'}));
    capture[36]=1;capture[37]=0;
    PcapCapture parsed=PcapNgReader.read(capture);
    assertTrue(parsed.packets.isEmpty());
    assertEquals(List.of("packet 0: unsupported link type 1 for interface 0"),
            parsed.packetErrors());
  }
}
