package com.emanuelef.remote_capture.yka.pcap;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import org.junit.Test;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public final class PcapNgReaderInterfaceLimitTest {
    @Test
    public void eachSectionHasAnIndependentInterfaceLimit() throws Exception {
        int limit = PcapNgReader.MAX_INTERFACES_PER_SECTION;
        ByteBuffer capture = ByteBuffer.allocate(28 + limit * 20 + 28 + 20 + 36)
                .order(ByteOrder.LITTLE_ENDIAN);
        writeSection(capture);
        for(int index = 0; index < limit; index++)
            writeInterface(capture);

        writeSection(capture);
        writeInterface(capture);
        capture.putInt(6).putInt(36).putInt(0).putLong(0);
        capture.putInt(1).putInt(1).put((byte)7).put(new byte[3]).putInt(36);

        PcapCapture parsed = PcapNgReader.read(capture.array());
        assertEquals(0, parsed.packetErrorTotalCount());
        assertEquals(1, parsed.packets.size());
        assertArrayEquals(new byte[]{7}, parsed.packets.get(0).data);
    }

    @Test
    public void aSectionRejectsAnInterfaceBeyondItsLimit() {
        int limit = PcapNgReader.MAX_INTERFACES_PER_SECTION;
        ByteBuffer capture = ByteBuffer.allocate(28 + (limit + 1) * 20)
                .order(ByteOrder.LITTLE_ENDIAN);
        writeSection(capture);
        for(int index = 0; index <= limit; index++)
            writeInterface(capture);

        PcapNgException failure = assertThrows(PcapNgException.class,
                () -> PcapNgReader.read(capture.array()));
        assertEquals("section contains more than " + limit + " interface descriptions",
                failure.getMessage());
    }

    private static void writeSection(ByteBuffer capture) {
        capture.putInt(0x0A0D0D0A).putInt(28).putInt(0x1A2B3C4D);
        capture.putShort((short)1).putShort((short)0).putLong(-1).putInt(28);
    }

    private static void writeInterface(ByteBuffer capture) {
        capture.putInt(1).putInt(20).putShort((short)101).putShort((short)0);
        capture.putInt(65535).putInt(20);
    }
}
