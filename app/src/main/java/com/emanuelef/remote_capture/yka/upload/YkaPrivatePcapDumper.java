package com.emanuelef.remote_capture.yka.upload;

import com.emanuelef.remote_capture.CaptureService;
import com.emanuelef.remote_capture.interfaces.PcapDumper;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Arrays;

/** Writes an upload-only PCAPNG to app-private storage. */
public final class YkaPrivatePcapDumper implements PcapDumper {
    private static final byte[] FALLBACK_PCAPNG_HEADER = new byte[] {
            0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0, 0, 0,
            0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0,
            (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff,
            (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff,
            0x1c, 0, 0, 0,
            1, 0, 0, 0, 0x14, 0, 0, 0,
            0x65, 0, 0, 0, 0, 0, 0, 0,
            0x14, 0, 0, 0
    };
    private final File destination;
    private final byte[] pcapHeader;
    private final Object lifecycleLock = new Object();
    private FileOutputStream rawOutput;
    private OutputStream output;

    public YkaPrivatePcapDumper(File destination) {
        this(destination, snapshotPcapNgHeader());
    }

    public YkaPrivatePcapDumper(File destination, byte[] pcapHeader) {
        this.destination = destination;
        this.pcapHeader = normalizePcapNgHeader(pcapHeader);
    }

    /** Captures the native header while it is still available, with a legal no-packet fallback. */
    public static byte[] snapshotPcapNgHeader() {
        try {
            return normalizePcapNgHeader(CaptureService.getPcapHeader());
        } catch(RuntimeException | LinkageError ignored) {
            return fallbackPcapNgHeader();
        }
    }

    static byte[] normalizePcapNgHeader(byte[] header) {
        return isValidPcapNgHeader(header) ? Arrays.copyOf(header, header.length)
                : fallbackPcapNgHeader();
    }

    static byte[] fallbackPcapNgHeader() {
        return Arrays.copyOf(FALLBACK_PCAPNG_HEADER, FALLBACK_PCAPNG_HEADER.length);
    }

    static boolean isValidPcapNgHeader(byte[] value) {
        if(value == null || value.length < 28
                || value[0] != 0x0a || value[1] != 0x0d
                || value[2] != 0x0d || value[3] != 0x0a)
            return false;
        boolean littleEndian = value[8] == 0x4d && value[9] == 0x3c
                && value[10] == 0x2b && value[11] == 0x1a;
        boolean bigEndian = value[8] == 0x1a && value[9] == 0x2b
                && value[10] == 0x3c && value[11] == 0x4d;
        if(!littleEndian && !bigEndian) return false;
        int length = unsignedInt(value, 4, littleEndian);
        int major = unsignedShort(value, 12, littleEndian);
        int minor = unsignedShort(value, 14, littleEndian);
        return major == 1 && minor == 0
                && length >= 28 && length % 4 == 0 && length <= value.length
                && unsignedInt(value, length - 4, littleEndian) == length;
    }

    private static int unsignedShort(byte[] value, int offset, boolean littleEndian) {
        return littleEndian
                ? (value[offset] & 0xff) | ((value[offset + 1] & 0xff) << 8)
                : (value[offset + 1] & 0xff) | ((value[offset] & 0xff) << 8);
    }

    private static int unsignedInt(byte[] value, int offset, boolean littleEndian) {
        if(littleEndian)
            return (value[offset] & 0xff) | ((value[offset + 1] & 0xff) << 8)
                    | ((value[offset + 2] & 0xff) << 16) | (value[offset + 3] << 24);
        return (value[offset + 3] & 0xff) | ((value[offset + 2] & 0xff) << 8)
                | ((value[offset + 1] & 0xff) << 16) | (value[offset] << 24);
    }

    @Override public void startDumper() throws IOException {
        File parent = destination.getCanonicalFile().getParentFile();
        if(parent == null || (!parent.isDirectory() && !parent.mkdirs()))
            throw new IOException("could not create private PCAP directory");
        FileOutputStream raw = new FileOutputStream(destination, false);
        synchronized(lifecycleLock) {
            if(output != null) {
                raw.close();
                throw new IOException("private PCAP dumper is already open");
            }
            rawOutput = raw;
            output = new BufferedOutputStream(raw, 64 * 1024);
            output.write(pcapHeader);
        }
    }

    @Override public void stopDumper() throws IOException {
        OutputStream stream = detachOutput();
        if(stream == null) return;
        IOException failure = null;
        try {
            stream.flush();
        } catch(IOException error) {
            failure = error;
        }
        try {
            stream.close();
        } catch(IOException error) {
            if(failure == null) failure = error;
            else failure.addSuppressed(error);
        }
        if(failure != null) throw failure;
    }

    /** Closes the raw descriptor without flushing a potentially blocked buffered writer. */
    public void forceClose() throws IOException {
        FileOutputStream raw;
        synchronized(lifecycleLock) {
            raw = rawOutput;
            rawOutput = null;
            output = null;
        }
        if(raw != null) raw.close();
    }

    @Override public String getBpf() { return ""; }

    @Override public void dumpData(byte[] data) throws IOException {
        OutputStream stream;
        synchronized(lifecycleLock) {
            stream = output;
            if(stream == null) throw new IOException("private PCAP dumper is not open");
        }
        stream.write(data);
    }

    private OutputStream detachOutput() {
        synchronized(lifecycleLock) {
            OutputStream stream = output;
            output = null;
            rawOutput = null;
            return stream;
        }
    }
}
