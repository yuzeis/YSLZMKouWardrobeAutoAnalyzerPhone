/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.capture;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Splits complete PCAPNG blocks into valid, disk-backed analysis windows.
 * All methods are called while the capture controller lock is held, except
 * {@link #readInto(Segment, byte[])} and {@link #release(Segment)}.
 *
 * <p>An analysis pass reads a prefix of the window that is still being written. The
 * window is sealed, and its overlap copied into a new file, only when it is full. A
 * connection therefore stays analyzable from its first byte for a whole window.</p>
 */
final class YkaPcapNgRollingSpool implements AutoCloseable {
    private static final int HEADER_RESERVE_BYTES = 64 * 1024;
    // Half-window overlap preserves multi-megabyte protocol frames without raising heap usage.
    private static final int MAX_CONTEXT_BYTES = 4 * 1024 * 1024;
    private static final int COPY_BUFFER_BYTES = 16 * 1024;
    private static final int WRITE_BUFFER_BYTES = 64 * 1024;

    static final class Segment {
        final File file;
        int length;
        /** Session offset of the first target block that this window still holds. */
        final long startOffset;
        /** A prefix of the window still being written; the spool keeps owning its file. */
        final boolean live;

        Segment(File file, int length) {
            this(file, length, 0L, false);
        }

        Segment(File file, int length, long startOffset, boolean live) {
            this.file = file;
            this.length = length;
            this.startOffset = startOffset;
            this.live = live;
        }
    }

    interface FileRangeCopier {
        void copy(File source, int offset, int length,
                  OutputStream destination) throws IOException;
    }

    private final File mDirectory;
    private final int mWindowBytes;
    private final int mContextBytes;
    private final FileRangeCopier mFileRangeCopier;
    private final ArrayDeque<Segment> mReady = new ArrayDeque<>();
    private final ArrayDeque<String> mWarnings = new ArrayDeque<>();
    private final ArrayDeque<Integer> mContextBlockLengths = new ArrayDeque<>();
    private byte[] mHeader;
    private File mCurrentFile;
    private OutputStream mCurrentOutput;
    private int mCurrentLength;
    private int mCurrentPayloadBytes;
    /** Bytes of the current window already handed to an analysis pass. */
    private int mCurrentAnalyzedLength;
    private long mCurrentStartOffset;
    private long mAppendedBytes;
    private long mHandedOffBytes;
    private int mMaxObservedWindowBytes;
    private File mContextFile;
    private OutputStream mContextOutput;
    private int mContextLength;

    YkaPcapNgRollingSpool(File directory, byte[] header, int windowBytes)
            throws IOException {
        this(directory, header, windowBytes, YkaPcapNgRollingSpool::copyFileRange);
    }

    YkaPcapNgRollingSpool(File directory, byte[] header, int windowBytes,
                          FileRangeCopier fileRangeCopier) throws IOException {
        if(directory == null || windowBytes <= HEADER_RESERVE_BYTES)
            throw new IllegalArgumentException("invalid rolling PCAPNG spool");
        if(fileRangeCopier == null)
            throw new IllegalArgumentException("PCAPNG context copier is unavailable");
        mDirectory = directory;
        mWindowBytes = windowBytes;
        mContextBytes = Math.min(MAX_CONTEXT_BYTES, windowBytes / 2);
        mFileRangeCopier = fileRangeCopier;
        if(!directory.exists() && !directory.mkdirs())
            throw new IOException("unable to create automatic-capture spool directory");
        if(!directory.isDirectory())
            throw new IOException("automatic-capture spool path is not a directory");
        if(header != null && header.length > 0)
            setHeader(header);
    }

    boolean hasHeader() {
        return mHeader != null;
    }

    void setHeader(byte[] header) throws IOException {
        if(header == null || header.length == 0)
            throw new IllegalArgumentException("PCAPNG header is empty");
        if(header.length > HEADER_RESERVE_BYTES || header.length >= mWindowBytes)
            throw new IOException("PCAPNG header is too large for the analysis window");
        if(mHeader != null)
            return;
        mHeader = Arrays.copyOf(header, header.length);
        prependHeaderToExistingSegments();
    }

    void append(byte[] blocks) throws IOException {
        if(blocks == null || blocks.length == 0)
            return;
        int offset = 0;
        while(offset < blocks.length) {
            int blockLength = blockLength(blocks, offset);
            int headerLength = mHeader == null ? HEADER_RESERVE_BYTES : mHeader.length;
            if(blockLength > mWindowBytes - headerLength)
                throw new IOException("PCAPNG block exceeds the analysis window");
            if(mCurrentPayloadBytes > 0
                    && mCurrentLength + blockLength > mWindowBytes)
                sealCurrent();
            ensureCurrent();
            mCurrentOutput.write(blocks, offset, blockLength);
            mCurrentLength += blockLength;
            mCurrentPayloadBytes += blockLength;
            mAppendedBytes += blockLength;
            appendContext(blocks, offset, blockLength);
            mMaxObservedWindowBytes = Math.max(mMaxObservedWindowBytes, mCurrentLength);
            offset += blockLength;
        }
    }

    /**
     * Returns the oldest window that holds data no analysis pass has read yet. A full
     * window is handed over whole. Otherwise the caller gets the current window up to
     * this moment, and later appends keep extending the same file.
     */
    Segment takeForAnalysis() throws IOException {
        Segment sealed = mReady.pollFirst();
        if(sealed != null) {
            mHandedOffBytes = sealed.startOffset + sealed.length
                    - (mHeader == null ? 0 : mHeader.length);
            return sealed;
        }
        if(mCurrentOutput == null || mCurrentLength <= mCurrentAnalyzedLength)
            return null;
        mCurrentOutput.flush();
        mCurrentAnalyzedLength = mCurrentLength;
        mHandedOffBytes = mAppendedBytes;
        return new Segment(mCurrentFile, mCurrentLength, mCurrentStartOffset, true);
    }

    boolean hasPendingData() {
        return !mReady.isEmpty()
                || (mCurrentOutput != null && mCurrentLength > mCurrentAnalyzedLength);
    }

    /** Target bytes appended in this session, including blocks no longer in a window. */
    long appendedBytes() {
        return mAppendedBytes;
    }

    /** New input still queued, excluding headers and repeated overlap from older windows. */
    long pendingInputBytes() {
        return mAppendedBytes - mHandedOffBytes;
    }

    /**
     * Session offset of the oldest target block that a pending or future analysis pass
     * can still read. Data before this offset has left every window.
     */
    long analysisStartOffset() {
        Segment oldest = mReady.peekFirst();
        return oldest != null ? oldest.startOffset : mCurrentStartOffset;
    }

    int currentWindowBytes() {
        return mCurrentLength;
    }

    int maxObservedWindowBytes() {
        return mMaxObservedWindowBytes;
    }

    List<String> drainWarnings() {
        if(mWarnings.isEmpty())
            return Collections.emptyList();
        List<String> warnings = new ArrayList<>(mWarnings);
        mWarnings.clear();
        return Collections.unmodifiableList(warnings);
    }

    void readInto(Segment segment, byte[] target) throws IOException {
        if(segment == null || target == null || segment.length > target.length)
            throw new IllegalArgumentException("invalid PCAPNG analysis segment");
        try(FileInputStream input = new FileInputStream(segment.file)) {
            int offset = 0;
            while(offset < segment.length) {
                int read = input.read(target, offset, segment.length - offset);
                if(read < 0)
                    throw new IOException("automatic-capture segment ended early");
                offset += read;
            }
            // A live window keeps growing behind the analyzed prefix.
            if(!segment.live && input.read() != -1)
                throw new IOException("automatic-capture segment grew unexpectedly");
        }
    }

    void release(Segment segment) {
        // The file behind a live prefix is still the current window, or it was sealed
        // into the ready queue and is deleted when that full window is released.
        if(segment == null || segment.live)
            return;
        if(segment.file.exists() && !segment.file.delete())
            segment.file.deleteOnExit();
    }

    @Override
    public void close() {
        closeCurrentQuietly();
        deleteQuietly(mCurrentFile);
        mCurrentFile = null;
        closeContextQuietly();
        deleteQuietly(mContextFile);
        mContextFile = null;
        while(!mReady.isEmpty())
            deleteQuietly(mReady.removeFirst().file);
    }

    private void ensureCurrent() throws IOException {
        if(mCurrentOutput != null)
            return;
        if(mCurrentFile != null)
            throw new IOException("closed PCAPNG analysis window cannot be replaced");
        File currentFile = File.createTempFile("yka-auto-", ".pcapng", mDirectory);
        OutputStream currentOutput = null;
        try {
            currentOutput = bufferedFileOutput(currentFile, false);
            mCurrentFile = currentFile;
            mCurrentOutput = currentOutput;
            mCurrentLength = 0;
            mCurrentPayloadBytes = 0;
            mCurrentAnalyzedLength = 0;
            mCurrentStartOffset = mAppendedBytes;
            if(mHeader != null) {
                mCurrentOutput.write(mHeader);
                mCurrentLength = mHeader.length;
                mMaxObservedWindowBytes = Math.max(mMaxObservedWindowBytes, mCurrentLength);
            }
            int beforeContext = mCurrentLength;
            copyContextIntoCurrent();
            // The header and the overlap were part of the window sealed before this one.
            mCurrentStartOffset = mAppendedBytes - (mCurrentLength - beforeContext);
            mCurrentAnalyzedLength = mCurrentLength;
        } catch(IOException error) {
            resetFailedCurrent(currentFile, currentOutput);
            throw error;
        } catch(RuntimeException error) {
            resetFailedCurrent(currentFile, currentOutput);
            throw new IOException("PCAPNG analysis window initialization failed", error);
        }
    }

    private void resetFailedCurrent(File currentFile, OutputStream currentOutput) {
        closeQuietly(currentOutput);
        deleteQuietly(currentFile);
        mCurrentFile = null;
        mCurrentOutput = null;
        mCurrentLength = 0;
        mCurrentPayloadBytes = 0;
        mCurrentAnalyzedLength = 0;
    }

    private void sealCurrent() throws IOException {
        if(mCurrentOutput == null || mCurrentPayloadBytes == 0)
            return;
        mCurrentOutput.close();
        mCurrentOutput = null;
        // Queue the full window even when a live prefix already covered all of it: an
        // analysis pass may still be reading that prefix from this file.
        mReady.addLast(new Segment(mCurrentFile, mCurrentLength, mCurrentStartOffset,
                false));
        mCurrentFile = null;
        mCurrentLength = 0;
        mCurrentPayloadBytes = 0;
        mCurrentAnalyzedLength = 0;
    }

    private void prependHeaderToExistingSegments() throws IOException {
        if(mCurrentOutput != null) {
            mCurrentOutput.close();
            mCurrentOutput = null;
            replaceWithHeader(new Segment(mCurrentFile, mCurrentLength), true);
        }
        Segment[] ready = mReady.toArray(new Segment[0]);
        for(Segment segment : ready)
            replaceWithHeader(segment, false);
    }

    private void replaceWithHeader(Segment segment, boolean current) throws IOException {
        if(segment.length + mHeader.length > mWindowBytes)
            throw new IOException("buffered PCAPNG window cannot accept its header");
        File replacement = File.createTempFile("yka-auto-", ".pcapng", mDirectory);
        try {
            try(OutputStream output = bufferedFileOutput(replacement, false);
                FileInputStream input = new FileInputStream(segment.file)) {
                output.write(mHeader);
                byte[] copyBuffer = new byte[COPY_BUFFER_BYTES];
                int read;
                while((read = input.read(copyBuffer)) != -1)
                    output.write(copyBuffer, 0, read);
            }
        } catch(IOException | RuntimeException error) {
            deleteQuietly(replacement);
            throw error;
        }

        int replacementLength = segment.length + mHeader.length;
        if(current) {
            OutputStream replacementOutput;
            try {
                replacementOutput = bufferedFileOutput(replacement, true);
            } catch(IOException | RuntimeException error) {
                deleteQuietly(replacement);
                throw error;
            }
            mCurrentFile = replacement;
            mCurrentLength = replacementLength;
            mCurrentOutput = replacementOutput;
            if(mCurrentAnalyzedLength > 0)
                mCurrentAnalyzedLength += mHeader.length;
        } else {
            // Ready segments retain their queue position while receiving a valid header.
            segment.length = replacementLength;
            replaceReadyFile(segment, replacement);
        }
        mMaxObservedWindowBytes = Math.max(mMaxObservedWindowBytes, replacementLength);
        deleteQuietly(segment.file);
    }

    private void replaceReadyFile(Segment oldSegment, File replacement) {
        ArrayDeque<Segment> replaced = new ArrayDeque<>(mReady.size());
        while(!mReady.isEmpty()) {
            Segment segment = mReady.removeFirst();
            replaced.addLast(segment == oldSegment
                    ? new Segment(replacement, oldSegment.length, oldSegment.startOffset,
                    false) : segment);
        }
        mReady.addAll(replaced);
    }

    private static int blockLength(byte[] bytes, int offset) throws IOException {
        if(bytes.length - offset < 12)
            throw new IOException("truncated PCAPNG block in automatic capture");
        long value = littleU32(bytes, offset + 4);
        if(value < 12 || value > Integer.MAX_VALUE || (value & 3) != 0
                || value > bytes.length - offset)
            throw new IOException("invalid PCAPNG block length in automatic capture");
        int length = (int)value;
        if(littleU32(bytes, offset + length - 4) != value)
            throw new IOException("PCAPNG block trailer mismatch in automatic capture");
        return length;
    }

    private static long littleU32(byte[] bytes, int offset) {
        return ((long)(bytes[offset] & 0xff))
                | ((long)(bytes[offset + 1] & 0xff) << 8)
                | ((long)(bytes[offset + 2] & 0xff) << 16)
                | ((long)(bytes[offset + 3] & 0xff) << 24);
    }

    private void appendContext(byte[] bytes, int offset, int length) throws IOException {
        if(length > mContextBytes) {
            discardContext("PCAPNG overlap context reset because a " + length
                    + "-byte block exceeds the " + mContextBytes + "-byte budget");
            return;
        }
        if(mContextOutput == null) {
            File contextFile = File.createTempFile(
                    "yka-auto-context-", ".pcapng", mDirectory);
            OutputStream contextOutput;
            try {
                contextOutput = bufferedFileOutput(contextFile, false);
            } catch(IOException error) {
                deleteQuietly(contextFile);
                throw error;
            }
            mContextFile = contextFile;
            mContextOutput = contextOutput;
            mContextLength = 0;
        }
        try {
            mContextOutput.write(bytes, offset, length);
        } catch(IOException error) {
            discardContext(null);
            throw error;
        }
        mContextLength += length;
        mContextBlockLengths.addLast(length);
        if(mContextLength > mContextBytes * 2)
            trimContext();
    }

    private void copyContextIntoCurrent() throws IOException {
        if(mContextFile == null || mContextLength == 0)
            return;
        if(mContextOutput == null)
            throw new IOException("PCAPNG context output is unavailable");
        mContextOutput.flush();
        int start = contextStartOffset();
        int length = mContextLength - start;
        if(mCurrentLength + length > mWindowBytes)
            throw new IOException("PCAPNG context exceeds the analysis window");
        mFileRangeCopier.copy(mContextFile, start, length, mCurrentOutput);
        mCurrentLength += length;
        mCurrentPayloadBytes += length;
        mMaxObservedWindowBytes = Math.max(mMaxObservedWindowBytes, mCurrentLength);
    }

    private void trimContext() throws IOException {
        if(mContextFile == null || mContextOutput == null)
            throw new IOException("PCAPNG context output is unavailable");
        File oldFile = mContextFile;
        OutputStream oldOutput = mContextOutput;
        int oldLength = mContextLength;
        oldOutput.flush();
        int start = contextStartOffset();
        File replacement = File.createTempFile("yka-auto-context-", ".pcapng", mDirectory);
        OutputStream replacementOutput = null;
        try {
            try(OutputStream output = bufferedFileOutput(replacement, false)) {
                mFileRangeCopier.copy(oldFile, start, oldLength - start, output);
            }
            replacementOutput = bufferedFileOutput(replacement, true);
        } catch(IOException error) {
            closeQuietly(replacementOutput);
            deleteQuietly(replacement);
            throw error;
        } catch(RuntimeException error) {
            closeQuietly(replacementOutput);
            deleteQuietly(replacement);
            throw new IOException("PCAPNG context replacement failed", error);
        }

        try {
            oldOutput.close();
        } catch(IOException closeError) {
            closeQuietly(oldOutput);
            mWarnings.addLast("Old PCAPNG overlap context could not be closed cleanly");
        }
        mContextFile = replacement;
        mContextLength = oldLength - start;
        mContextOutput = replacementOutput;
        discardContextPrefix(start);
        deleteQuietly(oldFile);
    }

    private void discardContext(String warning) {
        closeContextQuietly();
        deleteQuietly(mContextFile);
        mContextFile = null;
        mContextLength = 0;
        mContextBlockLengths.clear();
        if(warning != null && !warning.isEmpty())
            mWarnings.addLast(warning);
    }

    private int contextStartOffset() {
        int target = Math.max(0, mContextLength - mContextBytes);
        int offset = 0;
        for(int length : mContextBlockLengths) {
            if(offset >= target)
                break;
            offset += length;
        }
        return offset;
    }

    private void discardContextPrefix(int byteCount) {
        int discarded = 0;
        while(discarded < byteCount)
            discarded += mContextBlockLengths.removeFirst();
    }

    static void copyFileRange(File source, int offset, int length,
                              OutputStream destination) throws IOException {
        try(FileInputStream input = new FileInputStream(source)) {
            skipFully(input, offset);
            byte[] buffer = new byte[COPY_BUFFER_BYTES];
            int remaining = length;
            while(remaining > 0) {
                int read = input.read(buffer, 0, Math.min(buffer.length, remaining));
                if(read < 0)
                    throw new IOException("automatic-capture context ended early");
                destination.write(buffer, 0, read);
                remaining -= read;
            }
        }
    }

    private static void skipFully(FileInputStream input, int length) throws IOException {
        long remaining = length;
        while(remaining > 0) {
            long skipped = input.skip(remaining);
            if(skipped <= 0) {
                if(input.read() < 0)
                    throw new IOException("automatic-capture context ended early");
                skipped = 1;
            }
            remaining -= skipped;
        }
    }

    private void closeCurrentQuietly() {
        if(mCurrentOutput == null)
            return;
        try {
            mCurrentOutput.close();
        } catch(IOException ignored) {
        }
        mCurrentOutput = null;
    }

    private void closeContextQuietly() {
        if(mContextOutput == null)
            return;
        try {
            mContextOutput.close();
        } catch(IOException ignored) {
        }
        mContextOutput = null;
    }

    private static OutputStream bufferedFileOutput(File file, boolean append)
            throws IOException {
        return new BufferedOutputStream(new FileOutputStream(file, append),
                WRITE_BUFFER_BYTES);
    }

    private static void closeQuietly(OutputStream output) {
        if(output == null)
            return;
        try {
            output.close();
        } catch(IOException ignored) {
        }
    }

    private static void deleteQuietly(File file) {
        if(file != null && file.exists() && !file.delete())
            file.deleteOnExit();
    }
}
