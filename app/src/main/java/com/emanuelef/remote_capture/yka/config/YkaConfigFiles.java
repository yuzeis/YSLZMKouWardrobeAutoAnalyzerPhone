/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.config;

import android.util.AtomicFile;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;

/** Shared file I/O for configuration stores. Callers own locking and store policy. */
final class YkaConfigFiles {
    private YkaConfigFiles() {
    }

    static void writeAtomic(File destination, byte[] bytes, String failureMessage) {
        AtomicFile atomic = new AtomicFile(destination);
        FileOutputStream output = null;
        try {
            output = atomic.startWrite();
            output.write(bytes);
            output.flush();
            output.getFD().sync();
            atomic.finishWrite(output);
        } catch(IOException error) {
            if(output != null) atomic.failWrite(output);
            throw new IllegalStateException(failureMessage, error);
        }
    }

    static byte[] readAtomic(File file, int maximum) throws IOException {
        // openRead() restores the backup after an interrupted write on Android 5-10.
        return readBounded(new AtomicFile(file).openRead(), maximum);
    }

    static byte[] readAtomicOrNull(File file, int maximum) {
        try {
            return readAtomic(file, maximum);
        } catch(IOException error) {
            return null;
        }
    }

    /** Read and close the supplied stream, rejecting empty and oversized input. */
    static byte[] readBounded(InputStream input, int maximum) throws IOException {
        try(InputStream source = input;
            ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[16 * 1024];
            int total = 0;
            while(true) {
                int read = source.read(buffer);
                if(read < 0) break;
                if(read == 0) continue;
                total += read;
                if(total > maximum)
                    throw new IOException("input exceeds size limit");
                output.write(buffer, 0, read);
            }
            if(total == 0)
                throw new IOException("input is empty");
            return output.toByteArray();
        }
    }
}
