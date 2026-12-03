/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.capture;

import java.io.File;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * SHA-256 of a growing analysis window. Successive passes read longer prefixes of the
 * same window file, so each call hashes only the bytes added since the previous one.
 * Not thread-safe: one analysis pass runs at a time.
 */
final class YkaWindowDigest {
    private static final char[] HEX = "0123456789ABCDEF".toCharArray();

    private MessageDigest mDigest;
    private File mFile;
    private int mLength;

    /**
     * @return the upper-case SHA-256 of {@code window[0, length)}, or {@code null} when
     *         this runtime cannot provide it and the analyzer has to hash the window
     */
    String sha256(File file, byte[] window, int length) {
        if(file == null || window == null || length < 0 || length > window.length)
            throw new IllegalArgumentException("invalid analysis window");
        try {
            if(mDigest == null || !file.equals(mFile) || length < mLength) {
                mDigest = MessageDigest.getInstance("SHA-256");
                mFile = file;
                mLength = 0;
            }
            mDigest.update(window, mLength, length - mLength);
            mLength = length;
            // digest() resets its instance; finishing a copy keeps the running state.
            byte[] hash = ((MessageDigest)mDigest.clone()).digest();
            char[] text = new char[hash.length * 2];
            for(int index = 0; index < hash.length; index++) {
                text[index * 2] = HEX[(hash[index] >>> 4) & 0x0F];
                text[index * 2 + 1] = HEX[hash[index] & 0x0F];
            }
            return new String(text);
        } catch(NoSuchAlgorithmException | CloneNotSupportedException error) {
            mDigest = null;
            return null;
        }
    }
}
