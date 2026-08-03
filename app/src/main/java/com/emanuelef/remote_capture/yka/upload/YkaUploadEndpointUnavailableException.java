package com.emanuelef.remote_capture.yka.upload;

import java.io.IOException;

/**
 * Signals that collector initialization failed during DNS, connect, or TLS setup before the
 * request body could be submitted. Only this failure is safe for a primary-to-backup retry.
 */
public final class YkaUploadEndpointUnavailableException extends IOException {
    public YkaUploadEndpointUnavailableException(String message, IOException cause) {
        super(message, cause);
    }
}
