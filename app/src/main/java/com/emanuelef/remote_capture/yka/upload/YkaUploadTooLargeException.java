package com.emanuelef.remote_capture.yka.upload;

import java.io.IOException;

/** The diagnostic data exceeds a fixed upload limit, so no later attempt can succeed. */
public final class YkaUploadTooLargeException extends IOException {
    YkaUploadTooLargeException(String message) { super(message); }
}
