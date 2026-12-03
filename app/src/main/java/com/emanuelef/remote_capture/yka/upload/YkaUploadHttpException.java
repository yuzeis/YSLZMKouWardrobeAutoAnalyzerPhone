package com.emanuelef.remote_capture.yka.upload;

import java.io.IOException;

/** Collector HTTP response with its status preserved for the durable retry policy. */
final class YkaUploadHttpException extends IOException {
    final int status;

    YkaUploadHttpException(int status, String detail) {
        super("collector returned HTTP " + status
                + (detail == null || detail.isEmpty() ? "" : ": " + detail));
        this.status = status;
    }

    boolean canRetry() {
        // A new initialize with the same idempotency key can reconcile missing,
        // expired or finalizing upload state without changing collector identity.
        return status == 404 || status == 408 || status == 409 || status == 410
                || status == 425 || status >= 500;
    }
}
