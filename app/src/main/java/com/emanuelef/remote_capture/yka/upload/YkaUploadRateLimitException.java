package com.emanuelef.remote_capture.yka.upload;

import java.io.IOException;

public final class YkaUploadRateLimitException extends IOException {
    private final YkaUploadProtocol.DailyLimit limit;

    public YkaUploadRateLimitException(YkaUploadProtocol.DailyLimit limit) {
        super("daily upload limit reached");
        this.limit = limit;
    }

    public YkaUploadProtocol.DailyLimit limit() { return limit; }
}
