package com.emanuelef.remote_capture.yka.upload;

import java.io.IOException;

/** Injectable HTTPS boundary. Implementations must never downgrade a collector to plain TCP or HTTP. */
public interface YkaUploadTransport {
    YkaUploadProtocol.InitializeResponse initialize(YkaCollectorEndpoint endpoint,
                                                     YkaUploadProtocol.InitializeRequest request) throws IOException;
    void uploadChunk(YkaCollectorEndpoint endpoint, YkaUploadProtocol.ChunkRequest request) throws IOException;
    YkaUploadProtocol.FinalizeResponse finalizeUpload(YkaCollectorEndpoint endpoint,
                                                      YkaUploadProtocol.FinalizeRequest request) throws IOException;
}
