package com.emanuelef.remote_capture.pcap_dump;

import android.content.Context;
import android.net.Uri;

import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.interfaces.PcapDumper;

import java.io.IOException;
import java.io.OutputStream;

public class FileDumper implements PcapDumper {
    public static final String TAG = "FileDumper";
    private final Context mContext;
    private final Uri mPcapUri;
    private boolean mSendHeader;
    private volatile byte[] mHeader;
    private OutputStream mOutputStream;

    public FileDumper(Context ctx, Uri pcap_uri) {
        mContext = ctx;
        mPcapUri = pcap_uri;
        mSendHeader = true;
    }

    @Override
    public void startDumper() throws IOException {
        Log.d(TAG, "PCAP URI: " + mPcapUri);
        mOutputStream = mContext.getContentResolver().openOutputStream(mPcapUri, "rwt");
        if(mOutputStream == null)
            throw new IOException("Could not open the capture output");
    }

    @Override
    public void stopDumper() throws IOException {
        try (OutputStream output = mOutputStream) {
            if(mSendHeader && mHeader != null)
                output.write(mHeader);
        }
    }

    public void setHeader(byte[] header) {
        mHeader = header;
    }

    @Override
    public String getBpf() {
        return "";
    }

    @Override
    public void dumpData(byte[] data) throws IOException {
        if(mSendHeader) {
            mSendHeader = false;
            if(mHeader == null)
                throw new IOException("Capture file header is unavailable");
            mOutputStream.write(mHeader);
        }

        mOutputStream.write(data);
        mOutputStream.flush();
    }
}
