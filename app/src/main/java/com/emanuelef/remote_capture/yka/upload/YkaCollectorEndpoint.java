package com.emanuelef.remote_capture.yka.upload;

import java.net.MalformedURLException;
import java.net.URL;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/** A collector is always addressed through HTTPS and a DNS name, never raw TCP or an IP literal. */
public final class YkaCollectorEndpoint {
    private static final Pattern DNS_NAME = Pattern.compile(
            "(?i)^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$");
    private static final Pattern IPV4_LITERAL = Pattern.compile("^(?:[0-9]{1,3}\\.){3}[0-9]{1,3}$");

    private final String hostname;
    private final int port;
    private final boolean fallback;

    public YkaCollectorEndpoint(String hostname, int port, boolean fallback) {
        String normalized = Objects.requireNonNull(hostname, "hostname").trim().toLowerCase(Locale.ROOT);
        if (!isValidHostname(normalized))
            throw new IllegalArgumentException("collector must use a fully-qualified DNS hostname");
        if (port < 1 || port > 65535)
            throw new IllegalArgumentException("invalid collector port");
        this.hostname = normalized;
        this.port = port;
        this.fallback = fallback;
    }

    public String hostname() { return hostname; }
    public int port() { return port; }
    public boolean isFallback() { return fallback; }

    public static boolean isValidHostname(String hostname) {
        if(hostname == null) return false;
        String normalized = hostname.trim().toLowerCase(Locale.ROOT);
        return DNS_NAME.matcher(normalized).matches()
                && !IPV4_LITERAL.matcher(normalized).matches();
    }

    public static boolean isRetiredHostname(String hostname) {
        if(hostname == null) return false;
        String normalized = hostname.trim();
        return "m5.ctymc.cn".equalsIgnoreCase(normalized)
                || "by.ctymc.cn".equalsIgnoreCase(normalized);
    }

    public URL httpsUrl(String path) throws MalformedURLException {
        if (path == null || !path.startsWith("/") || path.startsWith("//"))
            throw new IllegalArgumentException("collector path must be an absolute local path");
        return new URL("https", hostname, port, path);
    }
}
