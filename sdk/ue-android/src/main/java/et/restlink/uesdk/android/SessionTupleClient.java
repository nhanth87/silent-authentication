/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * Device-side session-tuple poster. Java 8 / Android minSdk 24.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;

/**
 * Posts a {@link TupleSnapshot} to the SAS {@code POST /session-tuple}
 * endpoint over {@link HttpURLConnection}.
 *
 * <p>Body shape mirrors the server DTO ({@code srcIp, srcPort, ts, msisdn,
 * imsi, accessTech}); null fields are omitted. Run {@link #post} off the main
 * thread — this is blocking network I/O.</p>
 *
 * <p><strong>Cellular login.</strong> Pass a {@link CellularBearer} as the
 * {@link Connector} and the tuple is emitted from a socket pinned to the
 * cellular {@code Network}, which is what makes the SAS-side IP&rarr;MSISDN
 * correlation meaningful. Without it the OS may pick Wi-Fi and the SAS sees a
 * non-operator address (silent-auth cannot work; it must fall back).</p>
 *
 * <p><strong>Transport rules.</strong> The request carries the tenant API key
 * and may carry the number, so the base URL must be {@code https}; plain
 * {@code http} is accepted only by a client built with
 * {@code allowInsecureHttp = true}, for the lab. A base URL with a query, a
 * fragment or userinfo is refused in every mode. A redirect is never followed:
 * a 3xx answer is an {@link IOException}, so neither the key nor the number is
 * sent on to wherever a {@code Location} points.</p>
 */
public final class SessionTupleClient {

    private final int connectTimeoutMs;
    private final int readTimeoutMs;
    private final boolean allowInsecureHttp;

    public SessionTupleClient() {
        this(3000, 3000);
    }

    public SessionTupleClient(int connectTimeoutMs, int readTimeoutMs) {
        this(connectTimeoutMs, readTimeoutMs, false);
    }

    /**
     * @param allowInsecureHttp accept an {@code http://} base URL — lab only,
     *                          never in a release build
     */
    public SessionTupleClient(int connectTimeoutMs, int readTimeoutMs, boolean allowInsecureHttp) {
        this.connectTimeoutMs = connectTimeoutMs;
        this.readTimeoutMs = readTimeoutMs;
        this.allowInsecureHttp = allowInsecureHttp;
    }

    /**
     * Returns the HTTP status code; throws {@link IOException} on transport
     * failure, on a redirect, and on a base URL the transport rules refuse
     * (before any connection is opened).
     */
    public int post(String sasBaseUrl, TupleSnapshot snapshot,
                    String apiKeyNullable) throws IOException {
        return post(sasBaseUrl, snapshot, apiKeyNullable, Connector.DEFAULT);
    }

    /**
     * Cellular variant: the request is opened through {@code connector}, so a
     * {@link CellularBearer} pins it to the cellular bearer.
     *
     * @throws CellularUnavailableException when {@code requirement} is not
     *         satisfied by the bearer — the app must fall back to OTP/passkey
     */
    public int post(String sasBaseUrl, TupleSnapshot snapshot, String apiKeyNullable,
                    Connector connector, CellularRequirement requirement)
            throws IOException {
        if (requirement != null) {
            requirement.check(snapshot.accessTech());
        }
        return post(sasBaseUrl, snapshot, apiKeyNullable, connector);
    }

    /** Cellular variant with the default {@link CellularRequirement#ANY} policy. */
    public int post(String sasBaseUrl, TupleSnapshot snapshot,
                    String apiKeyNullable, Connector connector) throws IOException {
        URL url = new URL(checkedBaseUrl(sasBaseUrl, allowInsecureHttp) + "/session-tuple");
        URLConnection raw = connector.open(url);
        if (!(raw instanceof HttpURLConnection)) {
            throw new IOException("connector did not return an HTTP connection");
        }
        HttpURLConnection conn = (HttpURLConnection) raw;
        try {
            conn.setRequestMethod("POST");
            // A redirect would replay the body - the number - and the key to
            // another origin (a 307 keeps the method and the body).
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(connectTimeoutMs);
            conn.setReadTimeout(readTimeoutMs);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            if (snapshot.accessTech() != AccessTech.UNKNOWN) {
                conn.setRequestProperty("X-Sas-Access-Tech", snapshot.accessTech().name());
            }
            if (apiKeyNullable != null && apiKeyNullable.trim().length() > 0) {
                conn.setRequestProperty("X-Api-Key", apiKeyNullable);
            }
            byte[] body = body(snapshot).getBytes(StandardCharsets.UTF_8);
            try (OutputStream out = conn.getOutputStream()) {
                out.write(body);
            }
            int status = conn.getResponseCode();
            if (status >= 300 && status <= 399) {
                throw new IOException("the server answered with a redirect (HTTP " + status
                        + "); it is not followed");
            }
            InputStream errorStream = conn.getErrorStream();
            if (errorStream != null) {
                try {
                    errorStream.close();
                } catch (IOException ignored) {
                    // best-effort drain
                }
            }
            return status;
        } finally {
            // Also on a failure: never leave the socket to the garbage collector.
            conn.disconnect();
        }
    }

    /**
     * The base URL, without its trailing slash, when the transport rules allow
     * it: an absolute {@code https} URL with a host (RFC 3986 section 3), or
     * {@code http} with the lab switch; never a query, a fragment or userinfo,
     * which could carry a credential or change the request the SDK builds.
     * The URL is not repeated in the message: a remote configuration may have
     * put a password in it.
     *
     * @throws IOException for anything else, before a connection exists
     */
    static String checkedBaseUrl(String baseUrl, boolean allowInsecureHttp) throws IOException {
        if (baseUrl == null || baseUrl.trim().length() == 0) {
            throw new IOException("the SAS base URL is empty");
        }
        java.net.URI uri;
        try {
            uri = new java.net.URI(baseUrl);
        } catch (java.net.URISyntaxException notAUri) {
            throw new IOException("the SAS base URL is not a URL");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(java.util.Locale.ROOT);
        if (!("https".equals(scheme) || ("http".equals(scheme) && allowInsecureHttp))) {
            throw new IOException("the SAS base URL must use https"
                    + ("http".equals(scheme) ? " (http only with allowInsecureHttp, lab only)" : ""));
        }
        if (uri.isOpaque() || uri.getHost() == null || uri.getHost().length() == 0) {
            throw new IOException("the SAS base URL has no host");
        }
        if (uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null
                || baseUrl.indexOf('?') >= 0 || baseUrl.indexOf('#') >= 0) {
            throw new IOException("the SAS base URL must not carry userinfo, a query or a fragment");
        }
        return trimTrailingSlash(baseUrl);
    }

    static String trimTrailingSlash(String baseUrl) {
        return baseUrl != null && baseUrl.endsWith("/") && baseUrl.length() > 1
                ? baseUrl.substring(0, baseUrl.length() - 1)
                : baseUrl;
    }

    static String body(TupleSnapshot snapshot) {
        StringBuilder sb = new StringBuilder(128);
        sb.append('{');
        boolean first = true;
        if (snapshot.srcIp() != null) {
            sb.append("\"srcIp\":").append(Json.quote(snapshot.srcIp()));
            first = false;
        }
        if (snapshot.srcPort() != null) {
            appendComma(sb, first);
            sb.append("\"srcPort\":").append(snapshot.srcPort().intValue());
            first = false;
        }
        appendComma(sb, first);
        sb.append("\"ts\":").append(snapshot.ts());
        first = false;
        if (snapshot.claimedMsisdn() != null) {
            appendComma(sb, first);
            sb.append("\"msisdn\":").append(Json.quote(snapshot.claimedMsisdn()));
            first = false;
        }
        if (snapshot.imsi() != null) {
            appendComma(sb, first);
            sb.append("\"imsi\":").append(Json.quote(snapshot.imsi()));
            first = false;
        }
        if (snapshot.accessTech() != AccessTech.UNKNOWN) {
            appendComma(sb, first);
            sb.append("\"accessTech\":").append(Json.quote(snapshot.accessTech().name()));
        }
        sb.append('}');
        return sb.toString();
    }

    private static void appendComma(StringBuilder sb, boolean first) {
        if (!first) {
            sb.append(',');
        }
    }
}
