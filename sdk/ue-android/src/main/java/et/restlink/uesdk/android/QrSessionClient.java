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
 * Device side of the desktop → phone QR hand-off for CAMARA Number
 * Verification v2.
 *
 * <p><strong>The flow.</strong> A customer signs in to internet banking on a
 * desktop. That machine has no SIM, so the cellular IP-match path cannot help
 * them. The bank shows a QR code; the phone scans it and calls {@link #claim} on
 * this SDK; the desktop polls {@code GET /qr-session/{id}}. From that moment
 * the phone is the device proving the number.</p>
 *
 * <p><strong>Why this is on the phone and not the browser.</strong> Android can
 * pin a socket to the cellular {@code Network}
 * ({@code Network.openConnection(URL)}); a browser cannot pin anything, and
 * neither can the desktop. That asymmetry is the whole reason the hand-off
 * exists, and why the claim must go through a {@link CellularBearer}.</p>
 *
 * <p><strong>Run it off the main thread.</strong> {@link #claim} and
 * {@link #status} are blocking I/O — Android will throw
 * {@code NetworkOnMainThreadException} on the UI thread. There is deliberately
 * no executor in this SDK: the hosting bank app owns its threading, and a
 * library that spawns one is a library that leaks.</p>
 *
 * <p><strong>Fail-closed.</strong> {@link CellularRequirement#check} refuses a
 * non-cellular bearer before the request is built, and the server refuses one
 * too. A phone on Wi-Fi either carries a TS.43 temporary token (the Wi-Fi
 * variant) or must fall back to OTP — it is never quietly accepted.</p>
 *
 * <p><strong>Before the claim.</strong> {@link #initiation} tells the user
 * where and when the sign-in was started; the app asks "was this you?" and
 * claims only on a yes. When the desktop shows a two-digit binding code, the
 * user types it and the app passes it to the claim.</p>
 *
 * <p><strong>Transport rules.</strong> The base URL must be {@code https}
 * (plain {@code http} only with {@code allowInsecureHttp}, lab only) and carry
 * no query, fragment or userinfo. A redirect is never followed: a 3xx answer is
 * an {@link IOException}, never a verdict.</p>
 */
public final class QrSessionClient {

    /** Scheme the bank puts in the QR image. */
    public static final String PAYLOAD_SCHEME = "silentauth://qr-session/";

    /** Lifecycle as the server sees it. */
    public enum QrState {
        PENDING,
        RESOLVED,
        EXPIRED,
        UNKNOWN
    }

    /**
     * The verdict of one hand-off.
     *
     * @param verified {@code true} only when the server explicitly approved;
     *                 {@code null} while still pending
     */
    public static final class ClaimResult {
        public final String sessionId;
        public final QrState state;
        public final Boolean verified;
        public final String fallbackReason;

        ClaimResult(String sessionId, QrState state, Boolean verified, String fallbackReason) {
            this.sessionId = sessionId;
            this.state = state;
            this.verified = verified;
            this.fallbackReason = fallbackReason;
        }

        /**
         * True only for an explicit approval. A pending or unknown state reads as
         * false: the bank must never treat silence as consent.
         */
        public boolean approved() {
            return Boolean.TRUE.equals(verified) && state == QrState.RESOLVED;
        }
    }

    /** Status as the bank polls it. */
    public static final class StatusResult {
        public final String sessionId;
        public final QrState state;
        public final Boolean verified;
        public final String fallbackReason;
        public final String decision;
        public final long expiresInSeconds;

        StatusResult(String sessionId, QrState state, Boolean verified, String fallbackReason,
                     String decision, long expiresInSeconds) {
            this.sessionId = sessionId;
            this.state = state;
            this.verified = verified;
            this.fallbackReason = fallbackReason;
            this.decision = decision;
            this.expiresInSeconds = expiresInSeconds;
        }

        public boolean approved() {
            return Boolean.TRUE.equals(verified) && state == QrState.RESOLVED;
        }
    }

    /**
     * The most the SDK reads of one answer. The SAS answers are a few hundred
     * bytes; anything larger is not a verdict and is not buffered.
     */
    static final int MAX_BODY = 64 * 1024;

    private final int connectTimeoutMs;
    private final int readTimeoutMs;
    private final boolean allowInsecureHttp;

    public QrSessionClient() {
        this(3000, 5000);
    }

    public QrSessionClient(int connectTimeoutMs, int readTimeoutMs) {
        this(connectTimeoutMs, readTimeoutMs, false);
    }

    /**
     * @param allowInsecureHttp accept an {@code http://} SAS base URL — lab only,
     *                          never in a release build. Without it every
     *                          request of this client needs {@code https}.
     */
    public QrSessionClient(int connectTimeoutMs, int readTimeoutMs, boolean allowInsecureHttp) {
        this.connectTimeoutMs = connectTimeoutMs;
        this.readTimeoutMs = readTimeoutMs;
        this.allowInsecureHttp = allowInsecureHttp;
    }

    /**
     * Where and when the hand-off was started, as the bank described the
     * desktop request it saw ({@code GET /qr-session/v1/{id}/initiation}).
     *
     * <p>The phone shows this to the user <em>before</em> it claims: "Sign-in
     * on &lt;device&gt; near &lt;location&gt; at &lt;time&gt; — was this you?"
     * A "no" means: do not claim (RFC 10027 section 6.1.16, request initiation
     * verification). The text is the bank's description, not proof: render it
     * as plain text.</p>
     */
    public static final class Initiation {
        /** The session asked about, as the server echoed it. */
        public final String sessionId;
        /** RFC 3339 date-time at which the desktop opened the session. */
        public final String createdAt;
        /** Remaining lifetime in whole seconds, 0 or more. */
        public final long expiresInSeconds;
        /** True when the desktop shows a two-digit code the user must type. */
        public final boolean bindingCodeRequired;
        /** The desktop as the bank describes it (e.g. "Chrome on Windows"), or null. */
        public final String initiatorDevice;
        /** Where the bank places the desktop (e.g. "Addis Ababa"), or null. */
        public final String initiatorLocation;

        Initiation(String sessionId, String createdAt, long expiresInSeconds, boolean bindingCodeRequired,
                   String initiatorDevice, String initiatorLocation) {
            this.sessionId = sessionId;
            this.createdAt = createdAt;
            this.expiresInSeconds = expiresInSeconds;
            this.bindingCodeRequired = bindingCodeRequired;
            this.initiatorDevice = initiatorDevice;
            this.initiatorLocation = initiatorLocation;
        }
    }

    /**
     * The server does not know the session (HTTP 404): it never existed, it
     * expired, or it was already claimed. The app tells the user the code is no
     * longer valid and claims nothing.
     */
    public static final class NoSuchSessionException extends IOException {
        private static final long serialVersionUID = 1L;

        NoSuchSessionException() {
            super("no such QR session (unknown, expired or already claimed)");
        }
    }

    /** Longest initiator text accepted: the gateway's own limit (1..64 characters). */
    static final int MAX_INITIATOR_CHARS = 64;

    // ------------------------------------------------------------------ parsing

    /**
     * Extracts the session id from a scanned QR payload.
     *
     * <p>Accepts the canonical {@code silentauth://qr-session/<id>} form and a
     * bare id, because a bank may render either. This string authorises the
     * claim, so anything else is refused rather than parsed hopefully.</p>
     *
     * @throws IOException when the payload is not a session reference
     */
    public static String parsePayload(String scanned) throws IOException {
        if (scanned == null || scanned.trim().length() == 0) {
            throw new IOException("empty QR payload");
        }
        String value = scanned.trim();
        if (value.regionMatches(true, 0, PAYLOAD_SCHEME, 0, PAYLOAD_SCHEME.length())) {
            value = value.substring(PAYLOAD_SCHEME.length());
        } else {
            int slash = value.lastIndexOf('/');
            if (slash >= 0 && slash < value.length() - 1) {
                value = value.substring(slash + 1);
            }
        }
        int query = value.indexOf('?');
        if (query >= 0) {
            value = value.substring(0, query);
        }
        if (!isSessionId(value)) {
            // The scanned text is whatever the camera saw - another app's link, a
            // Wi-Fi password - so it is never repeated in a message an app may log.
            throw new IOException("not a silent-auth QR payload");
        }
        return value;
    }

    /** A session id is a UUID; nothing else may be claimed. */
    static boolean isSessionId(String value) {
        if (value == null || value.length() != 36) {
            return false;
        }
        for (int i = 0; i < 36; i++) {
            char c = value.charAt(i);
            boolean dash = (i == 8 || i == 13 || i == 18 || i == 23);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (dash ? c != '-' : !hex) {
                return false;
            }
        }
        return true;
    }

    // -------------------------------------------------------------------- claim

    /**
     * Claims the hand-off over the cellular bearer.
     *
     * <p>The result is a verdict only for a 2xx answer that is one flat JSON
     * object about this session; anything else comes back with {@code state}
     * {@link QrState#UNKNOWN}, {@code verified} null and no reason.</p>
     *
     * @param bearer   a {@link CellularBearer} bound to the cellular {@code Network};
     *                 anything else leaves the socket on the default route and the
     *                 server will refuse the claim
     * @param accessTech the radio the bearer reports; also sent as the declaration
     * @throws CellularUnavailableException when the bearer cannot satisfy the
     *         requirement — the app must fall back to OTP
     * @throws IOException for a base URL the transport rules refuse, and for a
     *         redirect, which is never followed
     */
    public ClaimResult claim(String sasBaseUrl, String sessionId, CellularBearer bearer,
                             CellularRequirement requirement, String msisdn,
                             String operatorToken, String apiKeyNullable) throws IOException {
        return claim(sasBaseUrl, sessionId, bearer, requirement, msisdn, operatorToken, apiKeyNullable, null);
    }

    /**
     * {@link #claim(String, String, CellularBearer, CellularRequirement, String, String, String)}
     * with the binding code the desktop shows.
     *
     * <p>When the gateway runs with binding codes, the desktop displays two
     * digits next to the QR image; they are never inside the QR. The user types
     * them on the phone and they travel as the claim member {@code bindingCode}
     * (RFC 10027 section 6.1.17, request binding with out-of-band data). A
     * missing or wrong code consumes the session on the server and yields
     * {@code devicePhoneNumberVerified: false}, reason
     * {@code BINDING_CODE_MISMATCH}.</p>
     *
     * @param bindingCode exactly two ASCII digits as the user typed them, or
     *                    null to send none
     * @throws IOException when {@code bindingCode} is not two ASCII digits —
     *         before any request is built
     */
    public ClaimResult claim(String sasBaseUrl, String sessionId, CellularBearer bearer,
                             CellularRequirement requirement, String msisdn,
                             String operatorToken, String apiKeyNullable,
                             String bindingCode) throws IOException {
        requireSessionId(sessionId);
        if (bindingCode != null && !isBindingCode(bindingCode)) {
            // The typed text is not repeated: it is user input.
            throw new IOException("the binding code must be exactly two digits");
        }
        String base = SessionTupleClient.checkedBaseUrl(sasBaseUrl, allowInsecureHttp);
        boolean tokenPath = operatorToken != null && operatorToken.trim().length() > 0;
        AccessTech tech = bearer == null ? AccessTech.UNKNOWN : bearer.accessTech();
        if (!tokenPath) {
            CellularRequirement need = requirement == null
                    ? CellularRequirement.CELLULAR : requirement;
            need.check(tech);
        }
        String body = claimBody(msisdn, tokenPath ? AccessTech.WIFI : tech, operatorToken, bindingCode);
        URL url = new URL(base + "/qr-session/v1/" + sessionId + "/claim");
        Flat json = forSession(exchange(url, bearer, "POST", body, apiKeyNullable, tech), sessionId);
        return new ClaimResult(json.string("sessionId"), stateOf(json.string("state")),
                json.bool("devicePhoneNumberVerified"), json.string("fallbackReason"));
    }

    /** Exactly two ASCII digits, 00-99: the gateway's binding code format. */
    static boolean isBindingCode(String code) {
        return code != null && code.length() == 2
                && code.charAt(0) >= '0' && code.charAt(0) <= '9'
                && code.charAt(1) >= '0' && code.charAt(1) <= '9';
    }

    // ------------------------------------------------------------------- status

    /**
     * Reads the verdict the bank is polling for.
     *
     * <p>No verdict ({@code state} {@link QrState#UNKNOWN}, {@code verified}
     * null, no reason) when the answer is not 2xx, is not one flat JSON object,
     * is longer than {@link #MAX_BODY}, or names another session.</p>
     *
     * @throws IOException for a base URL the transport rules refuse, for a
     *         redirect (never followed), and on transport failure
     */
    public StatusResult status(String sasBaseUrl, String sessionId, Connector connector,
                               String apiKeyNullable) throws IOException {
        requireSessionId(sessionId);
        String base = SessionTupleClient.checkedBaseUrl(sasBaseUrl, allowInsecureHttp);
        URL url = new URL(base + "/qr-session/v1/" + sessionId);
        Flat json = forSession(exchange(url, connector, "GET", null, apiKeyNullable, null), sessionId);
        return new StatusResult(json.string("sessionId"), stateOf(json.string("state")),
                json.bool("devicePhoneNumberVerified"), json.string("fallbackReason"),
                json.string("decision"), json.number("expiresInSeconds"));
    }

    // --------------------------------------------------------------- initiation

    /**
     * Reads where and when the hand-off was started, so the user can refuse a
     * sign-in they did not start before the phone claims it.
     *
     * <p>No API key and no authorization: like the claim, this needs only the
     * id the phone scanned. The request changes nothing on the server.</p>
     *
     * <p>Strict, unlike the verdict reader: a context is shown to a person who
     * decides on it, so nothing is defaulted. Only a 200 answer about this very
     * session is read; it must be one JSON object without a member named twice,
     * with {@code sessionId} equal to the one asked for, an RFC 3339
     * {@code createdAt}, a whole {@code expiresInSeconds} of 0 or more and a
     * boolean {@code bindingCodeRequired}. {@code initiator}, when present, is an
     * object whose {@code device} and {@code location}, when present, are 1 to
     * 64 characters with no control, line-separator or bidirectional-override
     * character and no {@code <} or {@code >}.</p>
     *
     * @param connector the connection opener; null for the default route
     * @throws NoSuchSessionException for a 404: unknown, expired or already
     *         claimed — do not claim
     * @throws IOException for every other answer, for a redirect (never
     *         followed), for a refused base URL or session id (before any
     *         request), and on transport failure
     */
    public Initiation initiation(String sasBaseUrl, String sessionId, Connector connector)
            throws IOException {
        return initiation(sasBaseUrl, sessionId, null, connector);
    }

    /**
     * {@link #initiation(String, String, Connector)} with the tenant's
     * {@code X-Api-Key}: the gateway gates this read with the same tenant gate
     * as the claim (docs/design/camara-qr-handoff.md §10), so an app that
     * claims with a key reads with it.
     *
     * @param apiKeyNullable the tenant key, or null to send none
     */
    public Initiation initiation(String sasBaseUrl, String sessionId, String apiKeyNullable,
                                 Connector connector) throws IOException {
        requireSessionId(sessionId);
        String base = SessionTupleClient.checkedBaseUrl(sasBaseUrl, allowInsecureHttp);
        URL url = new URL(base + "/qr-session/v1/" + sessionId + "/initiation");
        String[] answer = new String[1];
        int status = send(url, connector, "GET", null, apiKeyNullable, null, answer);
        if (status == 404) {
            throw new NoSuchSessionException();
        }
        if (status != 200 || answer[0] == null) {
            throw new IOException("unusable initiation answer (HTTP " + status + ")");
        }
        return readInitiation(answer[0], sessionId);
    }

    /** The initiation context of `sessionId` in `body`, or an IOException. */
    static Initiation readInitiation(String body, String sessionId) throws IOException {
        java.util.Map<String, Object> fields;
        try {
            fields = JsonTree.object(body);
        } catch (JsonTree.Malformed unreadable) {
            throw new IOException("unreadable initiation answer");
        }
        Object echoed = fields.get("sessionId");
        if (!(echoed instanceof String) || !((String) echoed).equalsIgnoreCase(sessionId)) {
            throw new IOException("the initiation answer is not about this session");
        }
        Object created = fields.get("createdAt");
        if (!(created instanceof String) || !isRfc3339DateTime((String) created)) {
            throw new IOException("the initiation answer has no usable createdAt");
        }
        long expires = wholeSeconds(fields.get("expiresInSeconds"));
        if (expires < 0) {
            throw new IOException("the initiation answer has no usable expiresInSeconds");
        }
        Object required = fields.get("bindingCodeRequired");
        if (!(required instanceof Boolean)) {
            throw new IOException("the initiation answer has no usable bindingCodeRequired");
        }
        String device = null;
        String location = null;
        Object initiator = fields.get("initiator");
        if (initiator != null && initiator != JsonTree.NULL) {
            if (!(initiator instanceof java.util.Map)) {
                throw new IOException("the initiation answer has an unusable initiator");
            }
            @SuppressWarnings("unchecked")
            java.util.Map<String, Object> described = (java.util.Map<String, Object>) initiator;
            device = initiatorText(described.get("device"));
            location = initiatorText(described.get("location"));
        }
        return new Initiation((String) echoed, (String) created, expires, (Boolean) required,
                device, location);
    }

    /** Absent or JSON null: null. A displayable string: the string. Else refused. */
    private static String initiatorText(Object value) throws IOException {
        if (value == null || value == JsonTree.NULL) {
            return null;
        }
        if (!(value instanceof String) || !isDisplayable((String) value)) {
            throw new IOException("the initiation answer has an unusable initiator text");
        }
        return (String) value;
    }

    /**
     * 1 to {@link #MAX_INITIATOR_CHARS} code points, none of them a control
     * character (Unicode general category Cc), a line or paragraph separator, a
     * bidirectional formatting character (it can make "swodniW no emorhC" read
     * as something else), {@code <} or {@code >}. The gateway refuses control
     * characters and angle brackets on input; this is the same rule, read back,
     * plus what could reorder or break the line the user reads.
     */
    static boolean isDisplayable(String text) {
        int count = text.codePointCount(0, text.length());
        if (count < 1 || count > MAX_INITIATOR_CHARS) {
            return false;
        }
        for (int i = 0; i < text.length(); ) {
            int cp = text.codePointAt(i);
            i += Character.charCount(cp);
            int type = Character.getType(cp);
            if (type == Character.CONTROL || type == Character.LINE_SEPARATOR
                    || type == Character.PARAGRAPH_SEPARATOR || type == Character.SURROGATE
                    || cp == '<' || cp == '>' || isBidiControl(cp)) {
                return false;
            }
        }
        return true;
    }

    /** ALM, LRM, RLM and the embedding, override and isolate controls. */
    private static boolean isBidiControl(int cp) {
        return cp == 0x061C || cp == 0x200E || cp == 0x200F
                || (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069);
    }

    /** A whole JSON number, 0 or more, that fits a long; else -1. */
    private static long wholeSeconds(Object value) {
        if (!(value instanceof JsonTree.Num)) {
            return -1L;
        }
        String text = ((JsonTree.Num) value).text;
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) < '0' || text.charAt(i) > '9') {
                return -1L;                         // a sign, a fraction or an exponent
            }
        }
        try {
            return Long.parseLong(text);
        } catch (NumberFormatException tooLarge) {
            return -1L;
        }
    }

    /**
     * RFC 3339 section 5.6 {@code date-time}: full-date "T" partial-time
     * time-offset, with optional fractional seconds and "Z" or a numeric
     * offset; "T" and "Z" may be lower case (section 5.6, note). Field ranges per
     * section 5.6 (seconds up to 60 for a leap second). At most 64 characters.
     * Hand-written because {@code java.time} needs Android API 26.
     */
    static boolean isRfc3339DateTime(String s) {
        if (s == null || s.length() < 20 || s.length() > 64) {
            return false;
        }
        if (!digits(s, 0, 4) || s.charAt(4) != '-' || !digits(s, 5, 2) || s.charAt(7) != '-'
                || !digits(s, 8, 2) || (s.charAt(10) != 'T' && s.charAt(10) != 't')
                || !digits(s, 11, 2) || s.charAt(13) != ':' || !digits(s, 14, 2)
                || s.charAt(16) != ':' || !digits(s, 17, 2)) {
            return false;
        }
        int month = Integer.parseInt(s.substring(5, 7));
        int day = Integer.parseInt(s.substring(8, 10));
        if (month < 1 || month > 12 || day < 1 || day > 31
                || Integer.parseInt(s.substring(11, 13)) > 23
                || Integer.parseInt(s.substring(14, 16)) > 59
                || Integer.parseInt(s.substring(17, 19)) > 60) {
            return false;
        }
        int at = 19;
        if (s.charAt(at) == '.') {
            int from = ++at;
            while (at < s.length() && s.charAt(at) >= '0' && s.charAt(at) <= '9') {
                at++;
            }
            if (at == from) {
                return false;
            }
        }
        String offset = s.substring(at);
        if (offset.equals("Z") || offset.equals("z")) {
            return true;
        }
        return offset.length() == 6 && (offset.charAt(0) == '+' || offset.charAt(0) == '-')
                && digits(offset, 1, 2) && offset.charAt(3) == ':' && digits(offset, 4, 2)
                && Integer.parseInt(offset.substring(1, 3)) <= 23
                && Integer.parseInt(offset.substring(4, 6)) <= 59;
    }

    private static boolean digits(String s, int from, int count) {
        if (from + count > s.length()) {
            return false;
        }
        for (int i = from; i < from + count; i++) {
            if (s.charAt(i) < '0' || s.charAt(i) > '9') {
                return false;
            }
        }
        return true;
    }

    // ------------------------------------------------------------------ helpers

    /**
     * The id becomes a path segment of a request that carries the tenant API key
     * and leaves on the cellular bearer. Anything but a UUID could name another
     * resource ({@code ../}, {@code ?}), so it is refused before a URL is built.
     */
    private static void requireSessionId(String sessionId) throws IOException {
        if (!isSessionId(sessionId)) {
            throw new IOException("not a silent-auth QR session id");
        }
    }

    /**
     * The answer, when it is about the session that was asked for.
     *
     * <p>An answer that names another session - a mixed-up or cached one - is
     * no answer about this one, so none of it is read: not the verdict, not the
     * reason. An id that is not a string names no session. An answer that
     * carries no id, or JSON null, is read as before. A UUID is compared without
     * regard to letter case.</p>
     */
    private static Flat forSession(Flat json, String sessionId) {
        if (!json.has("sessionId")) {
            return json;
        }
        String echoed = json.string("sessionId");
        return echoed != null && echoed.equalsIgnoreCase(sessionId) ? json : Flat.NONE;
    }

    private static QrState stateOf(String raw) {
        if (raw == null) {
            return QrState.UNKNOWN;
        }
        try {
            return QrState.valueOf(raw.trim().toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException notInContract) {
            return QrState.UNKNOWN;
        }
    }

    static String claimBody(String msisdn, AccessTech accessTech, String operatorToken) {
        return claimBody(msisdn, accessTech, operatorToken, null);
    }

    static String claimBody(String msisdn, AccessTech accessTech, String operatorToken,
                            String bindingCode) {
        StringBuilder sb = new StringBuilder(128);
        sb.append('{');
        boolean first = true;
        if (msisdn != null && msisdn.trim().length() > 0) {
            sb.append("\"msisdn\":").append(Json.quote(msisdn));
            first = false;
        }
        if (accessTech != null && accessTech != AccessTech.UNKNOWN) {
            appendComma(sb, first);
            sb.append("\"accessTech\":").append(Json.quote(accessTech.name()));
            first = false;
        }
        if (operatorToken != null && operatorToken.trim().length() > 0) {
            appendComma(sb, first);
            sb.append("\"operatorToken\":").append(Json.quote(operatorToken));
            first = false;
        }
        if (bindingCode != null) {
            appendComma(sb, first);
            sb.append("\"bindingCode\":").append(Json.quote(bindingCode));
        }
        sb.append('}');
        return sb.toString();
    }

    private Flat exchange(URL url, Connector connector, String method, String body,
                          String apiKeyNullable, AccessTech declared) throws IOException {
        String[] answer = new String[1];
        int status = send(url, connector, method, body, apiKeyNullable, declared, answer);
        // Not 2xx: not an answer to the question asked. The gateway answers a
        // verdict with 2xx only, and a 401, a 404 or a proxy's 5xx page must
        // not be parsed for one. Its body was not read.
        return answer[0] == null ? Flat.NONE : Flat.of(answer[0]);
    }

    /**
     * One request. Returns the status; {@code answer[0]} is the body of a 2xx
     * answer (at most {@link #MAX_BODY} bytes, else empty) and null otherwise.
     *
     * <p>A redirect is never followed and is an {@link IOException}: the request
     * may carry the tenant key, the number or an operator token, and none of
     * them is sent on to wherever a {@code Location} points; on a pinned bearer
     * the next hop could also leave the cellular network.</p>
     */
    private int send(URL url, Connector connector, String method, String body,
                     String apiKeyNullable, AccessTech declared, String[] answer) throws IOException {
        URLConnection raw = (connector == null ? Connector.DEFAULT : connector).open(url);
        if (!(raw instanceof HttpURLConnection)) {
            throw new IOException("connector did not return an HTTP connection");
        }
        HttpURLConnection conn = (HttpURLConnection) raw;
        try {
            conn.setRequestMethod(method);
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(connectTimeoutMs);
            conn.setReadTimeout(readTimeoutMs);
            conn.setRequestProperty("Accept", "application/json");
            if (body != null) {
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/json");
            }
            if (declared != null && declared != AccessTech.UNKNOWN) {
                conn.setRequestProperty("X-Sas-Access-Tech", declared.name());
            }
            if (apiKeyNullable != null && apiKeyNullable.trim().length() > 0) {
                conn.setRequestProperty("X-Api-Key", apiKeyNullable);
            }
            if (body != null) {
                try (OutputStream out = conn.getOutputStream()) {
                    out.write(body.getBytes(StandardCharsets.UTF_8));
                }
            }
            int status = conn.getResponseCode();
            if (status >= 300 && status <= 399) {
                throw new IOException("the server answered with a redirect (HTTP " + status
                        + "); it is not followed");
            }
            if (status >= 200 && status <= 299) {
                answer[0] = readAll(conn.getInputStream());
            }
            return status;
        } finally {
            // Also on a failure: a socket left to the garbage collector is a
            // socket (and, on a pinned bearer, a radio) held for no one.
            conn.disconnect();
        }
    }

    /**
     * Reads the answer, up to {@link #MAX_BODY} bytes. A longer one comes back
     * empty - "no verdict" - instead of being buffered whole or parsed cut off.
     */
    private static String readAll(InputStream stream) throws IOException {
        if (stream == null) {
            return "";
        }
        try {
            byte[] buf = new byte[MAX_BODY + 1];
            int total = 0;
            int n;
            while (total < buf.length && (n = stream.read(buf, total, buf.length - total)) > 0) {
                total += n;
            }
            return total > MAX_BODY ? "" : new String(buf, 0, total, StandardCharsets.UTF_8);
        } finally {
            stream.close();
        }
    }

    static String trimTrailingSlash(String baseUrl) {
        return baseUrl != null && baseUrl.endsWith("/") && baseUrl.length() > 1
                ? baseUrl.substring(0, baseUrl.length() - 1)
                : baseUrl;
    }

    private static void appendComma(StringBuilder sb, boolean first) {
        if (!first) {
            sb.append(',');
        }
    }

    /**
     * Flat scalar fields of a JSON object, with their JSON types.
     *
     * <p>Deliberately unforgiving: anything that is not exactly one single-level
     * object of scalars comes back empty, so an unreadable answer reads as "no
     * verdict" rather than as a half-parsed approval. The text is read by
     * {@link JsonTree} (RFC 8259), which refuses what a second reader could
     * understand differently: a member named twice, text after the object, a
     * stray comma, an unquoted word.</p>
     *
     * <p>Values keep their type. {@link #bool} answers for the JSON literals
     * {@code true} and {@code false} only, {@link #string} for a JSON string
     * only, {@link #number} for a JSON number only: the string {@code "true"}
     * is not an approval, whatever its letter case.</p>
     *
     * <p>Hand-rolled because this artifact compiles without {@code android.jar},
     * so neither {@code org.json} nor a JSON library is on its classpath — and a
     * library that ships inside a bank app is a dependency the bank must audit.
     * The surface here is exactly the fields the SAS returns, all scalars.</p>
     */
    static final class Flat {

        /** No answer: every field reads as absent, so nothing is approved. */
        static final Flat NONE = new Flat(java.util.Collections.<String, Object>emptyMap());

        private final java.util.Map<String, Object> fields;

        private Flat(java.util.Map<String, Object> fields) {
            this.fields = fields;
        }

        static Flat of(String body) {
            java.util.Map<String, Object> fields;
            try {
                fields = JsonTree.object(body);
            } catch (JsonTree.Malformed unreadable) {
                return NONE;                        // not one JSON object: no verdict
            }
            for (Object value : fields.values()) {
                if (value instanceof java.util.Map || value instanceof java.util.List) {
                    return NONE;                    // nested: out of scope
                }
            }
            return new Flat(fields);
        }

        /** True when the member is there with a value; JSON null is an absent value. */
        boolean has(String field) {
            Object value = fields.get(field);
            return value != null && value != JsonTree.NULL;
        }

        /** The member when it is a JSON string, else null. */
        String string(String field) {
            Object value = fields.get(field);
            return value instanceof String ? (String) value : null;
        }

        /** The member when it is the JSON literal true or false, else null. */
        Boolean bool(String field) {
            Object value = fields.get(field);
            return value instanceof Boolean ? (Boolean) value : null;
        }

        /** The member when it is a whole JSON number, 0 or more, that fits a long; else -1. */
        long number(String field) {
            Object value = fields.get(field);
            if (!(value instanceof JsonTree.Num)) {
                return -1L;
            }
            try {
                long parsed = Long.parseLong(((JsonTree.Num) value).text);
                return parsed < 0 ? -1L : parsed;
            } catch (NumberFormatException notAWholeNumber) {
                return -1L;
            }
        }
    }
}
