/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * CAMARA Number Verification v2 device side. Java 8 / Android minSdk 24.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UnsupportedEncodingException;
import java.net.HttpURLConnection;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLEncoder;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * A real source of the GSMA TS.43 temporary token: runs the entitlement protocol
 * against the operator's entitlement server (ECS) with the SIM as the credential,
 * and returns the {@code TemporaryToken} of {@code AcquireTemporaryToken} — the
 * token {@link SilentLogin} hands to the bank backend for the SIM-based path.
 *
 * <h2>The wire (GSMA TS.43 v13.0; Google carrier onboarding guide v2.0, Annex A)</h2>
 * <pre>
 *  GET  ?EAP_ID=0&lt;IMSI&gt;@&lt;realm&gt;&amp;terminal_id&amp;app=ap2014…   Accept: eap-relay   (2.8.1 Figure 2)
 *     ◄ 200 eap-relay {"eap-relay-packet": EAP-Request/AKA-Challenge}  + Set-Cookie
 *  POST {"eap-relay-packet": EAP-Response/AKA-Challenge}    Cookie         (repeat per EAP round)
 *     ◄ 200 text/vnd.wap.connectivity-xml  TOKEN.token = AuthToken         (2.8.1 step 6, 2.9)
 *  GET  ?IMSI&amp;token=AuthToken&amp;operation=AcquireTemporaryToken&amp;operation_targets=GetPhoneNumber
 *     ◄ 200 connectivity-xml  APPLICATION: OperationResult=1, TemporaryToken,
 *                             TemporaryTokenExpiry, OperationTargets        (6.4.6, 6.5.7 Table 48)
 * </pre>
 * The AuthToken is kept in memory for the next call (2.8.5 fast authentication:
 * no new vector); a 511 on it starts a full EAP-AKA again (2.10 Table 13).
 *
 * <h2>Outcomes ({@link SilentLogin} reason codes)</h2>
 * <table>
 *   <caption>what fetch() returns</caption>
 *   <tr><td>the temporary token</td><td>OperationResult 1</td><td>SIM-based path tried</td></tr>
 *   <tr><td>null</td><td>no SIM; a SIM of another network; 403; EAP-Failure; the card rejected
 *       AUTN (Authentication-Reject, then 403); OperationResult other than 1</td>
 *       <td>{@code no_token}</td></tr>
 *   <tr><td>IOException</td><td>transport error, timeout, 3xx, 400, 405, 406, 5xx; malformed
 *       JSON, base64, EAP or XML; the server's AT_MAC or AT_CHECKCODE did not verify; the card
 *       failed; a document before EAP-AKA completed</td><td>{@code token_source_failed}</td></tr>
 * </table>
 * Both make {@link SilentLogin} fall back to the network-based login. Nothing here
 * ever returns a token that did not come out of a completed EAP-AKA run.
 *
 * <h2>EAP-AKA peer (RFC 4187)</h2>
 * Full authentication with the permanent identity only: no pseudonym and no fast
 * re-authentication identity is ever used (encrypted attributes are accepted and not
 * opened). AKA-Identity rounds are answered with the permanent identity and protected
 * with AT_CHECKCODE when the server asks for it. AT_RAND and AT_AUTN go to the card
 * first; keys are derived and AT_MAC verified only if the card accepts AUTN (§9.3);
 * AT_RES is sent only after AT_MAC verified (§9.4). Synchronisation failure is
 * answered with AT_AUTS in the same HTTP session (§9.6).
 *
 * <h2>Who may use it</h2>
 * {@link TelephonyIccAuthenticator} needs carrier privileges for the SIM: the
 * operator lists the app's signing certificate in the SIM's access rules. Without
 * them {@link #fetch()} throws, and {@link SilentLogin} falls back. See the README.
 *
 * <h2>Privacy and threading</h2>
 * Nothing is logged. Messages and {@link #toString()} carry neither the IMSI, the
 * tokens, the cookie, RAND/AUTN nor RES/CK/IK. {@link #fetch()} blocks on the calling
 * thread (the SDK starts none); call it off the main thread.
 */
public final class Ts43TokenSource implements OperatorTokenSource {

    /** TS.43 2.8.1 Figure 2: the EAP relay media type. */
    static final String RELAY = "application/vnd.gsma.eap-relay.v1.0+json";
    /** TS.43 2.8.1 step 6 and 2.9.1: the XML configuration document. */
    static final String XML = "text/vnd.wap.connectivity-xml";
    /** Answers are small (a relay packet, a document); anything larger is refused. */
    static final int MAX_BODY = 64 * 1024;
    /**
     * Relay rounds in one authentication: up to three AKA-Identity rounds (RFC 4187
     * §4.1.5 limits them to three), a Challenge, one resynchronised Challenge and a
     * Notification. A server asking for more is refused.
     */
    static final int MAX_RELAY_ROUNDS = 6;

    private final URL server;
    private final IccAuthenticator card;
    private final String mcc;
    private final String mnc;
    private final String realm;
    private final String terminalId;
    private final String terminalVendor;
    private final String terminalModel;
    private final String terminalSoftware;
    private final String appName;
    private final String appId;
    private final String operationTargets;
    private final String entitlementVersion;
    private final int connectMillis;
    private final int readMillis;
    private final Connector connector;
    private final String userAgent;

    private final Object lock = new Object();
    /** TS.43 2.8.5: the AuthToken of the last authentication, and the IMSI it belongs to. */
    private String authToken;
    private String authTokenImsi;

    private Ts43TokenSource(Builder b, URL server) {
        this.server = server;
        this.card = b.card;
        this.mcc = b.mcc;
        this.mnc = b.mnc;
        // TS 23.003 §19.3.2 (Root NAI), the form Annex A of the carrier onboarding guide
        // shows: nai.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org, the MNC padded to three digits.
        // Null when the home network is read from the SIM at fetch time (Telephony card only).
        this.realm = b.realm != null ? b.realm : b.mcc == null ? null : defaultRealm(b.mcc, b.mnc);
        this.terminalId = b.terminalId;
        this.terminalVendor = b.vendor != null ? b.vendor : buildField("android.os.Build", "MANUFACTURER");
        this.terminalModel = b.model != null ? b.model : buildField("android.os.Build", "MODEL");
        this.terminalSoftware = b.software != null ? b.software : buildField("android.os.Build$VERSION", "RELEASE");
        this.appName = b.appName;
        this.appId = b.appId;
        this.operationTargets = b.operationTargets;
        this.entitlementVersion = b.entitlementVersion;
        this.connectMillis = b.connectMillis;
        this.readMillis = b.readMillis;
        this.connector = b.connector;
        // TS.43 2.2.1: "PRD-TS43" enabler, then the RCC.07 C.4.1 terminal and OS
        // products (model at most 20 characters); the optional client product is omitted.
        this.userAgent = "PRD-TS43 term-" + product(terminalVendor, 32) + "/" + product(terminalModel, 20)
                + " OS-Android/" + product(terminalSoftware, 16);
    }

    /**
     * @param entitlementServer the operator's entitlement server URL, as agreed with it
     *                          ({@code https}; no query string)
     * @param card              the SIM: {@link TelephonyIccAuthenticator} on a handset
     */
    public static Builder builder(String entitlementServer, IccAuthenticator card) {
        return new Builder(entitlementServer, card);
    }

    /**
     * Runs the entitlement protocol once (or reuses the AuthToken) and returns a fresh,
     * single-use temporary token.
     *
     * @return the temporary token, or null when the operator gives none (see the class table)
     * @throws IOException on a transport failure, a malformed or unverifiable answer, or a card failure
     */
    private static String defaultRealm(String mcc, String mnc) {
        return "nai.epc.mnc" + (mnc.length() == 2 ? "0" + mnc : mnc) + ".mcc" + mcc + ".3gppnetwork.org";
    }

    @Override
    public String fetch() throws IOException {
        String mcc = this.mcc;
        String mnc = this.mnc;
        if (mcc == null) {
            // homeNetwork() was not configured: read it from the SIM (builder allows this only
            // for the Telephony card). No SIM, or no readable operator: no token, nothing sent.
            String[] home = ((TelephonyIccAuthenticator) card).homeNetwork();
            if (home == null) {
                return null;
            }
            mcc = home[0];
            mnc = home[1];
        }
        String imsi = card.subscriberId();
        if (imsi == null || imsi.isEmpty()) {
            return null;
        }
        // RFC 4187 §4.1.1.1 / §4.1.1.6: an IMSI is at most 15 decimal digits; MCC + MNC
        // + at least one MSIN digit make 6 the least that names a subscriber.
        if (!imsi.matches("[0-9]{6,15}")) {
            throw new IOException("the SIM reported a malformed IMSI");
        }
        if (!imsi.startsWith(mcc + mnc)) {
            return null; // a SIM of another network: this operator gives it no token
        }
        String cached;
        synchronized (lock) {
            cached = imsi.equals(authTokenImsi) ? authToken : null;
        }
        if (cached != null) {
            Acquired again = acquire(imsi, cached);
            if (!again.reauthenticate) {
                return again.token;
            }
            forgetAuthToken();
        }
        String fresh = authenticate(imsi, realm != null ? realm : defaultRealm(mcc, mnc));
        if (fresh == null) {
            return null;
        }
        remember(imsi, fresh);
        Acquired acquired = acquire(imsi, fresh);
        if (acquired.reauthenticate) {
            forgetAuthToken();
            throw new IOException("the entitlement server refused the AuthToken it had just issued (HTTP 511)");
        }
        return acquired.token;
    }

    /** Drops the AuthToken kept for fast authentication; the next fetch runs EAP-AKA. */
    public void forgetAuthToken() {
        synchronized (lock) {
            authToken = null;
            authTokenImsi = null;
        }
    }

    private void remember(String imsi, String token) {
        synchronized (lock) {
            authToken = token;
            authTokenImsi = imsi;
        }
    }

    @Override
    public String toString() {
        return "Ts43TokenSource[" + server.getHost() + ", " + appId + "]";
    }

    // ============================================================== step 1: EAP-AKA

    /** @return the AuthToken, or null when the server refused the subscriber */
    private String authenticate(String imsi, String realm) throws IOException {
        Peer peer = new Peer(("0" + imsi + "@" + realm).getBytes("UTF-8"), card);
        Cookies cookies = new Cookies();
        try {
            Map<String, String> q = common();
            q.put("EAP_ID", peer.identityString());
            Reply r = exchange("GET", q, null, RELAY, null, null, "EAP-AKA");
            for (int round = 0; ; round++) {
                cookies.update(r.setCookies);
                if (r.status == 403) {
                    return null; // TS.43 2.8.1 Table 7 / 2.10 Table 13: identity not authorised
                }
                if (r.status != 200) {
                    throw statusError(r, "EAP-AKA");
                }
                if (XML.equals(r.contentType)) {
                    if (!peer.challengeAnswered) {
                        throw new IOException("the entitlement server sent a document before EAP-AKA completed");
                    }
                    String token = Document.parse(r.body).first("TOKEN").get("token");
                    if (token == null || token.trim().isEmpty()) {
                        throw new IOException("the entitlement server's document carries no TOKEN");
                    }
                    return token;
                }
                if (!RELAY.equals(r.contentType)) {
                    throw new IOException("the entitlement server answered EAP-AKA with an unexpected Content-Type");
                }
                if (round >= MAX_RELAY_ROUNDS) {
                    throw new IOException("the entitlement server asked for too many EAP rounds");
                }
                byte[] response = peer.respond(relayPacket(r.body));
                if (peer.failure) {
                    return null; // EAP-Failure in the relay
                }
                if (response == null) {
                    throw new IOException("the entitlement server sent an EAP packet that needs no answer");
                }
                if (peer.cardFailure != null || peer.refusal != null) {
                    // RFC 4187 §6.3.1: tell the server (Client-Error), then stop either way.
                    try {
                        exchange("POST", null, cookies.header(), RELAY + "," + XML, RELAY, relayBody(response),
                                "EAP-AKA");
                    } catch (IOException ignored) {
                        // The local reason is the one that matters.
                    }
                    if (peer.cardFailure != null) {
                        throw peer.cardFailure;
                    }
                    throw new IOException(peer.refusal);
                }
                r = exchange("POST", null, cookies.header(), RELAY + "," + XML, RELAY, relayBody(response),
                        "EAP-AKA");
            }
        } finally {
            peer.wipe();
        }
    }

    // ============================================================== step 2: the temporary token

    /** The answer to AcquireTemporaryToken. */
    private static final class Acquired {
        final String token;
        final boolean reauthenticate;

        Acquired(String token, boolean reauthenticate) {
            this.token = token;
            this.reauthenticate = reauthenticate;
        }
    }

    private Acquired acquire(String imsi, String token) throws IOException {
        // TS.43 6.4.6 (Table 33) and Annex A Step 2: the round-1 parameters with IMSI and
        // token instead of EAP_ID, plus operation and operation_targets (6.2 Table 27).
        Map<String, String> q = common();
        q.put("IMSI", imsi);
        q.put("token", token);
        q.put("operation", "AcquireTemporaryToken");
        q.put("operation_targets", operationTargets);
        Reply r = exchange("GET", q, null, XML, null, null, "AcquireTemporaryToken");
        if (r.status == 511) {
            return new Acquired(null, true); // 2.10 Table 13: token expired, authenticate again
        }
        if (r.status == 403) {
            return new Acquired(null, false);
        }
        if (r.status != 200) {
            throw statusError(r, "AcquireTemporaryToken");
        }
        if (!XML.equals(r.contentType)) {
            throw new IOException("the entitlement server answered AcquireTemporaryToken with an unexpected Content-Type");
        }
        Document doc = Document.parse(r.body);
        String repeated = doc.first("TOKEN").get("token");
        if (repeated != null && !repeated.trim().isEmpty() && !repeated.equals(token)) {
            remember(imsi, repeated); // 2.8.5: the newest AuthToken replaces the earlier one
        }
        Map<String, String> app = doc.application(appId);
        if (app == null) {
            throw new IOException("the entitlement server's document has no APPLICATION for the requested AppID");
        }
        // 6.5.1 Table 38: OperationResult is mandatory; 1 is SUCCESS, every other value
        // (100 general error, 101 invalid operation, 102 invalid parameter, 103, 104) ends
        // the procedure without a token.
        String result = app.get("OperationResult");
        if (result == null || !result.matches("[0-9]{1,4}")) {
            throw new IOException("the entitlement server's APPLICATION has no OperationResult");
        }
        if (!"1".equals(result)) {
            return new Acquired(null, false);
        }
        // 6.5.7 Table 48: TemporaryToken and TemporaryTokenExpiry come with a success.
        String temporary = app.get("TemporaryToken");
        if (temporary == null || temporary.trim().isEmpty() || app.get("TemporaryTokenExpiry") == null) {
            throw new IOException("the entitlement server reported success without a temporary token");
        }
        return new Acquired(temporary, false);
    }

    /** TS.43 2.3 Table 4 parameters of every request, in the order Annex A shows them. */
    private Map<String, String> common() {
        Map<String, String> q = new LinkedHashMap<String, String>();
        q.put("terminal_id", terminalId);
        if (appName != null) {
            q.put("app_name", appName);
        }
        q.put("app", appId);
        q.put("terminal_vendor", terminalVendor);
        q.put("terminal_model", terminalModel);
        q.put("terminal_sw_version", terminalSoftware);
        // RCC.14 "vers": the configuration version the client holds; this client keeps none.
        q.put("vers", "0");
        q.put("entitlement_version", entitlementVersion);
        return q;
    }

    // ============================================================== HTTP

    /** One answer: status, media type without parameters, cookies set, body. */
    static final class Reply {
        final int status;
        final String contentType;
        final List<String> setCookies;
        final byte[] body;
        final String retryAfter;

        Reply(int status, String contentType, List<String> setCookies, byte[] body, String retryAfter) {
            this.status = status;
            this.contentType = contentType;
            this.setCookies = setCookies;
            this.body = body;
            this.retryAfter = retryAfter;
        }
    }

    private Reply exchange(String method, Map<String, String> query, String cookie, String accept,
                           String contentType, byte[] body, String step) throws IOException {
        URL url = query == null ? server : new URL(server.toExternalForm() + "?" + encode(query));
        URLConnection opened = connector.open(url);
        if (!(opened instanceof HttpURLConnection)) {
            throw new IOException("the connector did not open an HTTP connection");
        }
        HttpURLConnection c = (HttpURLConnection) opened;
        try {
            c.setInstanceFollowRedirects(false); // a redirect is an error, never followed
            c.setUseCaches(false);
            c.setConnectTimeout(connectMillis);
            c.setReadTimeout(readMillis);
            c.setRequestMethod(method);
            c.setRequestProperty("User-Agent", userAgent);
            c.setRequestProperty("Accept", accept);
            if (cookie != null) {
                c.setRequestProperty("Cookie", cookie);
            }
            if (body != null) {
                c.setRequestProperty("Content-Type", contentType);
                c.setDoOutput(true);
                c.setFixedLengthStreamingMode(body.length);
                OutputStream out = c.getOutputStream();
                try {
                    out.write(body);
                } finally {
                    out.close();
                }
            }
            int status = c.getResponseCode();
            if (status < 0) {
                throw new IOException("the entitlement server's answer to " + step + " is not HTTP");
            }
            String type = c.getContentType();
            if (type != null) {
                int semicolon = type.indexOf(';');
                type = (semicolon < 0 ? type : type.substring(0, semicolon)).trim().toLowerCase();
            }
            List<String> cookies = new ArrayList<String>();
            Map<String, List<String>> headers = c.getHeaderFields();
            if (headers != null) {
                for (Map.Entry<String, List<String>> h : headers.entrySet()) {
                    if (h.getKey() != null && "set-cookie".equalsIgnoreCase(h.getKey()) && h.getValue() != null) {
                        cookies.addAll(h.getValue());
                    }
                }
            }
            InputStream in = status >= 400 ? c.getErrorStream() : c.getInputStream();
            return new Reply(status, type, cookies, readLimited(in), c.getHeaderField("Retry-After"));
        } finally {
            c.disconnect();
        }
    }

    private static byte[] readLimited(InputStream in) throws IOException {
        if (in == null) {
            return new byte[0];
        }
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            for (int n; (n = in.read(buf)) > 0; ) {
                if (out.size() + n > MAX_BODY) {
                    throw new IOException("the entitlement server's answer is too large");
                }
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    private static IOException statusError(Reply r, String step) {
        String hint;
        if (r.status >= 300 && r.status < 400) {
            hint = " (redirects are not followed)";
        } else if (r.status == 400 || r.status == 405 || r.status == 406) {
            hint = " (check the agreed URL, app id, entitlement_version and realm)";
        } else if (r.status == 503 && r.retryAfter != null && r.retryAfter.matches("[0-9]{1,6}")) {
            hint = " (Retry-After " + r.retryAfter + " s)";
        } else {
            hint = "";
        }
        return new IOException("the entitlement server answered HTTP " + r.status + " to " + step + hint);
    }

    private static String encode(Map<String, String> query) throws UnsupportedEncodingException {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> p : query.entrySet()) {
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(p.getKey()).append('=').append(URLEncoder.encode(p.getValue(), "UTF-8"));
        }
        return sb.toString();
    }

    /** The session cookie(s) of TS.43 2.8.1 Figure 2: whatever the server set, returned as set. */
    static final class Cookies {
        private final Map<String, String> values = new LinkedHashMap<String, String>();

        void update(List<String> setCookies) {
            for (String header : setCookies) {
                String pair = header.split(";", 2)[0].trim();
                int eq = pair.indexOf('=');
                if (eq <= 0) {
                    continue;
                }
                String name = pair.substring(0, eq).trim();
                String value = pair.substring(eq + 1).trim();
                if (value.isEmpty() || header.toLowerCase().contains("max-age=0")) {
                    values.remove(name);
                } else {
                    values.put(name, value);
                }
            }
        }

        /** @return the Cookie header value, or null when no cookie was set */
        String header() {
            if (values.isEmpty()) {
                return null;
            }
            StringBuilder sb = new StringBuilder();
            for (Map.Entry<String, String> c : values.entrySet()) {
                if (sb.length() > 0) {
                    sb.append("; ");
                }
                sb.append(c.getKey()).append('=').append(c.getValue());
            }
            return sb.toString();
        }
    }

    // ============================================================== relay JSON and base64

    /** TS.43 2.8.1 Figure 2: {"eap-relay-packet": "&lt;base64 EAP packet&gt;"}. */
    static byte[] relayPacket(byte[] body) throws IOException {
        Map<String, Object> json;
        try {
            json = JsonTree.object(new String(body, "UTF-8"));
        } catch (JsonTree.Malformed e) {
            throw new IOException("the entitlement server's relay answer is not JSON");
        }
        Object packet = json.get("eap-relay-packet");
        if (!(packet instanceof String)) {
            throw new IOException("the entitlement server's relay answer has no eap-relay-packet");
        }
        return base64Decode((String) packet);
    }

    static byte[] relayBody(byte[] packet) {
        try {
            return ("{\"eap-relay-packet\":\"" + base64Encode(packet) + "\"}").getBytes("UTF-8");
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    private static final char[] B64 =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();

    /** RFC 4648 §4 base64 with padding (java.util.Base64 needs Android API 26). */
    static String base64Encode(byte[] data) {
        StringBuilder sb = new StringBuilder((data.length + 2) / 3 * 4);
        for (int i = 0; i < data.length; i += 3) {
            int b0 = data[i] & 0xff;
            int b1 = i + 1 < data.length ? data[i + 1] & 0xff : 0;
            int b2 = i + 2 < data.length ? data[i + 2] & 0xff : 0;
            sb.append(B64[b0 >> 2]).append(B64[((b0 & 3) << 4) | (b1 >> 4)]);
            sb.append(i + 1 < data.length ? B64[((b1 & 15) << 2) | (b2 >> 6)] : '=');
            sb.append(i + 2 < data.length ? B64[b2 & 63] : '=');
        }
        return sb.toString();
    }

    /** Strict RFC 4648 §4 decoding: standard alphabet, padded, nothing else. */
    static byte[] base64Decode(String text) throws IOException {
        if (text.length() == 0 || text.length() % 4 != 0) {
            throw new IOException("malformed base64 in the relay answer");
        }
        int pad = text.endsWith("==") ? 2 : text.endsWith("=") ? 1 : 0;
        byte[] out = new byte[text.length() / 4 * 3 - pad];
        int o = 0;
        for (int i = 0; i < text.length(); i += 4) {
            int[] v = new int[4];
            for (int j = 0; j < 4; j++) {
                char ch = text.charAt(i + j);
                boolean last = i + 4 == text.length();
                if (ch == '=' && last && j >= 4 - pad) {
                    v[j] = 0;
                    continue;
                }
                v[j] = ch < 128 ? indexOf(ch) : -1;
                if (v[j] < 0) {
                    throw new IOException("malformed base64 in the relay answer");
                }
            }
            int n = (v[0] << 18) | (v[1] << 12) | (v[2] << 6) | v[3];
            out[o++] = (byte) (n >> 16);
            if (o < out.length) {
                out[o++] = (byte) (n >> 8);
            }
            if (o < out.length) {
                out[o++] = (byte) n;
            }
        }
        return out;
    }

    private static int indexOf(char ch) {
        if (ch >= 'A' && ch <= 'Z') {
            return ch - 'A';
        }
        if (ch >= 'a' && ch <= 'z') {
            return ch - 'a' + 26;
        }
        if (ch >= '0' && ch <= '9') {
            return ch - '0' + 52;
        }
        return ch == '+' ? 62 : ch == '/' ? 63 : -1;
    }

    // ============================================================== the XML document

    /**
     * The characteristics of a {@code wap-provisioningdoc} (TS.43 2.9.2, 2.9.3): type →
     * its direct {@code parm} name/value pairs. A scanner, not a general XML parser:
     * Android's DOM factory rejects the hardening features, and a document type
     * declaration or entity declaration is refused outright.
     */
    static final class Document {
        private static final Pattern TAG = Pattern.compile(
                "<characteristic\\b([^>]*?)(/?)>|</characteristic\\s*>|<parm\\b([^>]*?)/?>");
        private static final Pattern ATTRIBUTE = Pattern.compile("([A-Za-z_][\\w.-]*)\\s*=\\s*(\"([^\"]*)\"|'([^']*)')");

        private final Map<String, List<Map<String, String>>> characteristics =
                new LinkedHashMap<String, List<Map<String, String>>>();

        static Document parse(byte[] body) throws IOException {
            String text = new String(body, "UTF-8");
            if (text.contains("<!DOCTYPE") || text.contains("<!ENTITY")) {
                throw new IOException("the entitlement server's document declares a DTD");
            }
            if (!text.contains("<wap-provisioningdoc")) {
                throw new IOException("the entitlement server's document is not a wap-provisioningdoc");
            }
            Document doc = new Document();
            List<Map<String, String>> stack = new ArrayList<Map<String, String>>();
            Matcher m = TAG.matcher(text);
            while (m.find()) {
                if (m.group(1) != null) {
                    Map<String, String> parms = new LinkedHashMap<String, String>();
                    String type = attributes(m.group(1)).get("type");
                    List<Map<String, String>> list = doc.characteristics.get(type);
                    if (list == null) {
                        list = new ArrayList<Map<String, String>>();
                        doc.characteristics.put(type, list);
                    }
                    list.add(parms);
                    if (m.group(2).isEmpty()) {
                        stack.add(parms);
                    }
                } else if (m.group(0).startsWith("</")) {
                    if (stack.isEmpty()) {
                        throw new IOException("the entitlement server's document is not well formed");
                    }
                    stack.remove(stack.size() - 1);
                } else if (!stack.isEmpty()) {
                    Map<String, String> a = attributes(m.group(3));
                    if (a.get("name") != null && a.get("value") != null) {
                        stack.get(stack.size() - 1).put(a.get("name"), a.get("value"));
                    }
                }
            }
            if (!stack.isEmpty()) {
                throw new IOException("the entitlement server's document is not well formed");
            }
            return doc;
        }

        /** The first characteristic of {@code type}; empty when there is none. */
        Map<String, String> first(String type) {
            List<Map<String, String>> list = characteristics.get(type);
            return list == null || list.isEmpty() ? new LinkedHashMap<String, String>() : list.get(0);
        }

        /** The APPLICATION characteristic whose AppID is {@code appId} (TS.43 2.9.2), or null. */
        Map<String, String> application(String appId) {
            List<Map<String, String>> list = characteristics.get("APPLICATION");
            if (list != null) {
                for (Map<String, String> app : list) {
                    if (appId.equals(app.get("AppID"))) {
                        return app;
                    }
                }
            }
            return null;
        }

        private static Map<String, String> attributes(String text) throws IOException {
            Map<String, String> out = new LinkedHashMap<String, String>();
            Matcher a = ATTRIBUTE.matcher(text);
            while (a.find()) {
                out.put(a.group(1), unescape(a.group(3) != null ? a.group(3) : a.group(4)));
            }
            return out;
        }

        /** The five predefined entities and character references (XML 1.0 §4.6, §4.1). */
        private static String unescape(String s) throws IOException {
            if (s.indexOf('&') < 0) {
                return s;
            }
            StringBuilder sb = new StringBuilder(s.length());
            for (int i = 0; i < s.length(); i++) {
                char ch = s.charAt(i);
                if (ch != '&') {
                    sb.append(ch);
                    continue;
                }
                int end = s.indexOf(';', i);
                if (end < 0) {
                    throw new IOException("the entitlement server's document has a broken reference");
                }
                String ref = s.substring(i + 1, end);
                if ("amp".equals(ref)) {
                    sb.append('&');
                } else if ("lt".equals(ref)) {
                    sb.append('<');
                } else if ("gt".equals(ref)) {
                    sb.append('>');
                } else if ("quot".equals(ref)) {
                    sb.append('"');
                } else if ("apos".equals(ref)) {
                    sb.append('\'');
                } else if (ref.matches("#[0-9]{1,7}")) {
                    sb.appendCodePoint(Integer.parseInt(ref.substring(1)));
                } else if (ref.matches("#x[0-9A-Fa-f]{1,6}")) {
                    sb.appendCodePoint(Integer.parseInt(ref.substring(2), 16));
                } else {
                    throw new IOException("the entitlement server's document has an unknown entity");
                }
                i = end;
            }
            return sb.toString();
        }
    }

    // ============================================================== the EAP-AKA peer

    /** RFC 3748 §4: EAP codes. */
    static final int CODE_REQUEST = 1;
    static final int CODE_RESPONSE = 2;
    static final int CODE_SUCCESS = 3;
    static final int CODE_FAILURE = 4;
    /** RFC 3748 §5: Identity 1, Notification 2, Nak 3; RFC 4187 §8.1: EAP-AKA 23. */
    static final int TYPE_IDENTITY = 1;
    static final int TYPE_NOTIFICATION = 2;
    static final int TYPE_NAK = 3;
    static final int TYPE_AKA = 23;
    /** RFC 4187 §11: Subtypes. */
    static final int SUBTYPE_CHALLENGE = 1;
    static final int SUBTYPE_AUTHENTICATION_REJECT = 2;
    static final int SUBTYPE_SYNCHRONIZATION_FAILURE = 4;
    static final int SUBTYPE_IDENTITY = 5;
    static final int SUBTYPE_NOTIFICATION = 12;
    static final int SUBTYPE_CLIENT_ERROR = 14;
    /** RFC 4187 §11: attribute types. */
    static final int AT_RAND = 1;
    static final int AT_AUTN = 2;
    static final int AT_RES = 3;
    static final int AT_AUTS = 4;
    static final int AT_PADDING = 6;
    static final int AT_PERMANENT_ID_REQ = 10;
    static final int AT_MAC = 11;
    static final int AT_NOTIFICATION = 12;
    static final int AT_ANY_ID_REQ = 13;
    static final int AT_IDENTITY = 14;
    static final int AT_FULLAUTH_ID_REQ = 17;
    static final int AT_COUNTER = 19;
    static final int AT_COUNTER_TOO_SMALL = 20;
    static final int AT_NONCE_S = 21;
    static final int AT_CLIENT_ERROR_CODE = 22;
    static final int AT_IV = 129;
    static final int AT_ENCR_DATA = 130;
    static final int AT_NEXT_PSEUDONYM = 132;
    static final int AT_NEXT_REAUTH_ID = 133;
    static final int AT_CHECKCODE = 134;
    static final int AT_RESULT_IND = 135;
    private static final int[] KNOWN = {AT_RAND, AT_AUTN, AT_RES, AT_AUTS, AT_PADDING, AT_PERMANENT_ID_REQ,
        AT_MAC, AT_NOTIFICATION, AT_ANY_ID_REQ, AT_IDENTITY, AT_FULLAUTH_ID_REQ, AT_COUNTER,
        AT_COUNTER_TOO_SMALL, AT_NONCE_S, AT_CLIENT_ERROR_CODE, AT_IV, AT_ENCR_DATA, AT_NEXT_PSEUDONYM,
        AT_NEXT_REAUTH_ID, AT_CHECKCODE, AT_RESULT_IND};

    /** One attribute: its type, its value (after Type and Length), and where it starts. */
    static final class Attribute {
        final int type;
        final byte[] value;
        final int offset;

        Attribute(int type, byte[] value, int offset) {
            this.type = type;
            this.value = value;
            this.offset = offset;
        }
    }

    /**
     * The peer side of one EAP-AKA exchange. Fail closed: AT_RES leaves only after the
     * card accepted AUTN and AT_MAC verified.
     */
    static final class Peer {
        private final byte[] identity;
        private final IccAuthenticator card;
        /** RFC 4187 §10.13: the AKA-Identity packets as transmitted, in order. */
        private final ByteArrayOutputStream transcript = new ByteArrayOutputStream();
        private int identityRounds;
        private byte[] kAut;
        boolean challengeAnswered;
        boolean notificationSeen;
        /** An EAP-Failure arrived. */
        boolean failure;
        /** Set when the peer refused the server (its AT_MAC or AT_CHECKCODE); the reason. */
        String refusal;
        /** The card failed; thrown after the Client-Error went out. */
        IOException cardFailure;

        Peer(byte[] identity, IccAuthenticator card) {
            this.identity = identity;
            this.card = card;
        }

        String identityString() throws UnsupportedEncodingException {
            return new String(identity, "UTF-8");
        }

        /** @return the EAP response to send, or null when none is due */
        byte[] respond(byte[] packet) throws IOException {
            // RFC 3748 §4: Code, Identifier, 2-octet Length; Type follows for Request/Response.
            if (packet.length < 4) {
                throw new IOException("malformed EAP packet in the relay answer");
            }
            int code = packet[0] & 0xff;
            int id = packet[1] & 0xff;
            int length = ((packet[2] & 0xff) << 8) | (packet[3] & 0xff);
            if (length < 4 || length > packet.length) {
                throw new IOException("malformed EAP packet in the relay answer");
            }
            byte[] wire = length == packet.length ? packet : Arrays.copyOf(packet, length);
            if (code == CODE_FAILURE) {
                failure = true;
                return null;
            }
            if (code == CODE_SUCCESS) {
                throw new IOException("EAP-Success in the relay: TS.43 ends a successful run with the document");
            }
            if (code != CODE_REQUEST || length < 5) {
                throw new IOException("the relay carried an EAP packet that is not a request");
            }
            int type = wire[4] & 0xff;
            if (type == TYPE_IDENTITY) {
                return plain(id, TYPE_IDENTITY, identity); // RFC 3748 §5.1
            }
            if (type == TYPE_NOTIFICATION) {
                return plain(id, TYPE_NOTIFICATION, new byte[0]); // RFC 3748 §5.2
            }
            if (type != TYPE_AKA) {
                return plain(id, TYPE_NAK, new byte[] {TYPE_AKA}); // RFC 3748 §5.3.1
            }
            if (length < 8) {
                return clientError(id);
            }
            List<Attribute> attributes = parseAttributes(wire);
            if (attributes == null) {
                return clientError(id); // RFC 4187 §6.3.1: the request cannot be parsed
            }
            switch (wire[5] & 0xff) {
                case SUBTYPE_IDENTITY:
                    return onIdentity(id, wire, attributes);
                case SUBTYPE_CHALLENGE:
                    return onChallenge(id, wire, attributes);
                case SUBTYPE_NOTIFICATION:
                    return onNotification(id, wire, attributes);
                default:
                    return clientError(id); // §6.3.1: unexpected Subtype (no re-authentication state)
            }
        }

        /** RFC 4187 §9.1, §9.2: answered with the permanent identity in AT_IDENTITY (§10.5). */
        private byte[] onIdentity(int id, byte[] wire, List<Attribute> attributes) {
            if (challengeAnswered || identityRounds >= 3) {
                return clientError(id);
            }
            int requests = 0;
            for (Attribute a : attributes) {
                if (a.type == AT_PERMANENT_ID_REQ || a.type == AT_ANY_ID_REQ || a.type == AT_FULLAUTH_ID_REQ) {
                    requests++;
                } else if (!ignorable(a.type)) {
                    return clientError(id);
                }
            }
            if (requests != 1) {
                return clientError(id); // §9.1: exactly one identity request attribute
            }
            identityRounds++;
            byte[] value = new byte[2 + identity.length];
            value[0] = (byte) (identity.length >> 8);
            value[1] = (byte) identity.length;
            System.arraycopy(identity, 0, value, 2, identity.length);
            byte[] response = aka(id, SUBTYPE_IDENTITY, attribute(AT_IDENTITY, value));
            transcript.write(wire, 0, wire.length);
            transcript.write(response, 0, response.length);
            return response;
        }

        /** RFC 4187 §9.3, §9.4, §9.5, §9.6. */
        private byte[] onChallenge(int id, byte[] wire, List<Attribute> attributes) throws IOException {
            if (challengeAnswered) {
                return clientError(id);
            }
            Attribute rand = null;
            Attribute autn = null;
            Attribute mac = null;
            Attribute checkcode = null;
            boolean iv = false;
            boolean encr = false;
            for (Attribute a : attributes) {
                switch (a.type) {
                    case AT_RAND:
                        if (rand != null) {
                            return clientError(id);
                        }
                        rand = a;
                        break;
                    case AT_AUTN:
                        if (autn != null) {
                            return clientError(id);
                        }
                        autn = a;
                        break;
                    case AT_MAC:
                        if (mac != null) {
                            return clientError(id);
                        }
                        mac = a;
                        break;
                    case AT_CHECKCODE:
                        if (checkcode != null) {
                            return clientError(id);
                        }
                        checkcode = a;
                        break;
                    case AT_IV:
                        iv = true;
                        break;
                    case AT_ENCR_DATA:
                        encr = true;
                        break;
                    case AT_RESULT_IND:
                        break; // §6.2: the peer may leave it unanswered
                    default:
                        if (!ignorable(a.type)) {
                            return clientError(id);
                        }
                }
            }
            // §10.6, §10.7, §10.15: two reserved octets, then 16 octets.
            if (rand == null || autn == null || mac == null || iv != encr
                    || rand.value.length != 18 || autn.value.length != 18 || mac.value.length != 18) {
                return clientError(id);
            }
            IccAuthenticator.AkaResult result;
            try {
                result = card.authenticate(Arrays.copyOfRange(rand.value, 2, 18),
                        Arrays.copyOfRange(autn.value, 2, 18));
            } catch (IOException e) {
                cardFailure = e;
                return clientError(id);
            } catch (RuntimeException e) {
                cardFailure = new IOException("the SIM could not run AKA");
                return clientError(id);
            }
            if (result == null) {
                cardFailure = new IOException("the SIM gave no AKA answer");
                return clientError(id);
            }
            try {
                switch (result.kind()) {
                    case AUTHENTICATION_REJECTED:
                        return aka(id, SUBTYPE_AUTHENTICATION_REJECT); // §9.5: no attributes
                    case SYNCHRONISATION_FAILURE:
                        return aka(id, SUBTYPE_SYNCHRONIZATION_FAILURE, attribute(AT_AUTS, result.auts())); // §9.6, §10.9
                    default:
                        break;
                }
                // §7: MK = SHA1(Identity | IK | CK), the identity of the last AT_IDENTITY sent or
                // else the EAP identity (here both are the permanent identity, as sent).
                kAut = kAut(identity, result.ik(), result.ck());
                byte[] zeroed = wire.clone();
                Arrays.fill(zeroed, mac.offset + 4, mac.offset + 20, (byte) 0);
                if (!MessageDigest.isEqual(mac(kAut, zeroed), Arrays.copyOfRange(mac.value, 2, 18))) {
                    refusal = "the entitlement server's AT_MAC did not verify: the Challenge is refused";
                    return clientError(id); // §9.3, §6.3.1
                }
                byte[] expected = null;
                if (checkcode != null) {
                    // §10.13: empty when there was no AKA-Identity round, else SHA-1 over it.
                    expected = transcript.size() == 0 ? new byte[0] : sha1(transcript.toByteArray());
                    byte[] got = Arrays.copyOfRange(checkcode.value, 2, checkcode.value.length);
                    if (!MessageDigest.isEqual(expected, got)) {
                        refusal = "the entitlement server's AT_CHECKCODE did not verify: the Challenge is refused";
                        return clientError(id);
                    }
                }
                byte[] res = result.res();
                // §10.8: RES length in bits, RES, zero padding to a multiple of 4 octets.
                byte[] resValue = new byte[2 + res.length];
                resValue[0] = (byte) ((res.length * 8) >> 8);
                resValue[1] = (byte) (res.length * 8);
                System.arraycopy(res, 0, resValue, 2, res.length);
                List<byte[]> out = new ArrayList<byte[]>();
                out.add(attribute(AT_RES, resValue));
                if (expected != null) {
                    out.add(attribute(AT_CHECKCODE, concat(new byte[2], expected)));
                }
                out.add(attribute(AT_MAC, new byte[18]));
                byte[] response = aka(id, SUBTYPE_CHALLENGE, out.toArray(new byte[0][]));
                Arrays.fill(resValue, (byte) 0);
                sign(response);
                challengeAnswered = true;
                return response;
            } finally {
                result.wipe();
            }
        }

        /**
         * RFC 4187 §9.10, §9.11, §6.1. The codes of §10.19 set the P bit (0x4000) for the
         * phase before authentication — "General failure" is 16384 — and such a
         * notification carries no AT_MAC; without it AT_MAC must be there and verify.
         */
        private byte[] onNotification(int id, byte[] wire, List<Attribute> attributes) {
            if (notificationSeen) {
                return clientError(id);
            }
            Attribute code = null;
            Attribute mac = null;
            for (Attribute a : attributes) {
                if (a.type == AT_NOTIFICATION && code == null) {
                    code = a;
                } else if (a.type == AT_MAC && mac == null) {
                    mac = a;
                } else if (a.type != AT_IV && a.type != AT_ENCR_DATA && !ignorable(a.type)) {
                    return clientError(id);
                }
            }
            if (code == null || code.value.length != 2) {
                return clientError(id);
            }
            int value = ((code.value[0] & 0xff) << 8) | (code.value[1] & 0xff);
            notificationSeen = true;
            if ((value & 0x4000) != 0) {
                if (mac != null) {
                    return clientError(id);
                }
                return aka(id, SUBTYPE_NOTIFICATION);
            }
            if (!challengeAnswered || mac == null || mac.value.length != 18) {
                return clientError(id);
            }
            byte[] zeroed = wire.clone();
            Arrays.fill(zeroed, mac.offset + 4, mac.offset + 20, (byte) 0);
            if (!MessageDigest.isEqual(mac(kAut, zeroed), Arrays.copyOfRange(mac.value, 2, 18))) {
                return clientError(id);
            }
            byte[] response = aka(id, SUBTYPE_NOTIFICATION, attribute(AT_MAC, new byte[18]));
            sign(response);
            return response;
        }

        /** §9.9, §10.20: AT_CLIENT_ERROR_CODE 0, "unable to process packet". */
        private byte[] clientError(int id) {
            return aka(id, SUBTYPE_CLIENT_ERROR, attribute(AT_CLIENT_ERROR_CODE, new byte[2]));
        }

        /** Fills AT_MAC (the last attribute) with HMAC-SHA1-128 under K_aut (§10.15). */
        private void sign(byte[] response) {
            byte[] value = mac(kAut, response);
            System.arraycopy(value, 0, response, response.length - 16, 16);
        }

        void wipe() {
            if (kAut != null) {
                Arrays.fill(kAut, (byte) 0);
            }
        }
    }

    /** §8.1: an unknown skippable attribute (128..255) is ignored; AT_PADDING too. */
    private static boolean ignorable(int type) {
        if (type == AT_PADDING) {
            return true;
        }
        if (type < 128) {
            return false;
        }
        for (int known : KNOWN) {
            if (known == type) {
                return false; // a recognised attribute that does not belong in this message
            }
        }
        return true;
    }

    /**
     * RFC 4187 §8.1: attributes after the 8-octet header; Length counts 4-octet units and
     * includes Type and Length; zero is malformed. Null when the list does not parse.
     */
    static List<Attribute> parseAttributes(byte[] wire) {
        List<Attribute> out = new ArrayList<Attribute>();
        int p = 8;
        while (p < wire.length) {
            if (p + 2 > wire.length) {
                return null;
            }
            int length = (wire[p + 1] & 0xff) * 4;
            if (length == 0 || p + length > wire.length) {
                return null;
            }
            out.add(new Attribute(wire[p] & 0xff, Arrays.copyOfRange(wire, p + 2, p + length), p));
            p += length;
        }
        return out;
    }

    /** An attribute whose value is padded with zeros to a whole number of 4-octet units. */
    static byte[] attribute(int type, byte[] value) {
        int length = (2 + value.length + 3) / 4 * 4;
        byte[] a = new byte[length];
        a[0] = (byte) type;
        a[1] = (byte) (length / 4);
        System.arraycopy(value, 0, a, 2, value.length);
        return a;
    }

    /** EAP-Response/AKA-&lt;subtype&gt; (RFC 4187 §8.1): header, Subtype, two reserved octets, attributes. */
    static byte[] aka(int id, int subtype, byte[]... attributes) {
        int length = 8;
        for (byte[] a : attributes) {
            length += a.length;
        }
        byte[] packet = new byte[length];
        packet[0] = CODE_RESPONSE;
        packet[1] = (byte) id;
        packet[2] = (byte) (length >> 8);
        packet[3] = (byte) length;
        packet[4] = TYPE_AKA;
        packet[5] = (byte) subtype;
        int p = 8;
        for (byte[] a : attributes) {
            System.arraycopy(a, 0, packet, p, a.length);
            p += a.length;
        }
        return packet;
    }

    /** An EAP Response of another Type (RFC 3748 §5). */
    static byte[] plain(int id, int type, byte[] data) {
        int length = 5 + data.length;
        byte[] packet = new byte[length];
        packet[0] = CODE_RESPONSE;
        packet[1] = (byte) id;
        packet[2] = (byte) (length >> 8);
        packet[3] = (byte) length;
        packet[4] = (byte) type;
        System.arraycopy(data, 0, packet, 5, data.length);
        return packet;
    }

    // ============================================================== keys (RFC 4187 §7, Appendix A)

    /**
     * K_aut of full authentication: MK = SHA1(Identity | IK | CK); the generator output is
     * K_encr (16) | K_aut (16) | MSK (64) | EMSK (64); only K_aut is needed here.
     */
    static byte[] kAut(byte[] identity, byte[] ik, byte[] ck) {
        MessageDigest sha1 = sha1Digest();
        sha1.update(identity);
        sha1.update(ik);
        sha1.update(ck);
        byte[] mk = sha1.digest();
        byte[] stream = prf(mk, 32);
        Arrays.fill(mk, (byte) 0);
        byte[] kAut = Arrays.copyOfRange(stream, 16, 32);
        Arrays.fill(stream, (byte) 0);
        return kAut;
    }

    /** HMAC-SHA1-128 of {@code packet} (RFC 4187 §10.15: the 20-octet HMAC truncated to 16). */
    static byte[] mac(byte[] kAut, byte[] packet) {
        try {
            Mac hmac = Mac.getInstance("HmacSHA1");
            hmac.init(new SecretKeySpec(kAut, "HmacSHA1"));
            return Arrays.copyOf(hmac.doFinal(packet), 16);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA1 unavailable", e);
        }
    }

    /**
     * The FIPS 186-2 (change notice 1) generator of RFC 4187 §7 and Appendix A, b = 160,
     * no XSEED, "mod q" omitted: per step w_i = G(t, XKEY), XKEY = (1 + XKEY + w_i) mod
     * 2^160. G is the SHA-1 compression function on XKEY zero-padded to one 512-bit block,
     * with the SHA-1 initial value as t (FIPS 186-2 Appendix 3.3) — not SHA-1 itself, whose
     * padding differs, so the compression is written out (RFC 3174 §6.1).
     */
    static byte[] prf(byte[] xkey, int length) {
        byte[] key = xkey.clone();
        byte[] out = new byte[length];
        for (int produced = 0; produced < length; ) {
            int[] h = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
            byte[] block = new byte[64];
            System.arraycopy(key, 0, block, 0, 20);
            compress(h, block);
            byte[] w = new byte[20];
            for (int i = 0; i < 5; i++) {
                w[4 * i] = (byte) (h[i] >>> 24);
                w[4 * i + 1] = (byte) (h[i] >>> 16);
                w[4 * i + 2] = (byte) (h[i] >>> 8);
                w[4 * i + 3] = (byte) h[i];
            }
            int n = Math.min(20, length - produced);
            System.arraycopy(w, 0, out, produced, n);
            produced += n;
            int carry = 1;
            for (int i = 19; i >= 0; i--) {
                int v = (key[i] & 0xff) + (w[i] & 0xff) + carry;
                key[i] = (byte) v;
                carry = v >>> 8;
            }
            Arrays.fill(w, (byte) 0);
            Arrays.fill(block, (byte) 0);
        }
        Arrays.fill(key, (byte) 0);
        return out;
    }

    /** One SHA-1 block step, RFC 3174 §6.1 (a)-(e) with the functions and constants of §5. */
    private static void compress(int[] h, byte[] block) {
        int[] w = new int[80];
        for (int t = 0; t < 16; t++) {
            w[t] = ((block[4 * t] & 0xff) << 24) | ((block[4 * t + 1] & 0xff) << 16)
                    | ((block[4 * t + 2] & 0xff) << 8) | (block[4 * t + 3] & 0xff);
        }
        for (int t = 16; t < 80; t++) {
            w[t] = Integer.rotateLeft(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1);
        }
        int a = h[0];
        int b = h[1];
        int c = h[2];
        int d = h[3];
        int e = h[4];
        for (int t = 0; t < 80; t++) {
            int f;
            int k;
            if (t < 20) {
                f = (b & c) | (~b & d);
                k = 0x5A827999;
            } else if (t < 40) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1;
            } else if (t < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDC;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6;
            }
            int temp = Integer.rotateLeft(a, 5) + f + e + w[t] + k;
            e = d;
            d = c;
            c = Integer.rotateLeft(b, 30);
            b = a;
            a = temp;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
    }

    private static MessageDigest sha1Digest() {
        try {
            return MessageDigest.getInstance("SHA-1");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-1 unavailable", e);
        }
    }

    private static byte[] sha1(byte[] data) {
        return sha1Digest().digest(data);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] r = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }

    // ============================================================== helpers

    /** A static String field of a platform class (android.os.Build); "unknown" off-device. */
    private static String buildField(String owner, String field) {
        try {
            Object value = Class.forName(owner).getField(field).get(null);
            return value instanceof String && !((String) value).isEmpty() ? (String) value : "unknown";
        } catch (Throwable notOnThisPlatform) {
            return "unknown";
        }
    }

    /** An RCC.07 product token: letters, digits, '.', '_' and '-', at most {@code max} characters. */
    private static String product(String value, int max) {
        String token = value.replaceAll("[^A-Za-z0-9._-]", "-");
        return token.length() <= max ? token : token.substring(0, max);
    }

    // ============================================================== builder

    /** Configuration agreed with the operator; see the README for who provides what. */
    public static final class Builder {
        private final String url;
        private final IccAuthenticator card;
        private String mcc;
        private String mnc;
        private String realm;
        private String terminalId;
        private String vendor;
        private String model;
        private String software;
        private String appName;
        private String appId = "ap2014";
        private String operationTargets = "GetPhoneNumber";
        private String entitlementVersion = "12.0";
        private int connectMillis = 5000;
        private int readMillis = 5000;
        private Connector connector = Connector.DEFAULT;
        private boolean allowInsecureHttp;

        Builder(String url, IccAuthenticator card) {
            this.url = url;
            this.card = card;
        }

        /** The operator's home network: MCC (3 digits) and MNC (2 or 3), as at the head of its IMSIs. Required. */
        public Builder homeNetwork(String mcc, String mnc) {
            this.mcc = mcc;
            this.mnc = mnc;
            return this;
        }

        /**
         * The NAI realm the operator gave; default {@code nai.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org}
         * (TS 23.003 §19.3.2). RFC 4187 §4.1.1.5: the operator chooses it.
         */
        public Builder realm(String value) {
            this.realm = value;
            return this;
        }

        /** TS.43 Table 4 {@code terminal_id}: the identifier agreed with the operator. Required. */
        public Builder terminalId(String value) {
            this.terminalId = value;
            return this;
        }

        /** {@code terminal_vendor}, {@code terminal_model}, {@code terminal_sw_version}; default android.os.Build. */
        public Builder terminal(String vendor, String model, String softwareVersion) {
            this.vendor = vendor;
            this.model = model;
            this.software = softwareVersion;
            return this;
        }

        /** TS.43 Table 4 {@code app_name} (optional; 2.8.5 keys the AuthToken by it). */
        public Builder appName(String value) {
            this.appName = value;
            return this;
        }

        /** The AppID; default {@code ap2014} (TS.43: Device and User Information). */
        public Builder appId(String value) {
            this.appId = value;
            return this;
        }

        /** AcquireTemporaryToken {@code operation_targets}; default {@code GetPhoneNumber}. */
        public Builder operationTargets(String value) {
            this.operationTargets = value;
            return this;
        }

        /** {@code entitlement_version}; default {@code 12.0}. */
        public Builder entitlementVersion(String value) {
            this.entitlementVersion = value;
            return this;
        }

        /** Per-request connect and read timeouts; default 5 s each. */
        public Builder timeouts(int connect, int read) {
            this.connectMillis = connect;
            this.readMillis = read;
            return this;
        }

        /** How connections are opened; default the OS route (TS.43 runs over Wi-Fi too). */
        public Builder connector(Connector value) {
            this.connector = value;
            return this;
        }

        /** Accept an {@code http://} entitlement server — lab only, never in a release build. */
        public Builder allowInsecureHttpForLab(boolean value) {
            this.allowInsecureHttp = value;
            return this;
        }

        /** @throws IllegalArgumentException for a missing or malformed setting */
        public Ts43TokenSource build() {
            if (card == null) {
                throw new IllegalArgumentException("an IccAuthenticator is required");
            }
            URL parsed;
            try {
                parsed = new URL(url);
            } catch (MalformedURLException | NullPointerException e) {
                throw new IllegalArgumentException("the entitlement server URL is malformed");
            }
            boolean https = "https".equalsIgnoreCase(parsed.getProtocol());
            boolean http = "http".equalsIgnoreCase(parsed.getProtocol());
            if (!https && !(http && allowInsecureHttp)) {
                throw new IllegalArgumentException("the entitlement server must be https");
            }
            if (parsed.getHost() == null || parsed.getHost().isEmpty() || parsed.getQuery() != null
                    || parsed.getRef() != null || parsed.getUserInfo() != null) {
                throw new IllegalArgumentException("the entitlement server URL must be a host and a path only");
            }
            boolean fromSim = mcc == null && mnc == null && card instanceof TelephonyIccAuthenticator;
            if (!fromSim && (mcc == null || !mcc.matches("[0-9]{3}") || mnc == null || !mnc.matches("[0-9]{2,3}"))) {
                throw new IllegalArgumentException("homeNetwork(mcc, mnc) is required (3 digits and 2 or 3)"
                        + " unless the card is a TelephonyIccAuthenticator, which reads it from the SIM");
            }
            if (realm != null && !realm.matches("[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")) {
                throw new IllegalArgumentException("the realm must be a DNS name");
            }
            if (terminalId == null || terminalId.trim().isEmpty() || terminalId.length() > 128) {
                throw new IllegalArgumentException("terminalId is required (TS.43 Table 4 terminal_id)");
            }
            if (appId == null || !appId.matches("ap[0-9]{4}")) {
                throw new IllegalArgumentException("appId must be an AppID such as ap2014");
            }
            if (operationTargets == null || !operationTargets.matches("[A-Za-z]+(,[A-Za-z]+)*")) {
                throw new IllegalArgumentException("operationTargets must be operation names, comma-separated");
            }
            if (entitlementVersion == null || !entitlementVersion.matches("[0-9]{1,2}\\.[0-9]{1,2}")) {
                throw new IllegalArgumentException("entitlementVersion must be digits.digits (TS.43 2.3)");
            }
            if (connectMillis <= 0 || readMillis <= 0 || connector == null) {
                throw new IllegalArgumentException("timeouts must be positive and the connector set");
            }
            return new Ts43TokenSource(this, parsed);
        }
    }
}
