/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * CAMARA Number Verification v2 device side. Java 8 / Android minSdk 24.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The OIDC authorization request the bank backend built, checked before a single
 * byte leaves the device.
 *
 * <p>The device never builds this URL. The backend is the OAuth client: it owns
 * the {@code client_id}, the PKCE {@code code_verifier}, the {@code state} and
 * the {@code nonce}, and it authenticates to the token endpoint with
 * {@code private_key_jwt}. The SDK only carries the request over the right
 * bearer and catches the redirect. What it does check is that the request is
 * one the device can make <em>silently</em> and <em>safely</em>:</p>
 * <ul>
 *   <li>{@code https} (plain {@code http} only with an explicit lab switch);</li>
 *   <li>{@code response_type=code}, PKCE {@code code_challenge_method=S256} with a
 *       challenge — the backend keeps the verifier;</li>
 *   <li>{@code prompt=none} — CAMARA NV v2 is silent; without it an
 *       authorization server may show a page the SDK would then load blindly;</li>
 *   <li>{@code state} and an absolute {@code redirect_uri}, so the result can be
 *       matched to this request;</li>
 *   <li>no parameter repeated — two {@code redirect_uri}s are a pollution attack,
 *       not an ambiguity to resolve;</li>
 *   <li>no userinfo and no fragment, in the URL or in {@code redirect_uri}: a
 *       sender must not put userinfo in an http(s) URI (RFC 9110 §4.2.4), and a
 *       redirection endpoint must not carry a fragment (RFC 6749 §3.1.2).</li>
 * </ul>
 *
 * <p>Error messages name the failed rule and never echo the URL: the query can
 * carry a {@code login_hint} with an operator token.</p>
 */
public final class AuthorizeUrl {

    /** What an operator-token login hint is prefixed with (CAMARA / TS.43). */
    public static final String OPERATOR_TOKEN_HINT_PREFIX = "operatortoken:";

    /**
     * What the SDK accepts as an error <em>code</em>: a short token, the same
     * shape {@link NumberVerification} already demands of a JSON error body.
     * Every registered OAuth / OIDC code fits it; a sentence does not, and a
     * sentence may name the subscriber.
     */
    static final Pattern ERROR_CODE = Pattern.compile("[A-Za-z0-9_.-]{1,64}");

    private final URI uri;
    private final Map<String, String> params;
    private final URI redirectUri;

    private AuthorizeUrl(URI uri, Map<String, String> params, URI redirectUri) {
        this.uri = uri;
        this.params = params;
        this.redirectUri = redirectUri;
    }

    /**
     * @param raw              the URL as the backend handed it over
     * @param allowInsecureHttp accept {@code http://} — lab only, never in a release build
     * @throws IllegalArgumentException naming the first rule the request breaks
     */
    public static AuthorizeUrl parse(String raw, boolean allowInsecureHttp) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new IllegalArgumentException("authorization URL is empty");
        }
        URI uri;
        try {
            uri = new URI(raw.trim());
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("authorization URL is not a valid URI");
        }
        if (!uri.isAbsolute() || uri.getHost() == null) {
            throw new IllegalArgumentException("authorization URL must be absolute with a host");
        }
        requireTransport(uri, allowInsecureHttp, "authorization URL");
        require(uri.getRawUserInfo() == null, "authorization URL must not carry userinfo");
        require(uri.getRawFragment() == null, "authorization URL must not carry a fragment");
        Map<String, String> params = query(uri.getRawQuery());
        require("code".equals(params.get("response_type")), "response_type must be code");
        require(nonBlank(params.get("client_id")), "client_id is missing");
        require(nonBlank(params.get("scope")), "scope is missing");
        require(nonBlank(params.get("state")), "state is missing");
        require("S256".equals(params.get("code_challenge_method"))
                && nonBlank(params.get("code_challenge")),
                "PKCE code_challenge with code_challenge_method=S256 is required");
        require("none".equals(params.get("prompt")),
                "prompt=none is required: Number Verification must not show any page");
        String redirect = params.get("redirect_uri");
        require(nonBlank(redirect), "redirect_uri is missing");
        URI redirectUri;
        try {
            redirectUri = new URI(redirect);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("redirect_uri is not a valid URI");
        }
        require(redirectUri.isAbsolute(), "redirect_uri must be absolute");
        require(redirectUri.getRawUserInfo() == null, "redirect_uri must not carry userinfo");
        require(redirectUri.getRawFragment() == null, "redirect_uri must not carry a fragment");
        return new AuthorizeUrl(uri, Collections.unmodifiableMap(params), redirectUri);
    }

    /** The request URI to send. */
    public URI uri() {
        return uri;
    }

    /** The {@code state} the redirect must carry back. */
    public String state() {
        return params.get("state");
    }

    /** Where the authorization server will send the browser — never loaded by the SDK. */
    public URI redirectUri() {
        return redirectUri;
    }

    /** True when the backend already chose a login hint. */
    public boolean hasLoginHint() {
        return params.containsKey("login_hint");
    }

    /**
     * The same request with {@code login_hint=operatortoken:<token>} — the TS.43
     * path, used when no cellular bearer is available. Refused when the backend
     * already set a hint: the SDK does not override the bank's choice.
     *
     * @deprecated the device-carried operator token puts a credential into a
     * URL (RFC 9700 §4.3) and is a Restlink variant: CAMARA NV r4.2 defines the
     * SIM-based forms from the <em>backend</em> — CIBA {@code login_hint} or the
     * JWT bearer grant with {@code sub=operatortoken:} (see
     * {@code sdk/bank-backend}). A gateway may refuse it; the SDK then reports
     * {@link AuthorizationException#OPERATOR_TOKEN_NOT_ACCEPTED}.
     */
    @Deprecated
    public URI withOperatorToken(String token) {
        if (token == null || token.trim().isEmpty()) {
            throw new IllegalArgumentException("operator token is empty");
        }
        if (hasLoginHint()) {
            throw new IllegalArgumentException("the request already carries a login_hint");
        }
        String hint = "login_hint=" + encode(OPERATOR_TOKEN_HINT_PREFIX + token.trim());
        String s = uri.toString();
        int fragment = s.indexOf('#');
        String head = fragment < 0 ? s : s.substring(0, fragment);
        String tail = fragment < 0 ? "" : s.substring(fragment);
        return URI.create(head + (uri.getRawQuery() == null ? "?" : "&") + hint + tail);
    }

    /**
     * True when {@code location} is the registered redirect: same scheme and
     * host (letter case ignored), same effective port, same path. Scheme and
     * host are case-insensitive and a port equal to the scheme's default (http
     * 80, https 443) is the same as no port (RFC 9110 §4.2.1–§4.2.3), so
     * {@code https://bank/cb} and {@code https://bank:443/cb} are one callback.
     * The path is compared exactly; an empty path is {@code /} (RFC 9110
     * §4.2.3). A Location with userinfo is never the callback. The query is
     * where the result lives, so it is not compared. A private-use scheme
     * (RFC 8252 §7.1) is compared by its authority as written.
     */
    boolean isRedirect(URI location) {
        return location != null
                && location.getRawUserInfo() == null
                && equalsIgnoreCase(redirectUri.getScheme(), location.getScheme())
                && sameAuthority(redirectUri, location)
                && samePath(redirectUri.getRawPath(), location.getRawPath());
    }

    /**
     * Same host and effective port. A scheme with no known default port (a
     * private-use scheme of a native app, RFC 8252 §7.1) has nothing to
     * normalise: its authority is compared as written, letter case ignored.
     */
    private static boolean sameAuthority(URI registered, URI location) {
        int want = effectivePort(registered);
        int got = effectivePort(location);
        if (want == -1 || got == -1) {
            return want == got
                    && equalsIgnoreCase(registered.getRawAuthority(), location.getRawAuthority());
        }
        return want == got && equalsIgnoreCase(registered.getHost(), location.getHost());
    }

    /** The port, or the scheme's default when none is written; -1 when unknown. */
    static int effectivePort(URI u) {
        if (u.getPort() >= 0) {
            return u.getPort();
        }
        String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
        // RFC 9110 §4.2.1 (http: 80) and §4.2.2 (https: 443).
        if ("https".equals(scheme)) {
            return 443;
        }
        if ("http".equals(scheme)) {
            return 80;
        }
        return -1;
    }

    /**
     * Turns the redirect the authorization server sent into a result, checking
     * {@code state} in constant time.
     *
     * @throws AuthorizationException for an OAuth error, a missing code, or a
     *         state that does not match this request
     */
    AuthorizationResult complete(URI location, AuthorizationResult.Method method, AccessTech tech)
            throws AuthorizationException {
        return complete(location, method, tech, null);
    }

    /**
     * As {@link #complete(URI, AuthorizationResult.Method, AccessTech)}, and
     * when {@code expectedIssuer} is not null the redirect must carry an
     * {@code iss} equal to it. Order: issuer, then state, then the result —
     * on an error redirect too, because an error from the wrong server or for
     * another request says nothing about this one (RFC 9207 §2.4; RFC 6749
     * §4.1.2.1 echoes {@code state} on errors).
     */
    AuthorizationResult complete(URI location, AuthorizationResult.Method method, AccessTech tech,
                                 String expectedIssuer) throws AuthorizationException {
        Map<String, String> result;
        try {
            result = query(location.getRawQuery());
        } catch (IllegalArgumentException malformed) {
            throw new AuthorizationException("invalid_response",
                    "the redirect query is malformed", 0);
        }
        // RFC 9207 §2.4: the decoded iss is compared with the expected issuer by
        // simple string comparison; a mismatch is rejected and the code unused.
        // A client that knows its server sends iss rejects a response without it.
        if (expectedIssuer != null && !constantTimeEquals(expectedIssuer, result.get("iss"))) {
            throw new AuthorizationException(AuthorizationException.INVALID_ISSUER,
                    "the redirect is not from the expected issuer", 0);
        }
        if (!constantTimeEquals(state(), result.get("state"))) {
            throw new AuthorizationException("invalid_state",
                    "the redirect state does not match this request", 0);
        }
        String error = result.get("error");
        if (error != null) {
            // The code goes into the exception message, which apps log. Text the
            // server chose freely must not: anything that is not a code is
            // reported as an unusable answer. Still a refusal either way.
            throw new AuthorizationException(
                    ERROR_CODE.matcher(error).matches() ? error : "invalid_response",
                    result.get("error_description"), 0);
        }
        String code = result.get("code");
        if (!nonBlank(code)) {
            throw new AuthorizationException("invalid_response", "the redirect carries no code", 0);
        }
        return new AuthorizationResult(code, result.get("state"), method, tech);
    }

    @Override
    public String toString() {
        // No query: it may carry a login_hint. No userinfo: it is a credential.
        return "AuthorizeUrl[" + uri.getScheme() + "://" + uri.getHost()
                + (uri.getPort() < 0 ? "" : ":" + uri.getPort()) + uri.getRawPath() + "]";
    }

    // ------------------------------------------------------------------ helpers

    static void requireTransport(URI uri, boolean allowInsecureHttp, String what) {
        if (!transportAllowed(uri, allowInsecureHttp)) {
            throw new IllegalArgumentException(what + " must use https");
        }
    }

    /** True for {@code https}, and for {@code http} only with the lab switch. */
    static boolean transportAllowed(URI uri, boolean allowInsecureHttp) {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
        return "https".equals(scheme) || ("http".equals(scheme) && allowInsecureHttp);
    }

    /**
     * Decodes a query; a repeated parameter is refused, never resolved.
     *
     * @throws IllegalArgumentException naming the rule only. A parameter name is
     *         text from the URL as much as a value is - it can be a token or a
     *         phone number - so neither goes into the message.
     */
    static Map<String, String> query(String rawQuery) {
        Map<String, String> out = new LinkedHashMap<String, String>();
        if (rawQuery == null || rawQuery.isEmpty()) {
            return out;
        }
        for (String pair : rawQuery.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String key = decode(eq < 0 ? pair : pair.substring(0, eq));
            String value = eq < 0 ? "" : decode(pair.substring(eq + 1));
            if (out.containsKey(key)) {
                throw new IllegalArgumentException("parameter repeated");
            }
            out.put(key, value);
        }
        return out;
    }

    private static String decode(String s) {
        try {
            return URLDecoder.decode(s, "UTF-8");
        } catch (UnsupportedEncodingException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    static String encode(String s) {
        try {
            return URLEncoder.encode(s, "UTF-8").replace("+", "%20");
        } catch (UnsupportedEncodingException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static void require(boolean ok, String rule) {
        if (!ok) {
            throw new IllegalArgumentException(rule);
        }
    }

    private static boolean nonBlank(String s) {
        return s != null && !s.trim().isEmpty();
    }

    private static boolean equalsIgnoreCase(String a, String b) {
        return a == null ? b == null : a.equalsIgnoreCase(b);
    }

    private static boolean samePath(String a, String b) {
        String x = a == null || a.isEmpty() ? "/" : a;
        String y = b == null || b.isEmpty() ? "/" : b;
        return x.equals(y);
    }

    static boolean constantTimeEquals(String expected, String actual) {
        if (expected == null || actual == null) {
            return false;
        }
        try {
            return MessageDigest.isEqual(expected.getBytes("UTF-8"), actual.getBytes("UTF-8"));
        } catch (UnsupportedEncodingException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
