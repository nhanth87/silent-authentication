/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * CAMARA Number Verification v2 device side. Java 8 / Android minSdk 24.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import java.io.IOException;

/**
 * The authorization server refused, or answered in a way the SDK cannot accept.
 *
 * <p>Every instance is a <strong>fallback signal</strong>: the app takes its
 * OTP / passkey path. Nothing here ever means "verified". The common values of
 * {@link #error()}:</p>
 * <ul>
 *   <li>{@code access_denied} — the network could not tie this connection (or the
 *       operator token) to a subscriber;</li>
 *   <li>{@code login_required} / {@code interaction_required} — the server would
 *       need a page, which {@code prompt=none} forbids;</li>
 *   <li>{@code invalid_request}, {@code unauthorized_client}, {@code invalid_scope}
 *       — the backend built a request the server rejects (a bug to fix, not to retry);</li>
 *   <li>{@code temporarily_unavailable}, {@code server_error} — try again later;</li>
 *   <li>SDK-side: {@code invalid_state} (the redirect is not for this request,
 *       also on an error redirect), {@link #INVALID_ISSUER} (the redirect is not
 *       from the expected server), {@code invalid_response},
 *       {@code too_many_redirects}, {@link #OPERATOR_TOKEN_NOT_ACCEPTED}
 *       (the gateway no longer takes the device-carried operator token).</li>
 * </ul>
 *
 * <p>The message carries only the error code. The server's
 * {@link #description()} is kept separately so an app that logs exceptions does
 * not log free text it does not control.</p>
 */
public class AuthorizationException extends IOException {

    /**
     * The callback's {@code iss} is missing or is not the expected issuer
     * (RFC 9207 §2.4); set only when the app configured an expected issuer.
     * A refusal distinct from {@code invalid_state}.
     */
    public static final String INVALID_ISSUER = "invalid_issuer";

    /**
     * The gateway refused the device-carried operator token
     * ({@code login_hint=operatortoken:} on {@code /authorize}) with
     * {@code invalid_request}. The token path is closed on that gateway: the
     * app falls back, and the bank backend may present the token itself (CIBA
     * or the JWT bearer grant).
     */
    public static final String OPERATOR_TOKEN_NOT_ACCEPTED = "operator_token_not_accepted";

    private final String error;
    private final String description;
    private final int httpStatus;

    AuthorizationException(String error, String description, int httpStatus) {
        super("authorization refused: " + (error == null ? "unknown_error" : error)
                + (httpStatus > 0 ? " (HTTP " + httpStatus + ")" : "")
                + " - fall back to OTP, never proceed");
        this.error = error == null ? "unknown_error" : error;
        this.description = description;
        this.httpStatus = httpStatus;
    }

    /** The OAuth error code (RFC 6749 §4.1.2.1) or an SDK-side code. */
    public String error() {
        return error;
    }

    /** The server's {@code error_description}, may be null. Do not log it. */
    public String description() {
        return description;
    }

    /** Status of a direct (non-redirect) error answer; 0 for a redirected error. */
    public int httpStatus() {
        return httpStatus;
    }

    /** True for the errors a later attempt may cure. */
    public boolean retryLater() {
        return "temporarily_unavailable".equals(error) || "server_error".equals(error);
    }
}
