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
 * The SIM-based path on Android (Digital Credentials API) cannot go on: the
 * Aggregator's answer is not a credential request the SDK may hand to the OS,
 * or the OS answer does not carry the SD-JWT where it must be.
 *
 * <p>Like {@link AuthorizationException} it is an {@link IOException} and a
 * <strong>fallback signal</strong>: the app takes its OTP / passkey path.
 * Values of {@link #error()}:</p>
 * <ul>
 *   <li>{@code invalid_credential_request} — SDK-side: the Aggregator's answer
 *       breaks a rule of {@link DigitalCredentialRequest};</li>
 *   <li>{@code invalid_response} — SDK-side: the OS answer breaks a rule of
 *       {@link DigitalCredentialResponse};</li>
 *   <li>{@code invalid_request}, {@code server_error} — reported by the OS in the
 *       OpenID4VP error object (malformed request; a local or TS.43 failure).</li>
 * </ul>
 *
 * <p>The message carries the code and, for an SDK-side refusal, the name of the
 * broken rule. It never carries the SD-JWT, the authorization JWT, the nonce or
 * text the other side chose: that text is kept in {@link #description()}.</p>
 */
public class DigitalCredentialException extends IOException {

    /** SDK-side code: the Aggregator's answer cannot be used. */
    public static final String INVALID_CREDENTIAL_REQUEST = "invalid_credential_request";
    /** SDK-side code: the OS answer cannot be used. */
    public static final String INVALID_RESPONSE = "invalid_response";

    private final String error;
    private final String description;

    private DigitalCredentialException(String error, String rule, String description) {
        super("digital credential unavailable: " + error + (rule == null ? "" : " (" + rule + ")")
                + " - fall back to OTP, never proceed");
        this.error = error;
        this.description = description;
    }

    /** An SDK-side refusal; {@code rule} is text written in this SDK, never input. */
    static DigitalCredentialException broken(String error, String rule) {
        return new DigitalCredentialException(error, rule, null);
    }

    /** A refusal reported by the other side; its free text stays out of the message. */
    static DigitalCredentialException reported(String error, String description) {
        return new DigitalCredentialException(code(error), null, description);
    }

    /** A code is a short token; anything else is reported as an unusable answer. */
    static String code(String candidate) {
        return candidate != null && AuthorizeUrl.ERROR_CODE.matcher(candidate).matches()
                ? candidate : INVALID_RESPONSE;
    }

    /** The error code. Never null. */
    public String error() {
        return error;
    }

    /** The other side's {@code error_description}, may be null. Do not log it. */
    public String description() {
        return description;
    }
}
