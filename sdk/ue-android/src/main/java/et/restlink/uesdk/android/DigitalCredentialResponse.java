/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * CAMARA Number Verification v2 device side. Java 8 / Android minSdk 24.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import java.util.List;
import java.util.Map;

/**
 * SIM-based Number Verification on Android, step 2 of 2 on the device: takes the
 * operator token out of the answer of the Digital Credentials API
 * ({@code DigitalCredential.credentialJson}).
 *
 * <pre>
 *  { "protocol": "openid4vp-v1-unsigned",
 *    "data": { "vp_token": { "&lt;aggregator-id&gt;": [ "&lt;SD-JWT&gt;" ] } } }
 * </pre>
 * The token is {@code data.vp_token[aggregatorId][0]}, with the
 * {@code aggregatorId} of the request ({@link DigitalCredentialRequest#aggregatorId()}).
 * Source: CAMARA Number Verification r4.2 "Operator Token Acquisition" companion
 * guide, Step 2 ("OpenID4VP response shape"); Android Developers, "Implement
 * phone number verification" (response and error object).
 *
 * <h2>Strict</h2>
 * Exactly that shape, or a {@link DigitalCredentialException}: another
 * {@code protocol}, no entry for the id, an empty array, an element that is not
 * a non-empty string, a token that is not inside an array. An {@code error} in
 * {@code data} (the OS reports {@code invalid_request} or {@code server_error})
 * is a refusal even when a token is present. No other entry of {@code vp_token}
 * is ever used in place of the one asked for.
 *
 * <h2>Opaque</h2>
 * The SD-JWT (Issuer JWT + Binding JWT; the carrier's {@code temp_token} is
 * encrypted to the Aggregator inside it) is returned exactly as received: not
 * trimmed, not split, not decoded. The device cannot read it and must not try —
 * the Aggregator verifies a hash over these bytes. It is single use and short
 * lived: send it on at once, do not store it, do not log it.
 *
 * <h2>Where it goes — and why it is not an {@link OperatorTokenSource}</h2>
 * To the app's <strong>backend</strong>, which puts it into the {@code sub} claim
 * of a signed JWT bearer assertion ({@code "vp_token:" + SD-JWT}) for the
 * Aggregator's {@code /token} endpoint (companion guide, Step 3). It must not be
 * returned from {@link OperatorTokenSource#fetch()}: that value becomes
 * {@code login_hint=operatortoken:<token>} on {@code /authorize}, where the
 * operator's authorization server redeems a <em>bare</em> TS.43 token. The SD-JWT
 * is not that token — only the Aggregator can decrypt it — so the request would
 * be refused, after the SD-JWT had travelled in a URL.
 */
public final class DigitalCredentialResponse {

    private final String sdJwt;
    private final String aggregatorId;

    private DigitalCredentialResponse(String sdJwt, String aggregatorId) {
        this.sdJwt = sdJwt;
        this.aggregatorId = aggregatorId;
    }

    /**
     * @param credentialJson {@code DigitalCredential.credentialJson} from
     *                       {@code CredentialManager.getCredential()}
     * @param aggregatorId   the credential {@code id} of the request
     * @return the SD-JWT, untouched — for the backend only
     * @throws DigitalCredentialException {@code invalid_response} when the shape is
     *         not exact, or the OS error code; the message carries no token
     */
    public static String sdJwt(String credentialJson, String aggregatorId)
            throws DigitalCredentialException {
        return parse(credentialJson, aggregatorId).sdJwt();
    }

    /** Same as {@link #sdJwt(String, String)}, as an object whose {@link #toString()} is safe. */
    public static DigitalCredentialResponse parse(String credentialJson, String aggregatorId)
            throws DigitalCredentialException {
        if (aggregatorId == null || aggregatorId.trim().isEmpty()) {
            throw refuse("the aggregator id of the request is required");
        }
        Map<String, Object> root;
        try {
            root = JsonTree.object(credentialJson);
        } catch (JsonTree.Malformed malformed) {
            throw refuse("the credential is not one JSON object");
        }
        if (!DigitalCredentialRequest.PROTOCOL.equals(JsonTree.stringAt(root, "protocol"))) {
            throw refuse("protocol must be " + DigitalCredentialRequest.PROTOCOL);
        }
        Map<String, Object> data = JsonTree.objectAt(root, "data");
        if (data == null) {
            throw refuse("the credential has no data object");
        }
        if (data.containsKey("error")) {
            // OpenID4VP error object from the OS: a refusal whatever else is there.
            throw DigitalCredentialException.reported(JsonTree.stringAt(data, "error"),
                    JsonTree.stringAt(data, "error_description"));
        }
        Map<String, Object> vpToken = JsonTree.objectAt(data, "vp_token");
        if (vpToken == null) {
            throw refuse("vp_token must be a JSON object");
        }
        List<Object> presentations = JsonTree.arrayAt(vpToken, aggregatorId);
        if (presentations == null) {
            throw refuse("vp_token has no array for the aggregator id");
        }
        if (presentations.isEmpty()) {
            throw refuse("the vp_token array for the aggregator id is empty");
        }
        Object first = presentations.get(0);
        if (!(first instanceof String) || ((String) first).isEmpty()) {
            throw refuse("the vp_token entry is not a non-empty string");
        }
        return new DigitalCredentialResponse((String) first, aggregatorId);
    }

    /** The operator token as the OS returned it. Send it to the backend; never log it. */
    public String sdJwt() {
        return sdJwt;
    }

    /** The credential id the token was returned under. */
    public String aggregatorId() {
        return aggregatorId;
    }

    @Override
    public String toString() {
        return "DigitalCredentialResponse[id=" + aggregatorId + ", sdJwt=<redacted>]";
    }

    private static DigitalCredentialException refuse(String rule) {
        return DigitalCredentialException.broken(DigitalCredentialException.INVALID_RESPONSE, rule);
    }
}
