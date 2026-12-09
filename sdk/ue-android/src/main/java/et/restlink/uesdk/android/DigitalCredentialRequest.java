/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * CAMARA Number Verification v2 device side. Java 8 / Android minSdk 24.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * SIM-based Number Verification on Android, step 1 of 2 on the device: turns the
 * Aggregator's answer into the JSON the app hands to
 * {@code androidx.credentials.GetDigitalCredentialOption(requestJson)}.
 *
 * <h2>Where it sits</h2>
 * <pre>
 *  app ──► {@link CarrierIds#active}                 carrier ids, no permission
 *  app ──► backend ──► Aggregator                 POST /openid4vp/credentials {scope, nonce, carrier_ids}
 *      ◄── credential object, or {error, fallback_options}
 *  app ──► DigitalCredentialRequest.fromAggregator(answer, nonce)
 *          ├─ fallback   ─► eligible() == false: take OTP, the user saw nothing
 *          └─ credential ─► requestJson()
 *  app ──► CredentialManager.getCredential(...)   OS consent sheet (app code, needs an Activity)
 *  app ──► {@link DigitalCredentialResponse#sdJwt}   the SD-JWT, opaque
 *  app ──► backend ──► Aggregator /token            assertion with sub = "vp_token:" + SD-JWT
 * </pre>
 * Source: CAMARA Number Verification r4.2, "Operator Token Acquisition" companion
 * guide, Steps 1.2–1.4 and 2; Android Developers, "Implement phone number
 * verification" (both in {@code docs/research/literature}).
 *
 * <h2>What is accepted</h2>
 * Whatever of the three the app's backend passes on:
 * <ol>
 *   <li>the DCQL <em>credential object</em> the Aggregator returns
 *       ({@code id}, {@code format}, {@code meta}) — wrapped here into the
 *       OpenID4VP request with the {@code nonce} the app sent to the Aggregator;</li>
 *   <li>an <em>OpenID4VP request</em> the backend already built
 *       ({@code response_type}, {@code response_mode}, {@code nonce},
 *       {@code dcql_query}) — wrapped as it is;</li>
 *   <li>the complete <em>envelope</em> ({@code requests}) — checked and passed
 *       through unchanged.</li>
 * </ol>
 * The Aggregator's text is embedded byte for byte, never re-encoded.
 *
 * <h2>What is checked</h2>
 * For every TS.43 credential: {@code format} is {@value #CREDENTIAL_FORMAT},
 * {@code id} is a non-empty string, {@code meta.vct_values} is a non-empty array
 * of non-empty strings, {@code meta.credential_authorization_jwt} is a non-empty
 * string. For a request: {@code response_type} and {@code response_mode} are the
 * two fixed values and a {@code nonce} is present. The authorization JWT itself
 * is not opened: the OS verifies its signature and chain, the Aggregator its
 * nonce.
 *
 * <h2>Fail closed</h2>
 * An answer with an {@code error} member is a fallback even when it also carries
 * a credential. Anything else that is not exactly one of the three shapes is a
 * {@link DigitalCredentialException}. In both cases there is no request to hand
 * to the OS, so no consent sheet is shown.
 */
public final class DigitalCredentialRequest {

    /** Protocol identifier of a Digital Credentials API request for phone number verification. */
    public static final String PROTOCOL = "openid4vp-v1-unsigned";
    /** The only credential format of the TS.43 operator token. */
    public static final String CREDENTIAL_FORMAT = "dc-authorization+sd-jwt";

    // Fixed values of the OpenID4VP request (companion guide, "Constructing the
    // OpenID4VP request"; Android Developers, "Create the OpenID4VP request").
    private static final String RESPONSE_TYPE = "vp_token";
    private static final String RESPONSE_MODE = "dc_api";

    private final String requestJson;
    private final String aggregatorId;
    private final List<String> vctValues;
    private final String error;
    private final String errorDescription;
    private final List<String> fallbackOptions;

    private DigitalCredentialRequest(String requestJson, String aggregatorId, List<String> vctValues,
                                     String error, String errorDescription,
                                     List<String> fallbackOptions) {
        this.requestJson = requestJson;
        this.aggregatorId = aggregatorId;
        this.vctValues = Collections.unmodifiableList(vctValues);
        this.error = error;
        this.errorDescription = errorDescription;
        this.fallbackOptions = Collections.unmodifiableList(fallbackOptions);
    }

    /**
     * @param aggregatorJson the Aggregator's answer as the backend passed it on
     * @param nonce          the nonce the app sent to the Aggregator. Required for a
     *                       bare credential object (it goes into the request);
     *                       optional for a request or an envelope, where a
     *                       non-null value must equal the one inside
     * @return a request for the OS, or the Aggregator's fallback answer
     * @throws DigitalCredentialException {@code invalid_credential_request}: the
     *         answer is neither — fall back, show nothing
     */
    public static DigitalCredentialRequest fromAggregator(String aggregatorJson, String nonce)
            throws DigitalCredentialException {
        Map<String, Object> root;
        try {
            root = JsonTree.object(aggregatorJson);
        } catch (JsonTree.Malformed malformed) {
            throw refuse("the Aggregator answer is not one JSON object");
        }
        if (root.containsKey("error")) {
            return fallback(root);
        }
        String verbatim = aggregatorJson.trim();
        List<String> vct = new ArrayList<String>();
        if (root.containsKey("requests")) {
            Map<String, Object> request = phoneNumberRequest(JsonTree.arrayAt(root, "requests"));
            String id = checkRequest(JsonTree.objectAt(request, "data"), nonce, vct);
            return new DigitalCredentialRequest(verbatim, id, vct, null, null,
                    Collections.<String>emptyList());
        }
        if (root.containsKey("dcql_query")) {
            String id = checkRequest(root, nonce, vct);
            return new DigitalCredentialRequest(envelope(verbatim), id, vct, null, null,
                    Collections.<String>emptyList());
        }
        String id = checkCredential(root, vct);
        if (blank(nonce)) {
            throw refuse("a nonce is required to build the request");
        }
        String request = "{\"response_type\":" + Json.quote(RESPONSE_TYPE)
                + ",\"response_mode\":" + Json.quote(RESPONSE_MODE)
                + ",\"nonce\":" + Json.quote(nonce)
                + ",\"dcql_query\":{\"credentials\":[" + verbatim + "]}}";
        return new DigitalCredentialRequest(envelope(request), id, vct, null, null,
                Collections.<String>emptyList());
    }

    /** True when there is a request to hand to the OS. */
    public boolean eligible() {
        return requestJson != null;
    }

    /**
     * The JSON for {@code GetDigitalCredentialOption(requestJson)}:
     * {@code {"requests":[{"protocol":"openid4vp-v1-unsigned","data":{...}}]}}.
     *
     * @throws IllegalStateException when {@link #eligible()} is false — calling
     *         the OS then would show a consent sheet for nothing
     */
    public String requestJson() {
        if (requestJson == null) {
            throw new IllegalStateException(
                    "the Aggregator answered with a fallback: there is no credential request");
        }
        return requestJson;
    }

    /**
     * The credential {@code id} the Aggregator chose; the key under which the OS
     * returns the SD-JWT ({@link DigitalCredentialResponse}). Null for a fallback.
     */
    public String aggregatorId() {
        return aggregatorId;
    }

    /** The requested credential types, e.g. {@code number-verification/device-phone-number/ts43}. */
    public List<String> vctValues() {
        return vctValues;
    }

    /** The Aggregator's error code for a fallback, e.g. {@code carrier_not_supported}; else null. */
    public String error() {
        return error;
    }

    /** The Aggregator's {@code error_description}, may be null. Do not log it or show it. */
    public String errorDescription() {
        return errorDescription;
    }

    /** The alternatives the Aggregator named, e.g. {@code sms_otp}, {@code totp}; may be empty. */
    public List<String> fallbackOptions() {
        return fallbackOptions;
    }

    @Override
    public String toString() {
        // Neither the request (authorization JWT, nonce) nor the Aggregator's free text.
        return eligible()
                ? "DigitalCredentialRequest[id=" + aggregatorId + ", vct=" + vctValues + "]"
                : "DigitalCredentialRequest[fallback error=" + error + ", options=" + fallbackOptions + "]";
    }

    // ------------------------------------------------------------------ helpers

    private static String envelope(String openId4VpRequest) {
        return "{\"requests\":[{\"protocol\":" + Json.quote(PROTOCOL) + ",\"data\":"
                + openId4VpRequest + "}]}";
    }

    /** Companion guide Step 1.3, fallback path: {@code error}, {@code fallback_options}. */
    private static DigitalCredentialRequest fallback(Map<String, Object> root) {
        List<String> options = new ArrayList<String>();
        List<Object> listed = JsonTree.arrayAt(root, "fallback_options");
        if (listed != null) {
            for (Object option : listed) {
                // An option is a method name the app switches on; a sentence is not one.
                if (option instanceof String && AuthorizeUrl.ERROR_CODE.matcher((String) option).matches()) {
                    options.add((String) option);
                }
            }
        }
        return new DigitalCredentialRequest(null, null, Collections.<String>emptyList(),
                DigitalCredentialException.code(JsonTree.stringAt(root, "error")),
                JsonTree.stringAt(root, "error_description"), options);
    }

    /** The one request of the envelope that speaks the phone number verification protocol. */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> phoneNumberRequest(List<Object> requests)
            throws DigitalCredentialException {
        Map<String, Object> found = null;
        if (requests != null) {
            for (Object request : requests) {
                if (request instanceof Map
                        && PROTOCOL.equals(JsonTree.stringAt((Map<String, Object>) request, "protocol"))) {
                    if (found != null) {
                        throw refuse("more than one request with protocol " + PROTOCOL);
                    }
                    found = (Map<String, Object>) request;
                }
            }
        }
        if (found == null) {
            throw refuse("no request with protocol " + PROTOCOL);
        }
        return found;
    }

    /** Checks an OpenID4VP request; returns the id of its first TS.43 credential. */
    @SuppressWarnings("unchecked")
    private static String checkRequest(Map<String, Object> request, String expectedNonce,
                                       List<String> vctOut) throws DigitalCredentialException {
        if (request == null) {
            throw refuse("the request has no data object");
        }
        if (!RESPONSE_TYPE.equals(JsonTree.stringAt(request, "response_type"))) {
            throw refuse("response_type must be " + RESPONSE_TYPE);
        }
        if (!RESPONSE_MODE.equals(JsonTree.stringAt(request, "response_mode"))) {
            throw refuse("response_mode must be " + RESPONSE_MODE);
        }
        String nonce = JsonTree.stringAt(request, "nonce");
        if (blank(nonce)) {
            throw refuse("the request has no nonce");
        }
        if (expectedNonce != null && !AuthorizeUrl.constantTimeEquals(expectedNonce, nonce)) {
            throw refuse("the request nonce is not the one the app sent");
        }
        List<Object> credentials = JsonTree.arrayAt(JsonTree.objectAt(request, "dcql_query"), "credentials");
        String first = null;
        if (credentials != null) {
            for (Object credential : credentials) {
                if (!(credential instanceof Map)) {
                    throw refuse("a credential is not a JSON object");
                }
                Map<String, Object> candidate = (Map<String, Object>) credential;
                // Other credential types may ride in the same request; only the
                // TS.43 one is this SDK's to check.
                if (CREDENTIAL_FORMAT.equals(JsonTree.stringAt(candidate, "format"))) {
                    List<String> vct = first == null ? vctOut : new ArrayList<String>();
                    String id = checkCredential(candidate, vct);
                    if (first == null) {
                        first = id;
                    }
                }
            }
        }
        if (first == null) {
            throw refuse("the request carries no " + CREDENTIAL_FORMAT + " credential");
        }
        return first;
    }

    /** Companion guide Step 1.3, eligible path: the DCQL credential object. */
    private static String checkCredential(Map<String, Object> credential, List<String> vctOut)
            throws DigitalCredentialException {
        if (!CREDENTIAL_FORMAT.equals(JsonTree.stringAt(credential, "format"))) {
            throw refuse("the credential format must be " + CREDENTIAL_FORMAT);
        }
        String id = JsonTree.stringAt(credential, "id");
        if (blank(id)) {
            throw refuse("the credential id must be a non-empty string");
        }
        Map<String, Object> meta = JsonTree.objectAt(credential, "meta");
        if (meta == null) {
            throw refuse("the credential has no meta object");
        }
        List<Object> vct = JsonTree.arrayAt(meta, "vct_values");
        if (vct == null || vct.isEmpty()) {
            throw refuse("vct_values must be a non-empty array");
        }
        for (Object value : vct) {
            if (!(value instanceof String) || blank((String) value)) {
                throw refuse("vct_values must hold non-empty strings");
            }
            vctOut.add((String) value);
        }
        if (blank(JsonTree.stringAt(meta, "credential_authorization_jwt"))) {
            throw refuse("credential_authorization_jwt must be a non-empty string");
        }
        return id;
    }

    private static DigitalCredentialException refuse(String rule) {
        return DigitalCredentialException.broken(
                DigitalCredentialException.INVALID_CREDENTIAL_REQUEST, rule);
    }

    private static boolean blank(String s) {
        return s == null || s.trim().isEmpty();
    }
}
