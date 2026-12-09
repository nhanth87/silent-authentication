/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.qrsession;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * Wire shapes for the desktop → phone QR hand-off.
 *
 * <p>Kept as records so Jackson serialises them by name and
 * {@code fail-on-unknown-properties} still rejects anything the bank invents.</p>
 */
public final class QrSessionRequests {

    /** Cap on the number of live sessions a tenant may hold at once. */
    public static final int MAX_SESSIONS_PER_TENANT = 64;

    private QrSessionRequests() {
    }

    /**
     * {@code POST /qr-session} body.
     *
     * @param phoneNumber optional E.164 the bank wants proven; when absent the
     *                    phone supplies it after the SIM lookup, which is the
     *                    discovery variant of the same hand-off
     * @param initiator   optional description of the desktop request the bank saw,
     *                    shown on the phone before it claims (RFC 10027 §6.1.16)
     */
    public record CreateRequest(String phoneNumber, Initiator initiator) {

        /** The body without an initiation context. */
        public CreateRequest(String phoneNumber) {
            this(phoneNumber, null);
        }
    }

    /**
     * Where the login being approved was started, as the bank observed it — e.g.
     * {@code "Chrome on Windows"}, {@code "Addis Ababa"}. Display text only: the
     * phone shows it so the person can recognise a login they did not start
     * (RFC 10027 §6.1.16, request initiation verification). Each member is optional,
     * 1..64 printable characters without {@code <} or {@code >}.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Initiator(String device, String location) {
    }

    /**
     * {@code POST /qr-session} response — what the bank renders as a QR code.
     *
     * @param sessionId        opaque id the phone sends back
     * @param qrPayload        the exact string to encode; carries no bank data
     * @param expiresInSeconds remaining budget, so the bank can draw a countdown
     * @param bindingCode      two decimal digits the desktop shows next to the QR code
     *                         and the person types on the phone (RFC 10027 §6.1.17);
     *                         present only when {@code sas.qr.binding-code.mode=required}.
     *                         Never part of {@code qrPayload}.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CreateResponse(String sessionId, String qrPayload, long expiresInSeconds,
                                 String bindingCode) {

        /** A response without a binding code. */
        public CreateResponse(String sessionId, String qrPayload, long expiresInSeconds) {
            this(sessionId, qrPayload, expiresInSeconds, null);
        }
    }

    /**
     * {@code GET /qr-session/{id}/initiation} response — what the phone shows before
     * the person agrees to claim (RFC 10027 §6.1.16). Never a number, a tenant, a
     * verdict or the binding code.
     *
     * @param sessionId           the id read from the QR code
     * @param createdAt           RFC 3339 UTC instant the bank opened the session
     * @param expiresInSeconds    remaining budget
     * @param bindingCodeRequired whether the claim must carry the code the desktop shows
     * @param initiator           what the bank said about the desktop; omitted when none
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record InitiationResponse(String sessionId,
                                     String createdAt,
                                     long expiresInSeconds,
                                     boolean bindingCodeRequired,
                                     Initiator initiator) {
    }

    /**
     * {@code POST /qr-session/{id}/claim} body — the phone's evidence.
     *
     * <p>{@code accessTech} is the phone's own bearer declaration. It is
     * advisory: it can only <em>exclude</em> a claim that declares a non-cellular
     * bearer, never raise assurance. What raises assurance is what the network
     * attests, exactly as at {@code /session-tuple} (gate H22).</p>
     *
     * @param msisdn        optional claimed number, for the discovery variant
     * @param accessTech    optional bearer declaration: GS_2G3G | LTE | NR | WIFI | FIXED
     * @param operatorToken optional GSMA TS.43 temporary token, for the Wi-Fi variant
     * @param bindingCode   the two digits the desktop shows (RFC 10027 §6.1.17); checked
     *                      only when {@code sas.qr.binding-code.mode=required}
     */
    public record ClaimRequest(String msisdn, String accessTech, String operatorToken,
                               String bindingCode) {

        /** A claim without a binding code. */
        public ClaimRequest(String msisdn, String accessTech, String operatorToken) {
            this(msisdn, accessTech, operatorToken, null);
        }
    }

    /** {@code POST /qr-session/{id}/claim} response — verdict for the phone. */
    public record ClaimResponse(String sessionId,
                                String state,
                                Boolean devicePhoneNumberVerified,
                                String fallbackReason) {
    }

    /**
     * {@code GET /qr-session/{id}} response — status for the bank to poll.
     *
     * <p>{@code state} is {@code PENDING} | {@code RESOLVED} | {@code EXPIRED}.
     * The bank must treat anything but {@code RESOLVED} as "not authenticated";
     * there is no default-approve reading of this object.</p>
     */
    public record StatusResponse(String sessionId,
                                 String state,
                                 Boolean devicePhoneNumberVerified,
                                 String fallbackReason,
                                 String decision,
                                 long expiresInSeconds) {
    }
}
