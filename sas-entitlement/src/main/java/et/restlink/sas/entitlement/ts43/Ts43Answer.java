/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import java.util.Objects;

/**
 * The answer to one {@link Ts43Exchange}: an HTTP status of GSMA TS.43 v13.0 clause 2.10
 * (Table 13) — or of clause 2.8.6 (Table 8) for an application server — and at most one
 * body.
 *
 * <ul>
 *   <li>{@link Body#EAP_RELAY} — 200 with an EAP request for the client (clause 2.8.1,
 *       Figure 2 step 3): a Challenge, a second Challenge after a synchronization
 *       failure, or an AKA-Notification;</li>
 *   <li>{@link Body#DOCUMENT} — 200 with the configuration document (clause 2.9),
 *       which is also how an operation error is reported (Table 13, first row);</li>
 *   <li>{@link Body#NONE} — every other status. No body is defined for them, and none
 *       is sent: a refusal explains itself to the operator's log, not to the caller.</li>
 * </ul>
 *
 * @param reason  for the server log; never an identity or a token. It reaches the wire
 *                in one case only, the Reason-Phrase clause 2.5 asks for with 406
 * @param session what happens to the session cookie
 */
public record Ts43Answer(int status, Body body, byte[] eapPacket, Ts43Document document,
                         long retryAfterSeconds, Session session, String reason) {

    /** What the response carries. */
    public enum Body {
        NONE,
        EAP_RELAY,
        DOCUMENT
    }

    /** What the response does with the session cookie (clause 2.8.1, Figure 2). */
    public enum Session {
        /** No session is involved. */
        UNTOUCHED,
        /** A Challenge opened a session: set the cookie. */
        OPENED,
        /** The exchange goes on under the cookie the client already has. */
        CONTINUED,
        /** The session is over: the cookie is withdrawn. */
        CLOSED
    }

    public Ts43Answer {
        Objects.requireNonNull(body, "body");
        Objects.requireNonNull(session, "session");
        eapPacket = eapPacket == null ? null : eapPacket.clone();
    }

    @Override
    public byte[] eapPacket() {
        return eapPacket == null ? null : eapPacket.clone();
    }

    /** 200 with an EAP request (clause 2.8.1, Figure 2 step 3). */
    public static Ts43Answer relay(byte[] eapPacket, Session session) {
        return new Ts43Answer(200, Body.EAP_RELAY, Objects.requireNonNull(eapPacket, "eapPacket"), null,
                0, session, null);
    }

    /** 200 with the configuration document (clause 2.9). */
    public static Ts43Answer document(Ts43Document document, Session session) {
        return new Ts43Answer(200, Body.DOCUMENT, null, Objects.requireNonNull(document, "document"),
                0, session, null);
    }

    /** A refusal: a status and no body. */
    public static Ts43Answer refused(int status, Session session, String reason) {
        return new Ts43Answer(status, Body.NONE, null, null, 0, session, reason);
    }

    /**
     * 503 with {@code Retry-After} (clause 2.10, Table 13: the client retries after the
     * time the header gives).
     */
    public static Ts43Answer unavailable(long retryAfterSeconds, Session session, String reason) {
        return new Ts43Answer(503, Body.NONE, null, null, Math.max(1, retryAfterSeconds), session, reason);
    }

    @Override
    public String toString() {
        return "Ts43Answer[status=" + status + ", body=" + body + ", session=" + session
                + (reason == null ? "" : ", reason=" + reason) + "]";
    }
}
