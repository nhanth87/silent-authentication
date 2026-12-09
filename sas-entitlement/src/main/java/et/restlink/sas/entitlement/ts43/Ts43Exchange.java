/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import com.microjainslee.api.SleeEvent;
import com.microjainslee.api.annotations.EventType;

import java.util.Objects;

/**
 * One HTTP request on the TS.43 entitlement resource, as the event the REST layer
 * submits to the container (gate H24: the HTTP layer submits and awaits; the EAP state,
 * the vector fetch, the tokens and every decision live in the SBB).
 *
 * <p>The REST layer classifies a request by what it can see without any state:</p>
 * <ul>
 *   <li>{@link Kind#EAP_RESPONSE} — a POST whose body is the EAP relay object (GSMA
 *       TS.43 v13.0 clause 2.8.1, Figure 2 step 4), with the session cookie of the
 *       Challenge it answers;</li>
 *   <li>{@link Kind#SERVER_REQUEST} — a request that authenticates with a
 *       {@code temporary_token} (clause 13.1.2, Figure 61 step 6): an application
 *       server, not a device;</li>
 *   <li>{@link Kind#DEVICE_REQUEST} — everything else: the SBB decides between fast
 *       authentication with a valid {@code token} (clause 2.8.5), a new EAP-AKA exchange
 *       for an {@code EAP_ID} (clause 2.8.1) and 511 (clause 2.10, Table 13).</li>
 * </ul>
 */
@EventType(name = "Ts43Exchange", vendor = "et.restlink.sas", version = "1.0")
public final class Ts43Exchange implements SleeEvent {

    /** What the request is, as far as its shape tells. */
    public enum Kind {
        DEVICE_REQUEST,
        EAP_RESPONSE,
        SERVER_REQUEST
    }

    /** The document form the client asked for (clause 2.9.1). */
    public enum Format {
        XML,
        JSON
    }

    private final String id;
    private final Kind kind;
    private final Ts43Request request;
    private final String sessionId;
    private final byte[] eapPacket;
    private final String sourceAddress;
    private final boolean relayAccepted;
    private final Format format;
    private final String apiKey;

    private Ts43Exchange(String id, Kind kind, Ts43Request request, String sessionId, byte[] eapPacket,
                         String sourceAddress, boolean relayAccepted, Format format, String apiKey) {
        this.id = Objects.requireNonNull(id, "id");
        this.kind = kind;
        this.request = request;
        this.sessionId = sessionId;
        this.eapPacket = eapPacket == null ? null : eapPacket.clone();
        this.sourceAddress = sourceAddress;
        this.relayAccepted = relayAccepted;
        this.format = format;
        this.apiKey = apiKey;
    }

    /**
     * A request from a device.
     *
     * @param newSessionId  the session a Challenge would open, minted by the REST layer;
     *                      unused when the request is served from its token
     * @param relayAccepted the client accepts the EAP relay media type
     */
    public static Ts43Exchange device(String id, Ts43Request request, String newSessionId,
                                      String sourceAddress, boolean relayAccepted, Format format) {
        return new Ts43Exchange(id, Kind.DEVICE_REQUEST, Objects.requireNonNull(request, "request"),
                Objects.requireNonNull(newSessionId, "newSessionId"), null, sourceAddress, relayAccepted,
                format, null);
    }

    /** The answer to an outstanding EAP request. */
    public static Ts43Exchange eapResponse(String id, String sessionId, byte[] eapPacket,
                                           String sourceAddress, Format format) {
        return new Ts43Exchange(id, Kind.EAP_RESPONSE, null, Objects.requireNonNull(sessionId, "sessionId"),
                Objects.requireNonNull(eapPacket, "eapPacket"), sourceAddress, true, format, null);
    }

    /**
     * A request from an application server.
     *
     * @param apiKey the caller's {@code X-Api-Key}, or null
     */
    public static Ts43Exchange server(String id, Ts43Request request, String sourceAddress,
                                      Format format, String apiKey) {
        return new Ts43Exchange(id, Kind.SERVER_REQUEST, Objects.requireNonNull(request, "request"),
                null, null, sourceAddress, false, format, apiKey);
    }

    /** Unique per HTTP request; the activity key. Safe to log. */
    public String id() {
        return id;
    }

    public Kind kind() {
        return kind;
    }

    /** The parsed parameters; null for {@link Kind#EAP_RESPONSE}. */
    public Ts43Request request() {
        return request;
    }

    /** The session cookie value. A credential while the session lives: never logged. */
    public String sessionId() {
        return sessionId;
    }

    public byte[] eapPacket() {
        return eapPacket == null ? null : eapPacket.clone();
    }

    /** The address the request came from, for the per-source limit; null when unknown. */
    public String sourceAddress() {
        return sourceAddress;
    }

    public boolean relayAccepted() {
        return relayAccepted;
    }

    public Format format() {
        return format;
    }

    public String apiKey() {
        return apiKey;
    }

    @Override
    public String toString() {
        return "Ts43Exchange[id=" + id + ", kind=" + kind + "]";
    }
}
