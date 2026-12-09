/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.sbbs;

import et.restlink.sas.coordinator.EntitlementSessions;
import et.restlink.sas.entitlement.EntitlementConfig;
import et.restlink.sas.entitlement.EntitlementTokenService;
import et.restlink.sas.entitlement.OperatorTokenRedemption;
import et.restlink.sas.entitlement.eap.EapAkaServer;
import et.restlink.sas.entitlement.eap.EapPacket;
import et.restlink.sas.entitlement.ts43.AuthTokens;
import et.restlink.sas.entitlement.ts43.EapIdentity;
import et.restlink.sas.entitlement.ts43.ServerCallers;
import et.restlink.sas.entitlement.ts43.Ts43Answer;
import et.restlink.sas.entitlement.ts43.Ts43Document;
import et.restlink.sas.entitlement.ts43.Ts43Exchange;
import et.restlink.sas.entitlement.ts43.Ts43Names;
import et.restlink.sas.entitlement.ts43.Ts43RateLimiter;
import et.restlink.sas.entitlement.ts43.Ts43Request;
import et.restlink.sas.entitlement.ts43.Ts43Settings;
import et.restlink.sas.id.PhoneNumberNormalizer;
import et.restlink.sas.ras.authvector.AuthVector;
import et.restlink.sas.ras.authvector.AuthVectorFailure;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/**
 * What {@link EntitlementSbb} does with a request of the GSMA TS.43 v13.0 wire. It runs
 * inside the SBB, on the container's event thread, and reaches the network only through
 * the two legs the SBB lends it ({@link Network}) — the auth-vector RA and the
 * subscriber-binding RA (gate H24).
 *
 * <pre>
 * device request ──token valid (2.8.5)──────────────────────────────► operation
 *      │
 *      └─EAP_ID (2.8.1)─► limits ─► vector ─► Challenge ──► session (cookie)
 *                                     │ none
 *                                     └─► decoy Challenge ─► session (can never verify)
 * EAP response ─► session ─┬─ MAC + RES verify ─► AuthToken ─► operation
 *                          ├─ AT_AUTS ─► limits ─► new vector ─► Challenge, same session
 *                          ├─ anything wrong ─► AKA-Notification ─► its answer ─► 403
 *                          └─ Authentication-Reject / Client-Error ─► 403
 * operation: none ─► VERS, TOKEN, APPLICATION      AcquireTemporaryToken ─► number ─► token
 * server request ─► caller proves itself ─► temporary token spent once ─► MSISDN
 * </pre>
 *
 * <p><strong>Status codes</strong> are those of clause 2.10 (Table 13); for the EAP
 * exchange the mapping of clause 2.8.1 (Table 7) is applied with this server in the place
 * of the AAA: an EAP request still to be answered is 200 with the relay body, a rejected
 * authentication is 403, a vector source that cannot be reached is 503 with
 * {@code Retry-After} — there is no alternate authentication here, so never 511 for it.
 * An application server gets the codes of clause 2.8.6 (Table 8).</p>
 *
 * <p><strong>No subscriber oracle.</strong> A vector the operator refuses — the subscriber
 * does not exist, or its vectors cannot ground EAP-AKA — still yields a Challenge, built
 * from random values. It is answered exactly as a real one is, and no response can verify
 * against it, so up to and including the Challenge a requester cannot tell an invented
 * IMSI from a real one. Table 7's 403 for an unknown identity comes one round later,
 * where a wrong SIM gets the same 403.</p>
 *
 * <p><strong>The number never goes to the device.</strong> GetPhoneNumber with an
 * AuthToken is answered 405, the reply clause 13.1.1 (step 3) gives an ECS that does not
 * serve it; the number is returned only to a registered application server that proved
 * itself (clause 13.1.2), and otherwise leaves this server inside the encrypted temporary
 * token.</p>
 */
public final class EntitlementWire {

    private static final Logger LOG = LogManager.getLogger(EntitlementWire.class);
    private static final SecureRandom RANDOM = new SecureRandom();

    /** The one application offered (clause 2.3: Device and User Information). */
    private static final String APP = Ts43Names.APP_DEVICE_AND_USER_INFO;

    /** The operation targets a temporary token is granted for (clause 6.5.7, Table 48). */
    private static final Set<String> GRANTED_TARGETS = Set.of(Ts43Names.OP_GET_PHONE_NUMBER);

    /** Identifier of the first EAP request of a session; later ones take the server's next. */
    private static final int FIRST_IDENTIFIER = 1;

    /**
     * The AMF of the operator's AuC as last seen in a real vector: octets 6 and 7 of
     * AUTN, which is (SQN xor AK) || AMF || MAC — the layout {@code lab/LabSimAkaCard}
     * reads it by. It is a constant of the network, so a decoy AUTN carries the same
     * value; until a first real vector has been seen it is the 0x8000 of the lab's
     * simulators.
     */
    private static final AtomicReference<byte[]> LAST_AMF = new AtomicReference<>(new byte[] {(byte) 0x80, 0x00});

    /** What the SBB hands this class besides the collaborators of the former shape. */
    public record Deps(Ts43Settings settings, AuthTokens authTokens, Ts43RateLimiter limiter,
                ServerCallers callers, OperatorTokenRedemption redemption) {
    }

    /**
     * One answer of the vector source: a vector, or the typed reason there is none
     * ({@link AuthVectorFailure}, set by the auth-vector RA and its backends).
     */
    record VectorFetch(AuthVector vector, AuthVectorFailure failure) {

        static VectorFetch of(AuthVector vector) {
            return new VectorFetch(vector, null);
        }

        /** The operator answered and gave no vector. */
        static VectorFetch refusedByOperator() {
            return new VectorFetch(null, AuthVectorFailure.REFUSED);
        }

        /** No answer could be had: a temporary condition. */
        static VectorFetch sourceUnreachable() {
            return new VectorFetch(null, AuthVectorFailure.UNREACHABLE);
        }

        /**
         * The failed future of the auth-vector RA, read by its typed cause — never by
         * its text. An answer that was malformed ({@link AuthVectorFailure#INVALID})
         * is not a vector and is handled like a refusal: it ends in a refused
         * authentication, never in a retry against the AuC.
         */
        static VectorFetch failed(Throwable failure) {
            return new VectorFetch(null, AuthVectorFailure.of(failure));
        }

        /** GSMA TS.43 v13.0 clause 2.8.1, Table 7: only this one is answered 503. */
        boolean unreachable() {
            return failure == AuthVectorFailure.UNREACHABLE;
        }
    }

    /** The two network legs, lent by the SBB that owns the RA ports. */
    interface Network {

        /**
         * One vector for {@code imsi}: a plain fetch, or — with {@code rand} and
         * {@code auts} — the request after a synchronization failure.
         *
         * @param ref the id the vector RA knows the exchange by
         */
        VectorFetch fetchVector(String ref, String imsi, byte[] rand, byte[] auts);

        /** The E.164 number the network binds to {@code imsi}, or null. */
        String numberOf(String ref, String imsi);
    }

    private final EntitlementSessions sessions;
    private final EntitlementTokenService tokens;
    private final EntitlementConfig config;
    private final Deps deps;
    private final Network network;

    EntitlementWire(EntitlementSessions sessions, EntitlementTokenService tokens, EntitlementConfig config,
                    Deps deps, Network network) {
        this.sessions = sessions;
        this.tokens = tokens;
        this.config = config;
        this.deps = deps;
        this.network = network;
    }

    /** Never throws: whatever goes wrong becomes a refusal. */
    Ts43Answer handle(Ts43Exchange exchange) {
        try {
            return switch (exchange.kind()) {
                case DEVICE_REQUEST -> deviceRequest(exchange);
                case EAP_RESPONSE -> eapResponse(exchange);
                case SERVER_REQUEST -> serverRequest(exchange);
            };
        } catch (Ts43Request.Rejected e) {
            return Ts43Answer.refused(e.status(), Ts43Answer.Session.UNTOUCHED, e.getMessage());
        } catch (RuntimeException e) {
            LOG.warn("[ts43] {} failed: {}", exchange.id(), e.toString());
            // Clause 2.10, Table 13: an internal error while processing the request.
            return Ts43Answer.refused(500, exchange.kind() == Ts43Exchange.Kind.EAP_RESPONSE
                    ? Ts43Answer.Session.CLOSED : Ts43Answer.Session.UNTOUCHED, "internal error");
        }
    }

    // ---- a request from a device --------------------------------------------------------

    private Ts43Answer deviceRequest(Ts43Exchange exchange) {
        Ts43Request request = exchange.request();
        checkCommon(request);
        String operation = request.operation();
        if (operation != null && !Ts43Names.OP_ACQUIRE_TEMPORARY_TOKEN.equals(operation)
                && Ts43Names.KNOWN_OPERATIONS.contains(operation)) {
            // Known to TS.43, not offered to a device here — GetPhoneNumber among them
            // (clause 13.1.1 step 3; clause 2.10, Table 13: 405). Said before any
            // authentication: no vector is spent on a request that cannot be served.
            return refused(405, "operation " + operation + " is not offered to a device");
        }
        EapIdentity identity = null;
        if (request.eapId() != null) {
            identity = EapIdentity.parse(request.eapId());
            if (identity == null) {
                return refused(400, "EAP_ID is not a permanent EAP-AKA identity with a realm");
            }
        }
        // Clause 2.8.5: a valid AuthToken stands in for a full authentication; clause
        // 2.8.1 (last paragraph) allows that when EAP_ID is sent along, too.
        if (request.token() != null) {
            Optional<AuthTokens.Valid> valid = deps.authTokens()
                    .validate(request.token(), request.terminalId(), APP, request.appName());
            boolean sameSubscriber = valid.isPresent()
                    && (identity == null || identity.imsi().equals(valid.get().imsi()));
            if (sameSubscriber) {
                if (request.imsi() != null && !request.imsi().equals(valid.get().imsi())) {
                    // Table 13: invalid identities.
                    return refused(403, "IMSI is not the subscriber of the token");
                }
                return operation(exchange.id(), request, valid.get().imsi(), request.token(),
                        valid.get().remainingSeconds(), Ts43Answer.Session.UNTOUCHED);
            }
        }
        if (identity == null) {
            // Table 13: nothing to authenticate with, or the token of an earlier
            // authentication has expired — the client authenticates again.
            return refused(511, "no EAP_ID and no valid token");
        }
        return startEap(exchange, request, identity);
    }

    /** The checks every request with parameters passes first. */
    private static void checkCommon(Ts43Request request) {
        request.requireBasics();
        request.requireSupportedVersion(Ts43Names.MIN_ENTITLEMENT_MAJOR, Ts43Names.MAX_ENTITLEMENT_MAJOR);
        if (!request.requests(APP)) {
            // TS.43 does not say what an ECS answers for an AppID it does not offer. Only
            // requested entitlements go into a document (clause 2.9.2) and none could:
            // the request is refused as invalid, before anything is spent on it.
            throw new Ts43Request.Rejected(400, "no requested AppID is offered");
        }
    }

    // ---- EAP-AKA, first round (clause 2.8.1, Figure 2 steps 1–3) ------------------------

    private Ts43Answer startEap(Ts43Exchange exchange, Ts43Request request, EapIdentity identity) {
        if (!exchange.relayAccepted()) {
            return refused(400, "EAP_ID without accepting the EAP relay media type");
        }
        if (request.imsi() != null && !request.imsi().equals(identity.imsi())) {
            return refused(400, "IMSI and EAP_ID name different subscribers");
        }
        if (!identity.belongsTo(deps.settings().homeNetworks())) {
            // Table 13: invalid identities. It says nothing about any subscriber of ours.
            return refused(403, "EAP_ID is not of a home network");
        }
        long wait = deps.limiter().acquire(identity.imsi(), exchange.sourceAddress());
        if (wait > 0) {
            LOG.warn("[ts43] {} over the vector limit — no fetch", exchange.id());
            return Ts43Answer.unavailable(wait, Ts43Answer.Session.UNTOUCHED, "vector limit reached");
        }
        String ref = exchange.id();
        VectorFetch fetch = network.fetchVector(ref, identity.imsi(), null, null);
        if (fetch.unreachable()) {
            // Clause 2.8.1, Table 7: transient errors towards the AAA — 503.
            return Ts43Answer.unavailable(deps.settings().retryAfterSeconds(), Ts43Answer.Session.UNTOUCHED,
                    "vector source unreachable");
        }
        AuthVector vector = fetch.vector();
        boolean decoy = vector == null || !usable(vector);
        EapAkaServer server = null;
        try {
            if (decoy) {
                server = decoyServer(identity);
                LOG.info("[ts43] {} no usable vector — decoy Challenge", exchange.id());
            } else {
                rememberAmf(vector);
                server = EapAkaServer.begin(identity.identity(), vector.ck(), vector.ik(), vector.rand(),
                        vector.autn(), vector.xres(), new byte[0]);
            }
            if (server.state() != EapAkaServer.State.CHALLENGE_SENT) {
                throw new IllegalStateException(server.failureReason().orElse("no EAP-AKA session"));
            }
            EapPacket challenge = server.buildChallenge(FIRST_IDENTIFIER, false);
            sessions.put(new EntitlementSessions.Session(exchange.sessionId(), identity.imsi(), null, server,
                    false, System.currentTimeMillis(),
                    new EntitlementSessions.Wire(request, identity, decoy, ref, false)));
            return Ts43Answer.relay(challenge.encode(), Ts43Answer.Session.OPENED);
        } catch (RuntimeException e) {
            if (server != null) {
                server.wipe();
            }
            throw e;
        } finally {
            if (vector != null) {
                vector.wipe();
            }
        }
    }

    /**
     * True when the vector can ground EAP-AKA on this path: issued for EAP-AKA (one for
     * EAP-AKA' has CK'/IK' bound to an access network name, RFC 5448 §3.1) and a
     * quintuplet (a GSM triplet has no CK, IK or AUTN). Never a downgrade.
     */
    private static boolean usable(AuthVector vector) {
        return AuthVector.EAP_AKA.equals(vector.scheme()) && vector.hasSessionKeys();
    }

    private static void rememberAmf(AuthVector vector) {
        byte[] autn = vector.autn();
        if (autn != null && autn.length == 16) {
            LAST_AMF.set(new byte[] {autn[6], autn[7]});
        }
    }

    /**
     * An EAP-AKA server over values nobody knows: random RAND, CK, IK and XRES, and an
     * AUTN that is random except for the AMF. Its Challenge has the form of a real one
     * (AT_RAND, AT_AUTN, AT_MAC — RFC 4187 §9.3) and its MAC is computed the same way,
     * under keys that exist only here; a response cannot verify against it.
     */
    private static EapAkaServer decoyServer(EapIdentity identity) {
        byte[] rand = random(16);
        byte[] autn = random(16);
        byte[] amf = LAST_AMF.get();
        autn[6] = amf[0];
        autn[7] = amf[1];
        return EapAkaServer.begin(identity.identity(), random(16), random(16), rand, autn, random(8), new byte[0]);
    }

    private static byte[] random(int octets) {
        byte[] out = new byte[octets];
        RANDOM.nextBytes(out);
        return out;
    }

    // ---- EAP-AKA, the rounds that follow (Figure 2 steps 4–6) ----------------------------

    private Ts43Answer eapResponse(Ts43Exchange exchange) {
        Optional<EntitlementSessions.Session> taken =
                sessions.take(exchange.sessionId(), System.currentTimeMillis());
        if (taken.isEmpty() || taken.get().wire() == null) {
            taken.ifPresent(s -> s.server().wipe());
            // Unknown, expired or already answered: there is no authentication to
            // continue, and the client starts one (Table 13: 511).
            return Ts43Answer.refused(511, Ts43Answer.Session.CLOSED, "no outstanding EAP request");
        }
        EntitlementSessions.Session session = taken.get();
        EapAkaServer server = session.server();
        boolean sessionContinues = false;
        try {
            EapPacket packet;
            try {
                packet = EapPacket.parse(exchange.eapPacket(), 0);
            } catch (IllegalArgumentException e) {
                return closed(400, "the relay packet is not an EAP packet");
            }
            if (session.wire().notified()) {
                // The acknowledgement of the notification (RFC 4187 §9.11). Whatever it
                // is, EAP-Failure is all that can follow: the authentication was rejected
                // (clause 2.8.1, Table 7: 403).
                server.acceptNotificationResponse(packet);
                return closed(403, "authentication failed");
            }
            EapAkaServer.Result result = server.acceptResponse(packet, false);
            switch (result) {
                case SUCCESS -> {
                    if (session.wire().decoy()) {
                        // Cannot happen — the keys of a decoy exist nowhere else. If it
                        // ever does, it is not an authentication.
                        return closed(403, "authentication failed");
                    }
                    return authenticated(exchange, session);
                }
                case SEND_CHALLENGE -> {
                    Ts43Answer next = resynchronise(exchange, session);
                    sessionContinues = next.session() == Ts43Answer.Session.CONTINUED;
                    return next;
                }
                case DISCARDED -> {
                    // Not an answer to the outstanding request (RFC 3748 §4.1): the EAP
                    // state is untouched and the session stays for the answer that is.
                    sessions.put(session);
                    sessionContinues = true;
                    return Ts43Answer.refused(400, Ts43Answer.Session.CONTINUED,
                            "the packet does not answer the outstanding EAP request");
                }
                default -> {
                    if (server.failureSignal() == EapAkaServer.FailureSignal.NOTIFICATION) {
                        // RFC 4187 §6.3.2: an error in the response is answered with
                        // EAP-Request/AKA-Notification — one more EAP round, so one more
                        // relay body (Table 7: the exchange is not over).
                        EapPacket notification = server.buildNotification(server.nextIdentifier());
                        sessions.put(new EntitlementSessions.Session(session.reqId(), session.imsi(), null,
                                server, false, session.createdAtMs(), session.wire().afterNotification()));
                        sessionContinues = true;
                        return Ts43Answer.relay(notification.encode(), Ts43Answer.Session.CONTINUED);
                    }
                    // Authentication-Reject, Client-Error (RFC 4187 §9.5, §9.9) or a
                    // failure nothing more is owed for: rejected (Table 7: 403).
                    return closed(403, "authentication failed: " + server.failureCause());
                }
            }
        } finally {
            if (!sessionContinues) {
                server.wipe();
            }
        }
    }

    /**
     * The peer answered with a Synchronization-Failure (RFC 4187 §9.6): the vector of
     * that Challenge is spent. The AuC is asked for a new one with the RAND of the
     * refused Challenge and the AUTS, and the same session goes on with a new Challenge
     * under a new Identifier (RFC 3748 §4.1) — over HTTP, one more relay body under the
     * same cookie. A session takes this path once ({@link EapAkaServer}'s cap, and the
     * vector RA's).
     */
    private Ts43Answer resynchronise(Ts43Exchange exchange, EntitlementSessions.Session session) {
        EapAkaServer server = session.server();
        EntitlementSessions.Wire wire = session.wire();
        byte[] rand = server.challengeRand();
        byte[] auts = server.auts();
        if (rand == null || auts == null) {
            return closed(403, "resynchronisation refused");
        }
        long wait = deps.limiter().acquire(session.imsi(), exchange.sourceAddress());
        if (wait > 0) {
            return Ts43Answer.unavailable(wait, Ts43Answer.Session.CLOSED, "vector limit reached");
        }
        // The decoy asks too: the time an answer takes must not tell the two apart.
        VectorFetch fetch = network.fetchVector(wire.ref(), session.imsi(), rand, auts);
        AuthVector fresh = fetch.vector();
        try {
            if (wire.decoy()) {
                return closed(403, "resynchronisation refused");
            }
            if (fetch.unreachable()) {
                return Ts43Answer.unavailable(deps.settings().retryAfterSeconds(), Ts43Answer.Session.CLOSED,
                        "vector source unreachable");
            }
            if (fresh == null || !usable(fresh)) {
                // The AuC did not accept AUTS, or answered with something unusable.
                return closed(403, "resynchronisation refused");
            }
            rememberAmf(fresh);
            server.beginResync(fresh.ck(), fresh.ik(), fresh.rand(), fresh.autn(), fresh.xres());
            if (server.state() != EapAkaServer.State.CHALLENGE_SENT) {
                return closed(403, "resynchronisation refused");
            }
            EapPacket challenge = server.buildChallenge(server.nextIdentifier(), false);
            sessions.put(new EntitlementSessions.Session(session.reqId(), session.imsi(), null, server, false,
                    System.currentTimeMillis(), wire));
            return Ts43Answer.relay(challenge.encode(), Ts43Answer.Session.CONTINUED);
        } finally {
            if (fresh != null) {
                fresh.wipe();
            }
        }
    }

    /** MAC and RES verified: issue the AuthToken (clause 2.8.5) and serve the request. */
    private Ts43Answer authenticated(Ts43Exchange exchange, EntitlementSessions.Session session) {
        Ts43Request request = session.wire().request();
        AuthTokens.Issued issued = deps.authTokens().issue(
                new AuthTokens.Client(session.imsi(), request.terminalId(), APP, request.appName()));
        LOG.info("[ts43] {} EAP-AKA verified, AuthToken issued", exchange.id());
        return operation(exchange.id(), request, session.imsi(), issued.token(), issued.validitySeconds(),
                Ts43Answer.Session.CLOSED);
    }

    // ---- the operation of an authenticated device request (clause 6.2) -------------------

    private Ts43Answer operation(String exchangeId, Ts43Request request, String imsi, String authToken,
                                 long tokenValiditySeconds, Ts43Answer.Session session) {
        // Clauses 2.9.3 and 6.6.6: VERS, and TOKEN repeated in every answer to the device.
        Ts43Document document = Ts43Document.of(deps.settings().versVersion(),
                deps.settings().versValiditySeconds()).withToken(authToken, tokenValiditySeconds);
        String operation = request.operation();
        if (operation == null) {
            // A plain configuration request. ap2014 has no entitlement status of its own
            // (clause 13.1.1): the application characteristic carries its AppID only.
            return Ts43Answer.document(document.withApplication(APP, Map.of()), session);
        }
        if (!Ts43Names.OP_ACQUIRE_TEMPORARY_TOKEN.equals(operation)) {
            if (Ts43Names.KNOWN_OPERATIONS.contains(operation)) {
                return Ts43Answer.refused(405, session, "operation " + operation + " is not offered to a device");
            }
            // Clause 6.5.1, Table 38: 101, an invalid operation value — a 200 document.
            return Ts43Answer.document(document.withApplication(APP,
                    Ts43Document.operationResult(Ts43Names.RESULT_INVALID_OPERATION)), session);
        }
        // AcquireTemporaryToken (clauses 6.4.6 and 6.5.7). The targets that are not
        // granted are left out of the answer, as clause 2.8.7 does for a renewal the
        // server does not support; with none left there is no token to give.
        List<String> granted = new ArrayList<>();
        for (String target : request.operationTargets()) {
            if (GRANTED_TARGETS.contains(target)) {
                granted.add(target);
            }
        }
        if (granted.isEmpty()) {
            return Ts43Answer.document(document.withApplication(APP,
                    Ts43Document.operationResult(Ts43Names.RESULT_INVALID_PARAMETER)), session);
        }
        // Clause 13.1.1 steps 3–4: the number comes from the operator, now — the device
        // sent none, and one remembered from the authentication could be stale.
        String msisdn = network.numberOf(exchangeId, imsi);
        if (msisdn == null) {
            LOG.info("[ts43] {} the network binds no number to the subscriber", exchangeId);
            return Ts43Answer.document(document.withApplication(APP,
                    Ts43Document.operationResult(Ts43Names.RESULT_GENERAL_ERROR)), session);
        }
        // Announced a little early rather than a little late: the token's own expiry is
        // taken from the clock after this instant.
        Instant expiry = Instant.now().truncatedTo(ChronoUnit.SECONDS).plusSeconds(config.tokenTtlSeconds());
        String temporary = tokens.issueTemporaryToken(msisdn, imsi, APP, granted);
        LOG.info("[ts43] {} temporary token issued for {}", exchangeId, granted);
        return Ts43Answer.document(document.withApplication(APP,
                Ts43Document.temporaryToken(temporary, expiry, granted)), session);
    }

    // ---- a request from an application server (clause 13.1.2, Figure 61 steps 6–9) -------

    private Ts43Answer serverRequest(Ts43Exchange exchange) {
        Ts43Request request = exchange.request();
        // Clause 2.8.6, Table 8: 400 for missing or malformed parameters.
        checkCommon(request);
        if (request.requestorId() == null) {
            return refused(400, "requestor_id is required with a temporary token");
        }
        if (request.operation() == null) {
            return refused(400, "operation is required with a temporary token");
        }
        // Who is asking comes first: nothing about the token is revealed, and nothing is
        // spent, for a caller that is not a registered server.
        ServerCallers.Verdict verdict = deps.callers().authenticate(request, exchange.apiKey());
        if (verdict != ServerCallers.Verdict.ALLOWED) {
            LOG.warn("[ts43] {} application server refused: {}", exchange.id(), verdict);
            // Clause 13.1.2 step 7: not authorised — 403.
            return refused(403, "caller is not an authorised application server");
        }
        if (!Ts43Names.OP_GET_PHONE_NUMBER.equals(request.operation())) {
            // Table 8: an invalid operation in combination with a temporary token. This
            // includes AcquireTemporaryToken: renewal (clause 2.8.7) is not offered.
            return refused(403, "operation " + request.operation() + " is not served for a temporary token");
        }
        OperatorTokenRedemption.ScopedOutcome outcome = deps.redemption().redeemScoped(
                request.temporaryToken(), exchange.id(), APP, Ts43Names.OP_GET_PHONE_NUMBER);
        return switch (outcome.status()) {
            // Table 8: an invalid or expired temporary token.
            case INVALID_TOKEN -> refused(401, "temporary token is invalid, expired or spent");
            case OPERATION_NOT_ALLOWED -> refused(403, "temporary token is not for this operation");
            case REDEEMED -> {
                String e164 = PhoneNumberNormalizer.toE164(outcome.redeemed().orElseThrow().msisdn())
                        .orElseThrow(() -> new IllegalStateException("redeemed number is not E.164"));
                // Clause 6.5.8, Table 49: MSISDN in E.164. No TOKEN: the caller is not a
                // device and has none.
                yield Ts43Answer.document(Ts43Document.of(deps.settings().versVersion(),
                                deps.settings().versValiditySeconds())
                        .withApplication(APP, Ts43Document.phoneNumber(e164)), Ts43Answer.Session.UNTOUCHED);
            }
        };
    }

    // ---- helpers ------------------------------------------------------------------------

    private static Ts43Answer refused(int status, String reason) {
        return Ts43Answer.refused(status, Ts43Answer.Session.UNTOUCHED, reason);
    }

    private static Ts43Answer closed(int status, String reason) {
        return Ts43Answer.refused(status, Ts43Answer.Session.CLOSED, reason);
    }
}
