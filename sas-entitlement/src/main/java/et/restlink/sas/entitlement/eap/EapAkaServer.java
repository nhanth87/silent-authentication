/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap;

import et.restlink.sas.entitlement.eap.EapAkaAttributes.Attribute;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * EAP-AKA <strong>server</strong> state machine for full authentication (RFC 4187 §3,
 * §6.3, §9) — the D6/Shape S core. Pure: it owns no timer, no socket and no thread; the
 * caller ({@code EntitlementSbb}) drives the transitions and owns the timeouts.
 *
 * <pre>
 *   begin(identity, vector) ─► CHALLENGE_SENT ─ buildChallenge(id) ─► [AKA-Challenge: AT_RAND, AT_AUTN, AT_MAC]
 *        │                          │
 *        │                 acceptResponse(packet), dispatched on the Subtype (RFC 4187 §11):
 *        │                          ├─ AKA-Challenge, MAC ok, RES == XRES ─────────► VERIFIED   (EAP-Success)
 *        │                          ├─ AKA-Synchronization-Failure (AT_AUTS) ──────► RESYNC_SENT
 *        │                          │        beginResync(new vector) ─► CHALLENGE_SENT (once)
 *        │                          ├─ AKA-Authentication-Reject, AKA-Client-Error ► FAILED     (EAP-Failure)
 *        │                          └─ anything the server finds wrong ────────────► FAILED     (AKA-Notification,
 *        │                                                                                       then EAP-Failure)
 *        └─ unusable vector ─► FAILED
 * </pre>
 *
 * <p><strong>Fail-closed.</strong> {@link Result#SUCCESS} is returned on exactly one
 * path: a Response whose AT_MAC verifies under the K_aut of this vector and identity
 * and whose RES equals XRES bit for bit. Everything else ends in {@link State#FAILED}
 * or leaves the state unchanged ({@link Result#DISCARDED}).</p>
 *
 * <p><strong>What follows a failure</strong> is fixed by RFC 4187 §6.3.2 and §6.3.3 and
 * reported by {@link #failureSignal()}: an error the server found in a response is
 * answered with EAP-Request/AKA-Notification ({@link #buildNotification}), and
 * EAP-Failure ({@link #buildFailure}) follows the peer's acknowledgement; an
 * Authentication-Reject or a Client-Error from the peer is answered with EAP-Failure
 * directly.</p>
 *
 * <p><strong>Not implemented, never offered</strong> (so the peer may not use them):
 * the AKA-Identity round (§4.1), pseudonyms and fast re-authentication (§5), encrypted
 * attributes (§10.12) and result indications (§6.2). EAP-AKA' (RFC 5448) is not offered
 * either: the {@code akaPrime} flags of this class refuse.</p>
 *
 * <p><strong>Resync cap.</strong> A Synchronization-Failure makes the caller fetch a
 * new vector with the AUTS, which moves the sequence number in the AuC. This machine
 * permits <strong>at most one</strong> per session, because a loop against a live
 * network is how a third-party EAP server desynchronises a subscriber.</p>
 *
 * <p><strong>Key hygiene.</strong> CK, IK and XRES are wiped as soon as the vector is
 * spent (verified, failed or replaced). The derived keys are handed to the caller once
 * ({@link #takeSessionKeys}); the caller wipes them.</p>
 */
public final class EapAkaServer {

    private static final Logger LOG = LogManager.getLogger(EapAkaServer.class);

    /** FSM states. {@link #VERIFIED} and {@link #FAILED} are terminal for authentication. */
    public enum State {
        /** No vector loaded. */
        NEW,
        /** A vector is loaded; a Challenge can be built and its Response is awaited. */
        CHALLENGE_SENT,
        /** The peer reported a synchronization failure; a new vector is awaited. */
        RESYNC_SENT,
        /** The MAC verified and RES matched XRES. */
        VERIFIED,
        /** Authentication did not succeed. */
        FAILED
    }

    /** Outcome of one transition. */
    public enum Result {
        /** Caller must fetch a new vector, call {@link #beginResync} and send a new Challenge. */
        SEND_CHALLENGE,
        /** The peer is authenticated; caller sends EAP-Success and may read the session keys. */
        SUCCESS,
        /** Authentication failed; {@link #failureSignal()} says what the peer is owed. */
        FAILURE,
        /**
         * The packet does not answer the outstanding request (its Identifier differs, or
         * no Challenge was built yet for the vector in use) and was dropped without any
         * state change, as RFC 3748 §4.1 requires of an authenticator. Nothing is sent.
         * It never authenticates.
         */
        DISCARDED
    }

    /** Why the session failed. */
    public enum FailureCause {
        NONE,
        /** The vector cannot ground EAP-AKA (no 16-octet CK/IK/RAND/AUTN, RES outside 32–128 bits). */
        VECTOR_UNUSABLE,
        /** EAP-AKA' was asked for, or the peer answered with another EAP method. */
        METHOD_NOT_OFFERED,
        /** No request is outstanding, or the session was wiped. */
        NO_OUTSTANDING_REQUEST,
        /** Malformed, unexpected, duplicate, missing or unrecognised content (RFC 4187 §6.3.2). */
        PROTOCOL_ERROR,
        /** AT_MAC did not verify (RFC 4187 §10.15). */
        INVALID_MAC,
        /** RES differs from XRES. */
        RES_MISMATCH,
        /** A second synchronization failure in one session. */
        RESYNC_LIMIT,
        /** The peer did not accept AUTN (RFC 4187 §9.5). */
        PEER_AUTHENTICATION_REJECT,
        /** The peer reported an error of its own (RFC 4187 §9.9). */
        PEER_CLIENT_ERROR
    }

    /** What the server owes the peer after a failure (RFC 4187 §6.3.2, §6.3.3). */
    public enum FailureSignal {
        /** Nothing: the session is healthy, or the failure is local and no peer message is being answered. */
        NONE,
        /** EAP-Request/AKA-Notification with a failure code; EAP-Failure follows its acknowledgement. */
        NOTIFICATION,
        /** EAP-Failure. */
        EAP_FAILURE
    }

    /** One synchronization failure per session; see the class comment. */
    private static final int MAX_RESYNC = 1;

    private static final byte[] NO_EXTRA_DATA = new byte[0];

    private State state = State.NEW;

    /**
     * Method-independent view of the derived session keys. {@code kRe} is the
     * re-authentication key of EAP-AKA' and is null for EAP-AKA, which has none
     * (RFC 4187 §7 derives K_encr, K_aut, MSK and EMSK only).
     */
    public record DerivedKeys(byte[] kEncr, byte[] kAut, byte[] kRe, byte[] msk, byte[] emsk) {

        public void wipe() {
            EapAkaKeys.wipe(kEncr);
            EapAkaKeys.wipe(kAut);
            EapAkaKeys.wipe(kRe);
            EapAkaKeys.wipe(msk);
            EapAkaKeys.wipe(emsk);
        }

        @Override
        public String toString() {
            return "DerivedKeys[kEncr=<" + kEncr.length + "B>, kAut=<" + kAut.length
                    + "B>, kRe=" + (kRe == null ? "n/a" : "<" + kRe.length + "B>")
                    + ", msk=<" + msk.length + "B>, emsk=<" + emsk.length + "B>]";
        }
    }

    private byte[] identity;
    private byte[] ck;
    private byte[] ik;
    private byte[] rand;
    private byte[] autn;
    /** The expected response of the current vector. */
    private byte[] xres;

    /** Keys of the current vector; non-null from the first use until taken or wiped. */
    private DerivedKeys sessionKeys;

    /** AUTS of the last synchronization failure. */
    private byte[] auts;

    /** Identifier of the last request built (Challenge or Notification), or -1. */
    private int lastRequestIdentifier = -1;
    /** Identifier of the last response accepted for processing, or -1. */
    private int lastResponseIdentifier = -1;
    /** True once a Challenge was built for the current vector. */
    private boolean challengeBuilt;
    /** Identifier of the AKA-Notification request, or -1 while none was built. */
    private int notificationIdentifier = -1;

    private int resyncCount;

    private String failureReason;
    private FailureCause failureCause = FailureCause.NONE;
    private FailureSignal failureSignal = FailureSignal.NONE;
    private int clientErrorCode = -1;

    private EapAkaServer() {
    }

    /**
     * Start a session with one authentication vector.
     *
     * @param identity   the peer identity that enters the master key: the identity of
     *                   the last AT_IDENTITY of the exchange or, as no AKA-Identity round
     *                   is run here, the identity the peer presented in its place, as-is
     *                   and without a terminating NUL (RFC 4187 §7)
     * @param ck         16-octet CK of the vector
     * @param ik         16-octet IK of the vector
     * @param rand       16-octet RAND of the vector
     * @param autn       16-octet AUTN of the vector
     * @param xres       expected response of the vector, 4 to 16 octets (RFC 4187 §10.8:
     *                   RES is 32 to 128 bits)
     * @param atKdfInput unused: the access network name of EAP-AKA', which this
     *                   implementation does not offer; kept for source compatibility
     */
    public static EapAkaServer begin(byte[] identity, byte[] ck, byte[] ik,
                                     byte[] rand, byte[] autn, byte[] xres,
                                     byte[] atKdfInput) {
        Objects.requireNonNull(identity, "identity");
        Objects.requireNonNull(ck, "ck");
        Objects.requireNonNull(ik, "ik");
        Objects.requireNonNull(rand, "rand");
        Objects.requireNonNull(autn, "autn");
        Objects.requireNonNull(xres, "xres");
        EapAkaServer server = new EapAkaServer();
        server.identity = identity.clone();
        String problem = identity.length == 0 ? "the peer identity is empty" : null;
        if (problem == null) {
            problem = vectorProblem(ck, ik, rand, autn, xres);
        }
        if (problem != null) {
            server.fail(FailureCause.VECTOR_UNUSABLE, FailureSignal.NONE, problem);
        } else {
            server.loadVector(ck, ik, rand, autn, xres);
            server.state = State.CHALLENGE_SENT;
        }
        return server;
    }

    /**
     * Null when the vector can ground EAP-AKA, the reason otherwise. A GSM triplet
     * (no CK/IK/AUTN) can never be used.
     */
    private static String vectorProblem(byte[] ck, byte[] ik, byte[] rand, byte[] autn, byte[] xres) {
        if (ck.length != 16 || ik.length != 16) {
            return "vector is not usable for EAP-AKA: CK and IK must be 16 octets";
        }
        if (rand.length != 16 || autn.length != 16) {
            return "vector is not usable for EAP-AKA: RAND and AUTN must be 16 octets";
        }
        // RFC 4187 §10.8: RES is 32 to 128 bits.
        if (xres.length * 8 < EapAkaAttributes.RES_MIN_BITS
                || xres.length * 8 > EapAkaAttributes.RES_MAX_BITS) {
            return "vector is not usable for EAP-AKA: XRES must be 4 to 16 octets";
        }
        return null;
    }

    private void loadVector(byte[] newCk, byte[] newIk, byte[] newRand, byte[] newAutn, byte[] newXres) {
        wipeVector();
        ck = newCk.clone();
        ik = newIk.clone();
        rand = newRand.clone();
        autn = newAutn.clone();
        xres = newXres.clone();
        challengeBuilt = false;
    }

    public State state() {
        return state;
    }

    /** Failure reason, or empty when the session is healthy. Never contains key material. */
    public Optional<String> failureReason() {
        return Optional.ofNullable(failureReason);
    }

    public FailureCause failureCause() {
        return failureCause;
    }

    /** What the peer is owed now; see {@link FailureSignal}. */
    public FailureSignal failureSignal() {
        return failureSignal;
    }

    /** The code of the peer's AT_CLIENT_ERROR_CODE, when the session ended on a Client-Error. */
    public OptionalInt clientErrorCode() {
        return clientErrorCode < 0 ? OptionalInt.empty() : OptionalInt.of(clientErrorCode);
    }

    public int resyncCount() {
        return resyncCount;
    }

    /**
     * An Identifier for the next new request: one more than the last request built,
     * modulo 256. RFC 3748 §4.1 requires a new (non-retransmitted) request to change the
     * Identifier and suggests exactly this. Before any request it is 0; the caller may
     * start anywhere.
     */
    public int nextIdentifier() {
        return lastRequestIdentifier < 0 ? 0 : (lastRequestIdentifier + 1) & 0xFF;
    }

    /**
     * Build the EAP-Request/AKA-Challenge for the current vector: AT_RAND, AT_AUTN and
     * AT_MAC, all three mandatory (RFC 4187 §9.3, §10.1). The MAC is computed with the
     * K_aut derived from this vector and the identity, over the whole packet
     * (RFC 4187 §10.15). Nothing optional is offered: no AT_RESULT_IND, no AT_CHECKCODE,
     * no encrypted attributes.
     *
     * <p>Calling it again with the same Identifier returns the same packet (a
     * retransmission, RFC 3748 §4.1). The Challenge that follows a synchronization
     * failure is a new request and needs an Identifier that differs from the last one.</p>
     *
     * @param identifier EAP Identifier of this request
     * @param akaPrime   must be false: EAP-AKA' is not offered
     * @throws IllegalStateException    when no vector is loaded, or EAP-AKA' is asked
     *                                  for (the session is then failed and wiped)
     * @throws IllegalArgumentException when a new Challenge reuses the Identifier of the
     *                                  previous request
     */
    public EapPacket buildChallenge(int identifier, boolean akaPrime) {
        if (akaPrime) {
            fail(FailureCause.METHOD_NOT_OFFERED, FailureSignal.NONE,
                    "EAP-AKA' is not offered on this path");
            throw new IllegalStateException("EAP-AKA' is not offered on this path");
        }
        if (state != State.CHALLENGE_SENT) {
            throw new IllegalStateException("a Challenge needs a loaded vector, state is " + state);
        }
        if (identifier < 0 || identifier > 0xFF) {
            throw new IllegalArgumentException("Identifier must fit in one octet");
        }
        if (!challengeBuilt && identifier == lastRequestIdentifier) {
            // RFC 3748 §4.1: only a retransmission keeps the Identifier.
            throw new IllegalArgumentException(
                    "a new Challenge must not reuse Identifier " + identifier + " of the previous request");
        }
        DerivedKeys keys = keys();
        EapAkaMessage challenge = EapAkaMessage.of(EapPacket.Code.REQUEST, identifier,
                        EapAkaMessage.SUBTYPE_CHALLENGE,
                        List.of(EapAkaAttributes.rand(rand),
                                EapAkaAttributes.autn(autn),
                                EapAkaAttributes.mac(new byte[16])))
                // RFC 4187 §9.3: no message-specific data in the MAC of a Challenge.
                .withMac(keys.kAut(), NO_EXTRA_DATA);
        challengeBuilt = true;
        lastRequestIdentifier = identifier;
        return challenge.toPacket();
    }

    /**
     * Process the peer's answer to the Challenge. The Subtype decides what it is
     * (RFC 4187 §11): a Challenge response (§9.4), a Synchronization-Failure (§9.6), an
     * Authentication-Reject (§9.5) or a Client-Error (§9.9). Anything else is an error.
     *
     * @param packet   the peer's packet, already decoded as an EAP packet
     * @param akaPrime must be false: EAP-AKA' is not offered and the session fails
     */
    public Result acceptResponse(EapPacket packet, boolean akaPrime) {
        Objects.requireNonNull(packet, "packet");
        if (akaPrime) {
            return fail(FailureCause.METHOD_NOT_OFFERED, FailureSignal.NONE,
                    "EAP-AKA' is not offered on this path");
        }
        if (state == State.FAILED) {
            // Already over: what the peer is owed for the first failure does not change.
            return Result.FAILURE;
        }
        if (state != State.CHALLENGE_SENT) {
            return fail(FailureCause.NO_OUTSTANDING_REQUEST, FailureSignal.NONE,
                    "no outstanding challenge (state " + state + ")");
        }
        if (packet.code() != EapPacket.Code.RESPONSE) {
            return fail(FailureCause.PROTOCOL_ERROR, FailureSignal.NONE,
                    "expected an EAP Response, got " + packet.code());
        }
        // RFC 3748 §4.1: a Response whose Identifier is not the one of the currently
        // outstanding Request is silently discarded. Until a Challenge was built for the
        // vector in use no Request is outstanding, so no Response can match one.
        if (!challengeBuilt || packet.identifier() != lastRequestIdentifier) {
            return Result.DISCARDED;
        }
        if (packet.type() != EapAkaMessage.METHOD_AKA) {
            return fail(packet.type() == EapAkaMessage.METHOD_AKA_PRIME
                            ? FailureCause.METHOD_NOT_OFFERED : FailureCause.PROTOCOL_ERROR,
                    FailureSignal.NONE, "unexpected EAP method type " + packet.type());
        }
        lastResponseIdentifier = packet.identifier();

        EapAkaMessage message;
        try {
            message = EapAkaMessage.parse(packet);
        } catch (EapPacket.MalformedPacketException e) {
            // RFC 4187 §6.3.2: the server cannot parse the response.
            return protocolError("undecodable EAP-AKA response: " + e.getMessage());
        }
        return switch (message.subtype()) {
            case EapAkaMessage.SUBTYPE_CHALLENGE -> onChallengeResponse(message);
            case EapAkaMessage.SUBTYPE_SYNCHRONIZATION_FAILURE -> onSynchronizationFailure(message);
            case EapAkaMessage.SUBTYPE_AUTHENTICATION_REJECT -> onAuthenticationReject(message);
            case EapAkaMessage.SUBTYPE_CLIENT_ERROR -> onClientError(message);
            // RFC 4187 §6.3.2: unrecognised or unexpected Subtype in the response.
            default -> protocolError("unexpected EAP-AKA Subtype in the response: "
                    + EapAkaMessage.subtypeName(message.subtype()));
        };
    }

    /** EAP-Response/AKA-Challenge (RFC 4187 §9.4): AT_MAC and AT_RES are mandatory. */
    private Result onChallengeResponse(EapAkaMessage message) {
        // RFC 4187 §10.15: AT_MAC is processed before any other attribute is looked at,
        // and when it is invalid every other attribute is ignored.
        int macs = count(message, EapAkaAttributes.AT_MAC);
        if (macs == 0) {
            return protocolError("AT_MAC missing from the AKA-Challenge response");
        }
        if (macs > 1) {
            return protocolError("duplicate attribute AT_MAC");
        }
        // RFC 4187 §9.4: no message-specific data in the MAC of this message.
        if (!message.verifyMac(keys().kAut(), NO_EXTRA_DATA)) {
            // RFC 4187 §6.3.2: "Invalid AT_MAC. The server SHOULD log this event."
            LOG.warn("[eap-aka] AKA-Challenge response refused: AT_MAC does not verify");
            return fail(FailureCause.INVALID_MAC, FailureSignal.NOTIFICATION, "AT_MAC mismatch");
        }

        // Allowed here (RFC 4187 §10.1, column 4): AT_RES, AT_MAC, AT_CHECKCODE. AT_IV and
        // AT_ENCR_DATA are reserved for later versions and must not stop the server
        // (§9.4). AT_RESULT_IND is only allowed when the server sent it (§6.2) — never.
        String problem = attributeProblem(message,
                new int[] {EapAkaAttributes.AT_RES, EapAkaAttributes.AT_MAC, EapAkaAttributes.AT_CHECKCODE},
                new int[] {EapAkaAttributes.AT_IV, EapAkaAttributes.AT_ENCR_DATA});
        if (problem != null) {
            return protocolError(problem);
        }

        Attribute checkcode = message.attribute(EapAkaAttributes.AT_CHECKCODE);
        if (checkcode != null) {
            // RFC 4187 §10.13: no AKA-Identity messages were exchanged in this session,
            // so the only correct AT_CHECKCODE is the one without a checkcode.
            byte[] code;
            try {
                code = EapAkaAttributes.checkcodeOf(checkcode);
            } catch (EapPacket.MalformedPacketException e) {
                return protocolError(e.getMessage());
            }
            if (code.length != 0) {
                // RFC 4187 §6.3.2: "Invalid AT_CHECKCODE. The server SHOULD log this event."
                LOG.warn("[eap-aka] AKA-Challenge response refused: AT_CHECKCODE does not verify");
                return protocolError("invalid AT_CHECKCODE: no AKA-Identity round took place");
            }
        }

        Attribute res = message.attribute(EapAkaAttributes.AT_RES);
        if (res == null) {
            return protocolError("AT_RES missing from the AKA-Challenge response");
        }
        int bits;
        byte[] presented;
        try {
            bits = EapAkaAttributes.resBitsOf(res);
            presented = EapAkaAttributes.resOf(res);
        } catch (EapPacket.MalformedPacketException e) {
            return protocolError(e.getMessage());
        }
        // RFC 4187 §10.8: the RES length is exact, in bits. XRES is whole octets, so a RES
        // of any other bit length is a different value even when it is a prefix.
        boolean sameLength = bits == xres.length * 8;
        boolean sameValue = EapAkaKeys.constantTimeEquals(presented, xres);
        EapAkaKeys.wipe(presented);
        if (!(sameLength && sameValue)) {
            return fail(FailureCause.RES_MISMATCH, FailureSignal.NOTIFICATION,
                    "AT_RES does not match XRES");
        }

        // Authenticated. The vector is spent; the derived keys wait for takeSessionKeys().
        wipeVector();
        state = State.VERIFIED;
        return Result.SUCCESS;
    }

    /**
     * EAP-Response/AKA-Synchronization-Failure (RFC 4187 §9.6): AT_AUTS is mandatory and
     * AT_MAC, AT_IV and AT_ENCR_DATA must not appear. The message is not integrity
     * protected; the AuC verifies AUTS when the new vector is requested.
     */
    private Result onSynchronizationFailure(EapAkaMessage message) {
        String problem = attributeProblem(message, new int[] {EapAkaAttributes.AT_AUTS}, new int[0]);
        if (problem != null) {
            return protocolError(problem);
        }
        Attribute attribute = message.attribute(EapAkaAttributes.AT_AUTS);
        if (attribute == null) {
            return protocolError("AT_AUTS missing from AKA-Synchronization-Failure");
        }
        byte[] presented;
        try {
            presented = EapAkaAttributes.autsOf(attribute);
        } catch (EapPacket.MalformedPacketException e) {
            return protocolError(e.getMessage());
        }
        if (resyncCount >= MAX_RESYNC) {
            return fail(FailureCause.RESYNC_LIMIT, FailureSignal.NOTIFICATION,
                    "resynchronisation refused: one per session, a second would move the AuC sequence again");
        }
        auts = presented;
        resyncCount++;
        // The vector of the refused Challenge is spent, and so are its keys (RFC 4187 §3,
        // Figure 4: the next Challenge is built from a new vector). RAND stays: together
        // with AUTS it is what the AuC needs to resynchronise.
        EapAkaKeys.wipe(ck);
        EapAkaKeys.wipe(ik);
        EapAkaKeys.wipe(xres);
        wipeKeys();
        state = State.RESYNC_SENT;
        return Result.SEND_CHALLENGE;
    }

    /**
     * EAP-Response/AKA-Authentication-Reject (RFC 4187 §9.5): the peer does not accept
     * AUTN. No attribute is defined for it. The server answers with EAP-Failure
     * (§6.3.1, §6.3.3).
     */
    private Result onAuthenticationReject(EapAkaMessage message) {
        String problem = attributeProblem(message, new int[0], new int[0]);
        if (problem != null) {
            return protocolError(problem);
        }
        // A peer that refuses AUTN is either not the subscriber's SIM or was handed a
        // vector that is not the operator's: worth an alarm, without naming the subscriber.
        LOG.warn("[eap-aka] the peer rejected AUTN (AKA-Authentication-Reject)");
        return fail(FailureCause.PEER_AUTHENTICATION_REJECT, FailureSignal.EAP_FAILURE,
                "peer rejected AUTN (AKA-Authentication-Reject)");
    }

    /**
     * EAP-Response/AKA-Client-Error (RFC 4187 §9.9): AT_CLIENT_ERROR_CODE is mandatory.
     * The server answers with EAP-Failure (§6.3.1, §6.3.3).
     */
    private Result onClientError(EapAkaMessage message) {
        String problem = attributeProblem(message,
                new int[] {EapAkaAttributes.AT_CLIENT_ERROR_CODE}, new int[0]);
        if (problem != null) {
            return protocolError(problem);
        }
        Attribute attribute = message.attribute(EapAkaAttributes.AT_CLIENT_ERROR_CODE);
        if (attribute == null) {
            return protocolError("AT_CLIENT_ERROR_CODE missing from AKA-Client-Error");
        }
        int code;
        try {
            code = EapAkaAttributes.clientErrorCodeOf(attribute);
        } catch (EapPacket.MalformedPacketException e) {
            return protocolError(e.getMessage());
        }
        clientErrorCode = code;
        return fail(FailureCause.PEER_CLIENT_ERROR, FailureSignal.EAP_FAILURE,
                "peer reported AKA-Client-Error code " + code);
    }

    /**
     * Check the attribute set of a response against RFC 4187 §8.1 and §6.3.2: no
     * duplicate; an attribute that is not an EAP-AKA attribute is an error when it is
     * non-skippable and ignored when it is skippable; an EAP-AKA attribute that §10.1
     * does not allow in this message is an invalid attribute.
     *
     * @param allowed   attribute types §10.1 allows in this message
     * @param tolerated EAP-AKA attribute types that are not processed but must not stop
     *                  the server
     * @return null when the set is acceptable, the reason otherwise
     */
    private static String attributeProblem(EapAkaMessage message, int[] allowed, int[] tolerated) {
        int duplicate = EapAkaAttributes.firstDuplicate(message.attributes());
        if (duplicate >= 0) {
            return "duplicate attribute " + EapAkaAttributes.name(duplicate);
        }
        for (Attribute attribute : message.attributes()) {
            int type = attribute.type();
            if (contains(allowed, type) || contains(tolerated, type)) {
                continue;
            }
            if (!EapAkaAttributes.isEapAka(type)) {
                if (!EapAkaAttributes.isSkippable(type)) {
                    return "unrecognised non-skippable attribute " + EapAkaAttributes.name(type);
                }
                continue;
            }
            return EapAkaAttributes.name(type) + " is not allowed in "
                    + EapAkaMessage.subtypeName(message.subtype());
        }
        return null;
    }

    private static boolean contains(int[] types, int type) {
        for (int candidate : types) {
            if (candidate == type) {
                return true;
            }
        }
        return false;
    }

    private static int count(EapAkaMessage message, int type) {
        int n = 0;
        for (Attribute attribute : message.attributes()) {
            if (attribute.type() == type) {
                n++;
            }
        }
        return n;
    }

    /** The AUTS the peer sent (14 octets), or null when there was no synchronization failure. */
    public byte[] auts() {
        return auts == null ? null : auts.clone();
    }

    /**
     * The RAND of the current Challenge. In {@link State#RESYNC_SENT} it is the RAND of
     * the Challenge the peer refused, which the AuC needs next to {@link #auts()} to
     * resynchronise.
     */
    public byte[] challengeRand() {
        return rand == null ? null : rand.clone();
    }

    /**
     * Continue after a synchronization failure with the new vector the AuC returned.
     * Every element is replaced: the next Challenge carries the new RAND and AUTN, and
     * its MAC and the session keys come from the new CK and IK (RFC 4187 §3 Figure 4,
     * §7: the master key is derived from the CK and IK of the vector in use).
     *
     * <p>An unusable vector, or one that repeats the refused RAND, fails the session.</p>
     *
     * @throws IllegalStateException when no synchronization failure is outstanding
     */
    public void beginResync(byte[] freshCk, byte[] freshIk, byte[] freshRand,
                            byte[] freshAutn, byte[] freshXres) {
        if (state != State.RESYNC_SENT) {
            throw new IllegalStateException("no outstanding resync (state " + state + ")");
        }
        Objects.requireNonNull(freshCk, "freshCk");
        Objects.requireNonNull(freshIk, "freshIk");
        Objects.requireNonNull(freshRand, "freshRand");
        Objects.requireNonNull(freshAutn, "freshAutn");
        Objects.requireNonNull(freshXres, "freshXres");
        String problem = vectorProblem(freshCk, freshIk, freshRand, freshAutn, freshXres);
        if (problem == null && Arrays.equals(freshRand, rand)) {
            problem = "the vector after resynchronisation repeats the refused RAND";
        }
        if (problem != null) {
            // The peer's message was valid and is still unanswered; the exchange can only
            // end through a notification round (RFC 4187 §6.3.3).
            fail(FailureCause.VECTOR_UNUSABLE, FailureSignal.NOTIFICATION, problem);
            return;
        }
        loadVector(freshCk, freshIk, freshRand, freshAutn, freshXres);
        state = State.CHALLENGE_SENT;
    }

    /**
     * Build the EAP-Request/AKA-Notification that RFC 4187 §6.3.2 requires after an
     * error in a response. The code is "General failure" (16384): the Challenge round
     * did not succeed, so this is a notification before authentication, and such a
     * notification carries no AT_MAC (RFC 4187 §9.10, §10.19).
     *
     * <p>One notification round per exchange (RFC 4187 §6.1): a second call must repeat
     * the Identifier of the first and returns the same packet.</p>
     *
     * @throws IllegalStateException    when no notification is due
     * @throws IllegalArgumentException when the Identifier is the one of the previous
     *                                  request, or differs from an earlier call
     */
    public EapPacket buildNotification(int identifier) {
        if (identifier < 0 || identifier > 0xFF) {
            throw new IllegalArgumentException("Identifier must fit in one octet");
        }
        if (notificationIdentifier >= 0) {
            if (identifier != notificationIdentifier) {
                throw new IllegalArgumentException("only one notification round per exchange");
            }
        } else {
            if (failureSignal != FailureSignal.NOTIFICATION) {
                throw new IllegalStateException("no notification is due (signal " + failureSignal + ")");
            }
            if (identifier == lastRequestIdentifier) {
                // RFC 3748 §4.1: a new request changes the Identifier.
                throw new IllegalArgumentException(
                        "the notification must not reuse Identifier " + identifier + " of the previous request");
            }
            notificationIdentifier = identifier;
            lastRequestIdentifier = identifier;
        }
        return EapAkaMessage.of(EapPacket.Code.REQUEST, identifier,
                EapAkaMessage.SUBTYPE_NOTIFICATION,
                List.of(EapAkaAttributes.notification(EapAkaAttributes.NOTIFICATION_GENERAL_FAILURE)))
                .toPacket();
    }

    /**
     * Process the peer's EAP-Response/AKA-Notification (RFC 4187 §9.11). The result is
     * never a success: the notification implied failure, and after its acknowledgement
     * the server sends EAP-Failure (RFC 4187 §6.1, §6.3.3). A packet that is not that
     * acknowledgement ends the exchange without anything further being owed.
     *
     * @return {@link Result#FAILURE}, or {@link Result#DISCARDED} for a packet with
     *         another Identifier (RFC 3748 §4.1)
     * @throws IllegalStateException when no notification was sent
     */
    public Result acceptNotificationResponse(EapPacket packet) {
        Objects.requireNonNull(packet, "packet");
        if (notificationIdentifier < 0) {
            throw new IllegalStateException("no notification was sent");
        }
        if (failureSignal != FailureSignal.NOTIFICATION) {
            // The round is over; a second answer changes nothing.
            return Result.FAILURE;
        }
        if (packet.code() == EapPacket.Code.RESPONSE
                && packet.identifier() != notificationIdentifier) {
            return Result.DISCARDED;
        }
        boolean acknowledged = false;
        if (packet.code() == EapPacket.Code.RESPONSE && packet.type() == EapAkaMessage.METHOD_AKA) {
            try {
                EapAkaMessage message = EapAkaMessage.parse(packet);
                // RFC 4187 §9.11: no AT_MAC when the notification was sent before authentication.
                acknowledged = message.subtype() == EapAkaMessage.SUBTYPE_NOTIFICATION
                        && message.attribute(EapAkaAttributes.AT_MAC) == null;
            } catch (EapPacket.MalformedPacketException e) {
                acknowledged = false;
            }
        }
        if (acknowledged) {
            lastResponseIdentifier = packet.identifier();
            failureSignal = FailureSignal.EAP_FAILURE;
        } else {
            failureSignal = FailureSignal.NONE;
        }
        return Result.FAILURE;
    }

    /**
     * Build the EAP-Failure that ends a failed exchange. RFC 4187 §6.3.3 allows it in
     * three cases only — after a Client-Error, after an Authentication-Reject, after a
     * notification round whose code implied failure — and {@link #failureSignal()} is
     * {@link FailureSignal#EAP_FAILURE} in exactly those. Its Identifier is the one of
     * the response it answers (RFC 3748 §4.2).
     *
     * @throws IllegalStateException in every other situation
     */
    public EapPacket buildFailure() {
        if (failureSignal != FailureSignal.EAP_FAILURE || lastResponseIdentifier < 0) {
            throw new IllegalStateException("EAP-Failure is not due (signal " + failureSignal + ")");
        }
        return EapPacket.ofResult(EapPacket.Code.FAILURE, lastResponseIdentifier);
    }

    /**
     * Build the EAP-Success that follows a verified Challenge round (RFC 4187 §6.3.4).
     * Its Identifier is the one of the response it answers (RFC 3748 §4.2).
     *
     * @throws IllegalStateException when the peer is not authenticated
     */
    public EapPacket buildSuccess() {
        if (state != State.VERIFIED || lastResponseIdentifier < 0) {
            throw new IllegalStateException("EAP-Success needs a verified session (state " + state + ")");
        }
        return EapPacket.ofResult(EapPacket.Code.SUCCESS, lastResponseIdentifier);
    }

    /**
     * Hand over the derived session keys, transferring ownership to the caller.
     * Only legal in {@link State#VERIFIED}, and only once.
     */
    public DerivedKeys takeSessionKeys() {
        if (state != State.VERIFIED || sessionKeys == null) {
            throw new IllegalStateException("no verified session keys (state " + state + ")");
        }
        DerivedKeys out = sessionKeys;
        sessionKeys = null;
        return out;
    }

    /** Wipe every secret this machine holds. Idempotent; call on every exit path. */
    public void wipe() {
        wipeKeys();
        wipeVector();
        EapAkaKeys.wipe(identity);
        EapAkaKeys.wipe(auts);
        if (state != State.FAILED) {
            state = State.FAILED;
            if (failureCause == FailureCause.NONE) {
                failureCause = FailureCause.NO_OUTSTANDING_REQUEST;
            }
        }
    }

    /** Peer identity as a UTF-8 string. It names the subscriber: never log it. */
    public String identityAsString() {
        return new String(identity, StandardCharsets.UTF_8);
    }

    /**
     * The keys of the current vector (RFC 4187 §7), derived on first use: MK from the
     * identity, IK and CK; K_encr, K_aut, MSK and EMSK from the generator of Appendix A.
     */
    private DerivedKeys keys() {
        if (sessionKeys == null) {
            // SessionKeys exposes its arrays; DerivedKeys takes private copies and the
            // derivation result is destroyed at once.
            EapAkaKeys.SessionKeys k = EapAkaKeys.deriveSessionKeys(ck, ik, identity);
            try {
                sessionKeys = new DerivedKeys(k.kEncr().clone(), k.kAut().clone(), null,
                        k.msk().clone(), k.emsk().clone());
            } finally {
                k.wipe();
            }
        }
        return sessionKeys;
    }

    /** RFC 4187 §6.3.2: an error found in a response is answered with a failure notification. */
    private Result protocolError(String reason) {
        return fail(FailureCause.PROTOCOL_ERROR, FailureSignal.NOTIFICATION, reason);
    }

    private Result fail(FailureCause cause, FailureSignal signal, String reason) {
        failureReason = reason;
        failureCause = cause;
        failureSignal = signal;
        wipeKeys();
        wipeVector();
        state = State.FAILED;
        return Result.FAILURE;
    }

    private void wipeVector() {
        EapAkaKeys.wipe(ck);
        EapAkaKeys.wipe(ik);
        EapAkaKeys.wipe(rand);
        EapAkaKeys.wipe(autn);
        EapAkaKeys.wipe(xres);
    }

    private void wipeKeys() {
        if (sessionKeys != null) {
            sessionKeys.wipe();
            sessionKeys = null;
        }
    }

    @Override
    public String toString() {
        return "EapAkaServer[state=" + state + ", resync=" + resyncCount
                + (failureReason == null ? "" : ", cause=" + failureCause + ", reason=" + failureReason) + "]";
    }
}
