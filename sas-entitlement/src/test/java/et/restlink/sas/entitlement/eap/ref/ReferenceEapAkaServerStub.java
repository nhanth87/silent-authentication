/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap.ref;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

/**
 * A deliberately small EAP-AKA server, written from RFC 4187, whose only job is to let
 * {@link ReferenceEapAkaPeer} be exercised without the product code. It is not the product
 * server and must never be used as one: one subscriber, one conversation, no timers.
 *
 * <pre>
 *   start()                      -> EAP-Request/AKA-Identity   (or the challenge directly)
 *   handle(AKA-Identity)         -> EAP-Request/AKA-Challenge  (AT_RAND, AT_AUTN, [AT_CHECKCODE], AT_MAC)
 *   handle(AKA-Challenge)        -> EAP-Success                 if AT_MAC and AT_RES are right
 *   handle(AKA-Synchronization-Failure) -> a new challenge      after the AuC resynchronised
 *   handle(AKA-Authentication-Reject | AKA-Client-Error) -> EAP-Failure      (section 6.3.3)
 *   anything wrong               -> EAP-Request/AKA-Notification 16384, then EAP-Failure (6.3.2)
 * </pre>
 */
final class ReferenceEapAkaServerStub {

    /** Which identity request opens the conversation (RFC 4187 section 9.1), or none. */
    enum IdRequest { NONE, ANY, FULLAUTH, PERMANENT }

    enum Outcome { PENDING, SUCCESS, FAILURE }

    private enum State { NEW, WAIT_IDENTITY, WAIT_CHALLENGE, WAIT_NOTIFICATION_ACK, DONE }

    /** RFC 4187 section 10.19: "General failure", used before authentication (S = 0, P = 1). */
    private static final int NOTIFICATION_GENERAL_FAILURE = 16384;
    /** A forged AUTS must not keep the conversation going for ever. */
    private static final int MAX_RESYNCS = 2;

    private final AkaAuthCentre auc;
    private final IdRequest idRequest;
    private final Supplier<byte[]> rand;
    private final ByteArrayOutputStream identityTranscript = new ByteArrayOutputStream();

    private State state = State.NEW;
    private Outcome outcome = Outcome.PENDING;
    private boolean includeCheckcode;
    private String identity;
    private int identifier;
    private byte[] lastRequest;
    private AkaAuthCentre.Vector vector;
    private RefAkaKeys keys;
    private int resyncs;

    /**
     * @param auc       the subscriber's authentication centre
     * @param idRequest identity request to open with; {@code NONE} starts with the challenge
     * @param identity  the identity presumed when no AKA-Identity round is used (the one the
     *                  peer gave in EAP-Response/Identity)
     * @param rand      source of the 16-octet RAND of each challenge
     */
    ReferenceEapAkaServerStub(AkaAuthCentre auc, IdRequest idRequest, String identity, Supplier<byte[]> rand) {
        this.auc = auc;
        this.idRequest = idRequest;
        this.identity = identity;
        this.rand = rand;
    }

    /** Whether the challenge carries AT_CHECKCODE (RFC 4187 section 10.13). */
    void includeCheckcode(boolean on) {
        this.includeCheckcode = on;
    }

    Outcome outcome() {
        return outcome;
    }

    /** The identity the keys were derived for. */
    String identity() {
        return identity;
    }

    /** MSK once the peer is authenticated, else {@code null}. */
    byte[] msk() {
        return outcome == Outcome.SUCCESS ? keys.msk().clone() : null;
    }

    byte[] emsk() {
        return outcome == Outcome.SUCCESS ? keys.emsk().clone() : null;
    }

    /** K_aut of the current challenge (tests sign their own packets with it). */
    byte[] kAut() {
        return keys.kAut().clone();
    }

    int resyncs() {
        return resyncs;
    }

    /** The first request of the conversation. */
    byte[] start() {
        if (state != State.NEW) {
            throw new IllegalStateException("already started");
        }
        if (idRequest == IdRequest.NONE) {
            return challenge();
        }
        int attribute = switch (idRequest) {
            case ANY -> RefEapPacket.AT_ANY_ID_REQ;
            case FULLAUTH -> RefEapPacket.AT_FULLAUTH_ID_REQ;
            default -> RefEapPacket.AT_PERMANENT_ID_REQ;
        };
        state = State.WAIT_IDENTITY;
        return send(RefEapPacket.aka(RefEapPacket.CODE_REQUEST, ++identifier, RefEapPacket.SUBTYPE_IDENTITY,
                List.of(RefEapPacket.reservedOnly(attribute))).encode());
    }

    /**
     * Processes one response from the peer.
     *
     * @return the next request, EAP-Success, EAP-Failure, or {@code null} when the response
     *         does not belong to the outstanding request and is dropped
     */
    byte[] handle(byte[] eapResponse) {
        if (state == State.NEW || state == State.DONE) {
            return null;
        }
        RefEapPacket response;
        try {
            response = RefEapPacket.parse(eapResponse);
        } catch (RefEapFormatException e) {
            return e.answerable() ? failureNotification() : null;
        }
        if (response.code() != RefEapPacket.CODE_RESPONSE || response.identifier() != identifier) {
            return null; // RFC 3748 section 4.1: a Response must match the outstanding Request
        }
        if (state == State.WAIT_NOTIFICATION_ACK) {
            return finish(false); // section 6.1: after a failure notification the server sends EAP-Failure
        }
        if (response.type() != RefEapPacket.TYPE_AKA) {
            return failureNotification();
        }
        try {
            return switch (response.subtype()) {
                case RefEapPacket.SUBTYPE_IDENTITY -> onIdentity(response, eapResponse);
                case RefEapPacket.SUBTYPE_CHALLENGE -> onChallengeResponse(response, eapResponse);
                case RefEapPacket.SUBTYPE_SYNC_FAILURE -> onSyncFailure(response);
                // section 6.3.3 cases 1 and 2
                case RefEapPacket.SUBTYPE_AUTH_REJECT, RefEapPacket.SUBTYPE_CLIENT_ERROR -> finish(false);
                default -> failureNotification();
            };
        } catch (RefEapFormatException malformedAttribute) {
            return failureNotification();
        }
    }

    private byte[] onIdentity(RefEapPacket response, byte[] wire) throws RefEapFormatException {
        if (state != State.WAIT_IDENTITY || response.attributes().size() != 1
                || response.attributes().get(0).type() != RefEapPacket.AT_IDENTITY) {
            return failureNotification();
        }
        identity = new String(RefEapPacket.identityOf(response.attributes().get(0)), StandardCharsets.UTF_8);
        // Section 10.13: the request counts once its response has arrived.
        identityTranscript.writeBytes(lastRequest);
        identityTranscript.writeBytes(wire);
        return challenge();
    }

    private byte[] challenge() {
        vector = auc.next(rand.get());
        keys = RefAkaKeys.derive(identity.getBytes(StandardCharsets.UTF_8), vector.ik(), vector.ck());
        List<RefEapPacket.Attribute> attributes = new ArrayList<>();
        attributes.add(RefEapPacket.reservedPlus16(RefEapPacket.AT_RAND, vector.rand()));
        attributes.add(RefEapPacket.reservedPlus16(RefEapPacket.AT_AUTN, vector.autn()));
        if (includeCheckcode) {
            attributes.add(RefEapPacket.checkcode(checkcode()));
        }
        attributes.add(RefEapPacket.reservedPlus16(RefEapPacket.AT_MAC, new byte[16]));
        state = State.WAIT_CHALLENGE;
        return send(RefEapPacket.aka(RefEapPacket.CODE_REQUEST, ++identifier, RefEapPacket.SUBTYPE_CHALLENGE,
                attributes).encodeWithMac(keys.kAut()));
    }

    private byte[] onChallengeResponse(RefEapPacket response, byte[] wire) throws RefEapFormatException {
        if (state != State.WAIT_CHALLENGE) {
            return failureNotification();
        }
        // Section 10.15: AT_MAC before any other attribute.
        if (!RefEapPacket.macValid(keys.kAut(), wire)) {
            return failureNotification();
        }
        List<RefEapPacket.Attribute> res = response.all(RefEapPacket.AT_RES);
        if (res.size() != 1 || !MessageDigest.isEqual(vector.xres(), RefEapPacket.resOf(res.get(0)))) {
            return failureNotification();
        }
        List<RefEapPacket.Attribute> codes = response.all(RefEapPacket.AT_CHECKCODE);
        if (codes.size() > 1 || (codes.size() == 1
                && !MessageDigest.isEqual(checkcode(), RefEapPacket.checkcodeOf(codes.get(0))))) {
            return failureNotification();
        }
        return finish(true);
    }

    private byte[] onSyncFailure(RefEapPacket response) throws RefEapFormatException {
        // Section 9.6: AT_AUTS is mandatory, AT_MAC must not be used.
        if (state != State.WAIT_CHALLENGE || response.attributes().size() != 1
                || response.attributes().get(0).type() != RefEapPacket.AT_AUTS || resyncs >= MAX_RESYNCS) {
            return failureNotification();
        }
        byte[] auts = RefEapPacket.autsOf(response.attributes().get(0));
        if (auc.resynchronise(vector.rand(), auts) == AkaAuthCentre.Resync.REJECTED) {
            return failureNotification();
        }
        resyncs++;
        return challenge(); // section 6.3.1: the server proceeds with a new challenge
    }

    /** Section 6.3.2: an error in a response is reported with a notification that implies failure. */
    private byte[] failureNotification() {
        state = State.WAIT_NOTIFICATION_ACK;
        keys = null;
        // P = 1 (before authentication): no AT_MAC (section 9.10).
        return send(RefEapPacket.aka(RefEapPacket.CODE_REQUEST, ++identifier, RefEapPacket.SUBTYPE_NOTIFICATION,
                List.of(RefEapPacket.code16(RefEapPacket.AT_NOTIFICATION, NOTIFICATION_GENERAL_FAILURE)))
                .encode());
    }

    private byte[] finish(boolean success) {
        state = State.DONE;
        outcome = success ? Outcome.SUCCESS : Outcome.FAILURE;
        if (!success) {
            keys = null;
        }
        return RefEapPacket.result(success ? RefEapPacket.CODE_SUCCESS : RefEapPacket.CODE_FAILURE, identifier)
                .encode();
    }

    private byte[] send(byte[] request) {
        lastRequest = request;
        return request;
    }

    private byte[] checkcode() {
        if (identityTranscript.size() == 0) {
            return new byte[0];
        }
        try {
            return MessageDigest.getInstance("SHA-1").digest(identityTranscript.toByteArray());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 unavailable", e);
        }
    }
}
