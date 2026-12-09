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
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * An independent EAP-AKA peer ("reference SIM + peer"), written from RFC 4187 and RFC 3748
 * only. It is the oracle a server implementation is measured against, so it shares no code
 * with {@code et.restlink.sas.entitlement.eap} and works on octets:
 * {@link #respond(byte[])} takes one EAP packet from the server and returns the EAP
 * packet a conforming peer sends back, or {@code null} when the packet must be silently
 * discarded or needs no answer (EAP-Success, EAP-Failure).
 *
 * <p>Scope: full authentication with the permanent identity. No pseudonyms, no fast
 * re-authentication (an AKA-Reauthentication request is an unexpected Subtype for a peer
 * without re-authentication state), no protected result indications (AT_RESULT_IND is
 * never echoed, RFC 4187 section 6.2 makes that the peer's choice), and encrypted
 * attributes (AT_IV / AT_ENCR_DATA) are accepted but not opened: they only carry the next
 * pseudonym or re-authentication identity, which this peer does not use.</p>
 *
 * <p>Fail closed: the peer answers a challenge with AT_RES only after the card accepted
 * AUTN <em>and</em> AT_MAC verified under the derived K_aut.</p>
 */
final class ReferenceEapAkaPeer {

    /** What the conversation has come to. */
    enum Outcome {
        /** No final EAP-Success or EAP-Failure has been accepted yet. */
        PENDING,
        /** EAP-Success accepted after a completed challenge round (RFC 4187 section 6.3.4). */
        SUCCESS,
        /** EAP-Failure accepted in one of the three cases of RFC 4187 section 6.3.3. */
        FAILURE
    }

    /** RFC 4187 section 10.20: the general client error code, "unable to process packet". */
    private static final int CLIENT_ERROR_UNABLE_TO_PROCESS = 0;

    /** Attribute types RFC 4187 section 11 defines; anything else below 128 is "unrecognized". */
    private static final Set<Integer> KNOWN = Set.of(
            RefEapPacket.AT_RAND, RefEapPacket.AT_AUTN, RefEapPacket.AT_RES, RefEapPacket.AT_AUTS,
            RefEapPacket.AT_PADDING, RefEapPacket.AT_PERMANENT_ID_REQ, RefEapPacket.AT_MAC,
            RefEapPacket.AT_NOTIFICATION, RefEapPacket.AT_ANY_ID_REQ, RefEapPacket.AT_IDENTITY,
            RefEapPacket.AT_FULLAUTH_ID_REQ, RefEapPacket.AT_COUNTER, RefEapPacket.AT_COUNTER_TOO_SMALL,
            RefEapPacket.AT_NONCE_S, RefEapPacket.AT_CLIENT_ERROR_CODE, RefEapPacket.AT_IV,
            RefEapPacket.AT_ENCR_DATA, RefEapPacket.AT_NEXT_PSEUDONYM, RefEapPacket.AT_NEXT_REAUTH_ID,
            RefEapPacket.AT_CHECKCODE, RefEapPacket.AT_RESULT_IND);

    private final ReferenceUsim usim;
    private final byte[] identity;

    private Outcome outcome = Outcome.PENDING;
    /** Identity that keys the MK: last AT_IDENTITY sent, else EAP-Response/Identity (section 7). */
    private byte[] mkIdentity;
    private boolean identitySentInAttribute;
    private int identityRounds;
    private int lastIdRequestKind = -1;
    private final ByteArrayOutputStream identityTranscript = new ByteArrayOutputStream();

    private RefAkaKeys keys;
    private boolean challengeAnswered;
    private boolean notificationSeen;
    /** Set once the peer has sent or seen something after which only EAP-Failure may follow. */
    private boolean awaitingFailure;

    private byte[] lastRequest;
    private byte[] lastResponse;

    /**
     * @param k        subscriber key, 16 octets
     * @param opc      OPc, 16 octets
     * @param sqn      the card's sequence number SQNms (0 for a new card)
     * @param identity the permanent identity, e.g. "0" | IMSI "@" realm (RFC 4187 section 4.1.1.6)
     */
    ReferenceEapAkaPeer(byte[] k, byte[] opc, long sqn, String identity) {
        this.usim = new ReferenceUsim(k, opc, sqn);
        this.identity = identity.getBytes(StandardCharsets.UTF_8);
    }

    Outcome outcome() {
        return outcome;
    }

    /** MSK (64 octets) once the challenge round is complete, else {@code null}. */
    byte[] msk() {
        return challengeAnswered ? keys.msk().clone() : null;
    }

    /** EMSK (64 octets) once the challenge round is complete, else {@code null}. */
    byte[] emsk() {
        return challengeAnswered ? keys.emsk().clone() : null;
    }

    /**
     * Processes one packet from the server.
     *
     * @return the response to send, or {@code null} for "no response"
     */
    synchronized byte[] respond(byte[] eapRequest) {
        // RFC 3748 section 4.1: a duplicate Request gets the original Response, unprocessed.
        if (lastRequest != null && Arrays.equals(lastRequest, eapRequest)) {
            return lastResponse.clone();
        }
        RefEapPacket request;
        try {
            request = RefEapPacket.parse(eapRequest);
        } catch (RefEapFormatException e) {
            if (!e.answerable() || (eapRequest[0] & 0xff) != RefEapPacket.CODE_REQUEST) {
                return null; // not EAP, or not a Request: silently discarded
            }
            // RFC 4187 section 6.3.1: "the peer is not able to parse the EAP request"
            return remember(eapRequest, clientError(e.identifier()));
        }
        switch (request.code()) {
            case RefEapPacket.CODE_SUCCESS -> {
                // RFC 4187 section 6.3.4: only after a completed challenge round, and never
                // after a notification that implied failure.
                if (challengeAnswered && !awaitingFailure && outcome == Outcome.PENDING) {
                    outcome = Outcome.SUCCESS;
                }
                return null;
            }
            case RefEapPacket.CODE_FAILURE -> {
                // RFC 4187 section 6.3.3: accepted after Client-Error, Authentication-Reject
                // or a failure notification; discarded otherwise.
                if (awaitingFailure && outcome == Outcome.PENDING) {
                    outcome = Outcome.FAILURE;
                }
                return null;
            }
            case RefEapPacket.CODE_REQUEST -> {
                if (outcome != Outcome.PENDING) {
                    return null; // the conversation is over
                }
                byte[] response = answer(request, eapRequest);
                return response == null ? null : remember(eapRequest, response);
            }
            default -> {
                return null; // a peer never answers a Response
            }
        }
    }

    private byte[] remember(byte[] request, byte[] response) {
        lastRequest = request.clone();
        lastResponse = response.clone();
        return response;
    }

    private byte[] answer(RefEapPacket request, byte[] wire) {
        int id = request.identifier();
        switch (request.type()) {
            case RefEapPacket.TYPE_IDENTITY -> {
                // RFC 3748 section 5.1. If no AT_IDENTITY follows, this identity keys the MK.
                if (!identitySentInAttribute) {
                    mkIdentity = identity;
                }
                return RefEapPacket.plain(RefEapPacket.CODE_RESPONSE, id, RefEapPacket.TYPE_IDENTITY, identity)
                        .encode();
            }
            case RefEapPacket.TYPE_NOTIFICATION -> {
                // RFC 3748 section 5.2: acknowledged, never Nak'ed.
                return RefEapPacket.plain(RefEapPacket.CODE_RESPONSE, id, RefEapPacket.TYPE_NOTIFICATION,
                        new byte[0]).encode();
            }
            case RefEapPacket.TYPE_AKA -> {
                if (awaitingFailure) {
                    return clientError(id);
                }
                try {
                    return switch (request.subtype()) {
                        case RefEapPacket.SUBTYPE_IDENTITY -> onIdentity(request, wire);
                        case RefEapPacket.SUBTYPE_CHALLENGE -> onChallenge(request, wire);
                        case RefEapPacket.SUBTYPE_NOTIFICATION -> onNotification(request, wire);
                        // RFC 4187 section 6.3.1: unrecognized or unexpected Subtype
                        default -> clientError(id);
                    };
                } catch (RefEapFormatException malformedAttribute) {
                    return clientError(id);
                }
            }
            default -> {
                // RFC 3748 section 5.3.1: another method is refused with a Nak naming EAP-AKA.
                return RefEapPacket.plain(RefEapPacket.CODE_RESPONSE, id, RefEapPacket.TYPE_NAK,
                        new byte[] {RefEapPacket.TYPE_AKA}).encode();
            }
        }
    }

    // ---- EAP-Request/AKA-Identity (RFC 4187 sections 4.1.5, 9.1, 9.2) -------------------------

    private byte[] onIdentity(RefEapPacket request, byte[] wire) throws RefEapFormatException {
        int id = request.identifier();
        if (challengeAnswered || identityRounds >= 3) {
            return clientError(id); // at most three rounds, and none after the challenge
        }
        int kind = -1;
        for (RefEapPacket.Attribute a : request.attributes()) {
            int t = a.type();
            if (t == RefEapPacket.AT_PERMANENT_ID_REQ || t == RefEapPacket.AT_ANY_ID_REQ
                    || t == RefEapPacket.AT_FULLAUTH_ID_REQ) {
                if (kind != -1) {
                    return clientError(id); // mutually exclusive (section 9.1)
                }
                kind = t;
            } else if (!a.skippable() || KNOWN.contains(t)) {
                // unrecognized non-skippable, or one that does not belong here (AT_MAC, AT_IV,
                // AT_ENCR_DATA must not be used in this message)
                return clientError(id);
            }
        }
        if (kind == -1) {
            return clientError(id); // mandatory attribute missing
        }
        // Sequencing rules: AT_ANY_ID_REQ only first; nothing after AT_PERMANENT_ID_REQ;
        // after AT_FULLAUTH_ID_REQ only AT_PERMANENT_ID_REQ.
        boolean first = identityRounds == 0;
        boolean legal = switch (kind) {
            case RefEapPacket.AT_ANY_ID_REQ -> first;
            case RefEapPacket.AT_FULLAUTH_ID_REQ -> first || lastIdRequestKind == RefEapPacket.AT_ANY_ID_REQ;
            default -> first || lastIdRequestKind != RefEapPacket.AT_PERMANENT_ID_REQ;
        };
        if (!legal) {
            return clientError(id);
        }
        identityRounds++;
        lastIdRequestKind = kind;
        // No pseudonym and no re-authentication identity: every kind is answered with the
        // permanent identity, undecorated (section 10.5).
        byte[] response = RefEapPacket.aka(RefEapPacket.CODE_RESPONSE, id, RefEapPacket.SUBTYPE_IDENTITY,
                List.of(RefEapPacket.identity(identity))).encode();
        mkIdentity = identity;
        identitySentInAttribute = true;
        // Section 10.13: the checkcode covers the identity packets as transmitted, in order.
        identityTranscript.writeBytes(Arrays.copyOf(wire, lengthOf(wire)));
        identityTranscript.writeBytes(response);
        return response;
    }

    // ---- EAP-Request/AKA-Challenge (RFC 4187 sections 9.3, 9.4, 6.3.1) ------------------------

    private byte[] onChallenge(RefEapPacket request, byte[] wire) throws RefEapFormatException {
        int id = request.identifier();
        if (challengeAnswered) {
            return clientError(id); // the challenge round is complete; another one is unexpected
        }
        Set<Integer> seen = new HashSet<>();
        for (RefEapPacket.Attribute a : request.attributes()) {
            int t = a.type();
            boolean allowed = switch (t) {
                case RefEapPacket.AT_RAND, RefEapPacket.AT_AUTN, RefEapPacket.AT_MAC, RefEapPacket.AT_IV,
                        RefEapPacket.AT_ENCR_DATA, RefEapPacket.AT_CHECKCODE, RefEapPacket.AT_RESULT_IND -> true;
                default -> false;
            };
            if (allowed) {
                if (!seen.add(t)) {
                    return clientError(id); // duplicate attribute
                }
            } else if (!a.skippable() || KNOWN.contains(t)) {
                return clientError(id); // unrecognized non-skippable, or wrong attribute type
            }
            // an unrecognized skippable attribute is ignored (section 8.1)
        }
        if (!seen.contains(RefEapPacket.AT_RAND) || !seen.contains(RefEapPacket.AT_AUTN)
                || !seen.contains(RefEapPacket.AT_MAC)
                || seen.contains(RefEapPacket.AT_IV) != seen.contains(RefEapPacket.AT_ENCR_DATA)) {
            return clientError(id); // mandatory attribute missing; AT_IV and AT_ENCR_DATA go together
        }
        byte[] rand = RefEapPacket.sixteenOf(request.all(RefEapPacket.AT_RAND).get(0));
        byte[] autn = RefEapPacket.sixteenOf(request.all(RefEapPacket.AT_AUTN).get(0));

        // Section 9.3: AT_RAND and AT_AUTN first; keys and AT_MAC only if the card accepts them.
        ReferenceUsim.Result result = usim.authenticate(rand, autn);
        if (result instanceof ReferenceUsim.MacFailure) {
            awaitingFailure = true;
            // Section 9.5: no attributes.
            return RefEapPacket.aka(RefEapPacket.CODE_RESPONSE, id, RefEapPacket.SUBTYPE_AUTH_REJECT, List.of())
                    .encode();
        }
        if (result instanceof ReferenceUsim.SyncFailure sync) {
            // Section 9.6: AT_AUTS, and no AT_MAC. The server answers with a new challenge.
            return RefEapPacket.aka(RefEapPacket.CODE_RESPONSE, id, RefEapPacket.SUBTYPE_SYNC_FAILURE,
                    List.of(RefEapPacket.auts(sync.auts()))).encode();
        }
        ReferenceUsim.Accepted accepted = (ReferenceUsim.Accepted) result;
        RefAkaKeys derived = RefAkaKeys.derive(mkIdentity != null ? mkIdentity : identity,
                accepted.ik(), accepted.ck());
        if (!RefEapPacket.macValid(derived.kAut(), wire)) {
            return clientError(id); // invalid AT_MAC
        }
        List<RefEapPacket.Attribute> out = new ArrayList<>();
        out.add(RefEapPacket.res(accepted.res()));
        if (seen.contains(RefEapPacket.AT_CHECKCODE)) {
            byte[] expected = checkcode();
            byte[] received = RefEapPacket.checkcodeOf(request.all(RefEapPacket.AT_CHECKCODE).get(0));
            if (!MessageDigest.isEqual(expected, received)) {
                return clientError(id); // invalid AT_CHECKCODE
            }
            out.add(RefEapPacket.checkcode(expected));
        }
        out.add(RefEapPacket.reservedPlus16(RefEapPacket.AT_MAC, new byte[16]));
        keys = derived;
        challengeAnswered = true;
        return RefEapPacket.aka(RefEapPacket.CODE_RESPONSE, id, RefEapPacket.SUBTYPE_CHALLENGE, out)
                .encodeWithMac(derived.kAut());
    }

    /** Section 10.13: SHA-1 over the identity round trips, or empty when there were none. */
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

    // ---- EAP-Request/AKA-Notification (RFC 4187 sections 6.1, 9.10, 9.11) ----------------------

    private byte[] onNotification(RefEapPacket request, byte[] wire) throws RefEapFormatException {
        int id = request.identifier();
        if (notificationSeen) {
            return clientError(id); // at most one notification round per exchange
        }
        List<RefEapPacket.Attribute> codes = request.all(RefEapPacket.AT_NOTIFICATION);
        List<RefEapPacket.Attribute> macs = request.all(RefEapPacket.AT_MAC);
        for (RefEapPacket.Attribute a : request.attributes()) {
            int t = a.type();
            boolean expected = t == RefEapPacket.AT_NOTIFICATION || t == RefEapPacket.AT_MAC
                    || t == RefEapPacket.AT_IV || t == RefEapPacket.AT_ENCR_DATA;
            if (!expected && (!a.skippable() || KNOWN.contains(t))) {
                return clientError(id);
            }
        }
        if (codes.size() != 1 || macs.size() > 1) {
            return clientError(id);
        }
        int code = RefEapPacket.code16Of(codes.get(0));
        boolean success = (code & 0x8000) != 0;   // S bit
        boolean beforeAuth = (code & 0x4000) != 0; // P bit
        boolean withMac;
        if (beforeAuth) {
            // P = 1: only for failures, and without AT_MAC (sections 6.1, 9.10). The phase is
            // "before authentication" (section 10.19, code 16384) and lasts until the server
            // has accepted the peer's AKA-Challenge response: section 6.3.2 obliges the
            // server to report an invalid AT_MAC in that response with a failure
            // notification, and code 0 is reserved for after a SUCCESSFUL challenge round
            // (section 6.1), so 16384 is the only code left for it. A peer that has sent its
            // response must therefore still accept it; refusing would leave that MUST without
            // a legal code. Once EAP-Success was accepted nothing is answered any more.
            if (success || !macs.isEmpty()) {
                return clientError(id);
            }
            withMac = false;
        } else {
            // P = 0: only after a successful challenge round, and AT_MAC must be there and valid.
            if (!challengeAnswered || macs.size() != 1 || !RefEapPacket.macValid(keys.kAut(), wire)) {
                return clientError(id);
            }
            withMac = true;
        }
        notificationSeen = true;
        if (!success) {
            awaitingFailure = true; // a failure notification: EAP-Success is no longer acceptable
        }
        if (!withMac) {
            return RefEapPacket.aka(RefEapPacket.CODE_RESPONSE, id, RefEapPacket.SUBTYPE_NOTIFICATION, List.of())
                    .encode();
        }
        return RefEapPacket.aka(RefEapPacket.CODE_RESPONSE, id, RefEapPacket.SUBTYPE_NOTIFICATION,
                List.of(RefEapPacket.reservedPlus16(RefEapPacket.AT_MAC, new byte[16])))
                .encodeWithMac(keys.kAut());
    }

    // ---- EAP-Response/AKA-Client-Error (RFC 4187 sections 6.3.1, 9.9) ---------------------------

    private byte[] clientError(int identifier) {
        awaitingFailure = true;
        return RefEapPacket.aka(RefEapPacket.CODE_RESPONSE, identifier, RefEapPacket.SUBTYPE_CLIENT_ERROR,
                List.of(RefEapPacket.code16(RefEapPacket.AT_CLIENT_ERROR_CODE, CLIENT_ERROR_UNABLE_TO_PROCESS)))
                .encode();
    }

    private static int lengthOf(byte[] wire) {
        return ((wire[2] & 0xff) << 8) | (wire[3] & 0xff);
    }
}
