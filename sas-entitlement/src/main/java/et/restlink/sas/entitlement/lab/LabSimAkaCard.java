/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.lab;

import et.restlink.sas.entitlement.eap.EapAkaAttributes;
import et.restlink.sas.entitlement.eap.EapAkaAttributes.Attribute;
import et.restlink.sas.entitlement.eap.EapAkaKeys;
import et.restlink.sas.entitlement.eap.EapAkaMessage;
import et.restlink.sas.entitlement.eap.EapPacket;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

/**
 * The lab's SIM card and EAP-AKA peer, used by the lab scripts to drive an exchange
 * against {@code /ts43}.
 *
 * <p><strong>A USIM model.</strong> The card holds a subscriber key K, OPc and a sequence
 * number, and does what a USIM does with a challenge (3GPP TS 33.102 clause 6.3.3,
 * figure 9) using MILENAGE ({@link Milenage}):</p>
 * <ol>
 *   <li>AK = f5(RAND), SQN = (SQN xor AK) xor AK;</li>
 *   <li>XMAC = f1(SQN, RAND, AMF); if it differs from the MAC in AUTN the challenge does
 *       not come from the home network: {@link Answer#AUTHENTICATION_REJECT};</li>
 *   <li>the sequence number must be acceptable (Annex C.2.1) and fresh (Annex C.2.2),
 *       else {@link Answer#SYNCHRONIZATION_FAILURE} with
 *       AUTS = (SQNms xor f5*(RAND)) || f1*(SQNms, RAND, AMF = 0000);</li>
 *   <li>otherwise RES = f2(RAND), CK = f3(RAND), IK = f4(RAND).</li>
 * </ol>
 * <p>Sequence numbers follow profile 2 of Annex C.3.2: SQN = SEQ || IND with a 5-bit IND,
 * an array of 32 accepted SEQ values, a largest accepted jump of 2^28, no age limit.</p>
 *
 * <p><strong>An EAP-AKA peer.</strong> On top of the card, {@link #respond} is the peer of
 * RFC 4187 for one EAP-Request/AKA-Challenge: Authentication-Reject (§9.5) or
 * Synchronization-Failure (§9.6) when the card says so, Client-Error (§6.3.1, §9.9) when
 * the request is malformed or its AT_MAC does not verify under the K_aut derived from
 * this card's CK and IK, and AT_RES with AT_MAC (§9.4) only after both the card and the
 * MAC check passed. It never answers a challenge it could not authenticate.</p>
 *
 * <p><strong>Its limits.</strong> The default credentials are public test data (3GPP
 * TS 35.208 clause 4.3, test set 1 — the subscriber the two lab simulators provision),
 * so a success here proves the protocol, not a subscriber. The EAP codec and the key
 * derivation are the server's own classes; what holds them to RFC 4187 is the
 * independent reference peer of the {@code eap/ref} tests, not this class. And a
 * process that runs once per challenge ({@link LabSimCardMain}) starts from the sequence
 * number it is given: replay protection needs a card that lives across challenges.</p>
 *
 * <p>Lab-only. It must never ship in the device SDK, and it never logs or prints K, OPc,
 * CK, IK or a derived key.</p>
 */
public final class LabSimAkaCard {

    /** Lab subscriber key K: 3GPP TS 35.208 clause 4.3, test set 1. Public test data. */
    public static final String DEFAULT_K_HEX = "465b5ce8b199b49faa5f0a2ee238a6bc";
    /** OPc of the same test set. */
    public static final String DEFAULT_OPC_HEX = "cd63cb71954a9f4e48a5994e37a02baf";

    /** What the peer sent back for the last challenge. */
    public enum Answer {
        /** EAP-Response/AKA-Challenge with AT_RES and AT_MAC (RFC 4187 §9.4). */
        CHALLENGE_RESPONSE,
        /** EAP-Response/AKA-Synchronization-Failure with AT_AUTS (RFC 4187 §9.6). */
        SYNCHRONIZATION_FAILURE,
        /** EAP-Response/AKA-Authentication-Reject (RFC 4187 §9.5). */
        AUTHENTICATION_REJECT,
        /** EAP-Response/AKA-Client-Error, code 0 (RFC 4187 §6.3.1, §9.9). */
        CLIENT_ERROR
    }

    // TS 33.102 Annex C.3.2 (profile 2) and clause 6.3.7 (SQN is 48 bits).
    private static final int IND_BITS = 5;
    private static final int ARRAY_SIZE = 1 << IND_BITS;
    private static final long DELTA = 1L << 28;
    private static final long SQN_MAX = (1L << 48) - 1;
    private static final int SQN_LEN = 6;

    private static final byte[] NO_EXTRA_DATA = new byte[0];

    private final String imsi;
    /** The identity that enters the master key (RFC 4187 §7). */
    private final byte[] identity;
    private final Milenage milenage;
    /** SEQms(i): the SEQ last accepted for each index value (Annex C.2.2). */
    private final long[] seqMs = new long[ARRAY_SIZE];
    /** SQNms: the highest sequence number accepted (Annex C.2). */
    private long sqnMs;

    private Answer lastAnswer;

    /** A card with the lab credentials whose EAP identity is the bare IMSI. */
    public LabSimAkaCard(String imsi) {
        this(imsi, imsi);
    }

    /**
     * A new card (sequence number 0) with the lab credentials.
     *
     * @param imsi        the subscriber
     * @param eapIdentity the identity the peer presents to the server, used as-is in the
     *                    master key (RFC 4187 §7); it has to be the very string the
     *                    server uses, or neither side's AT_MAC verifies
     */
    public LabSimAkaCard(String imsi, String eapIdentity) {
        this(imsi, eapIdentity, HexFormat.of().parseHex(DEFAULT_K_HEX),
                HexFormat.of().parseHex(DEFAULT_OPC_HEX), 0L);
    }

    /**
     * @param k   subscriber key, 16 octets
     * @param opc OPc, 16 octets
     * @param sqn the card's sequence number SQNms: 0 for a new card (every array element
     *            zero, Annex C.2.2); a card in service starts with every element at the
     *            SEQ of this value, so nothing at or below it is accepted
     * @throws IllegalArgumentException when K or OPc is not 16 octets or SQN not 48 bits
     */
    public LabSimAkaCard(String imsi, String eapIdentity, byte[] k, byte[] opc, long sqn) {
        this.imsi = imsi.trim();
        this.identity = eapIdentity.trim().getBytes(StandardCharsets.UTF_8);
        this.milenage = new Milenage(k, opc);
        if (sqn < 0 || sqn > SQN_MAX) {
            throw new IllegalArgumentException("SQN must fit in 48 bits");
        }
        this.sqnMs = sqn;
        Arrays.fill(seqMs, sqn >>> IND_BITS);
    }

    public String imsi() {
        return imsi;
    }

    /** SQNms, the highest sequence number this card has accepted. Not a secret. */
    public synchronized long sqn() {
        return sqnMs;
    }

    /** What {@link #respond} sent back last, or null before the first challenge. */
    public synchronized Answer lastAnswer() {
        return lastAnswer;
    }

    /**
     * Answer one EAP-Request/AKA-Challenge as a peer does.
     *
     * @param challengeB64 base64 EAP-Request/AKA-Challenge
     * @return base64 of the EAP-Response the peer sends; {@link #lastAnswer()} says which
     * @throws IllegalStateException when the input is not an EAP-Request/AKA-Challenge at
     *                               all (undecodable, a Response, another method or
     *                               Subtype): the caller handed over something this
     *                               method is not for, and nothing is sent
     */
    public synchronized String respond(String challengeB64) {
        EapAkaMessage challenge = decodeChallenge(challengeB64);
        int identifier = challenge.identifier();

        // RFC 4187 §6.3.1: a mandatory attribute missing, a duplicate, an unrecognised
        // non-skippable attribute or a wrong attribute type is a Client-Error. Checked
        // before the card is asked, so a malformed request cannot move its sequence number.
        byte[] rand;
        byte[] autn;
        try {
            if (!attributesAcceptable(challenge)) {
                return clientError(identifier);
            }
            rand = EapAkaAttributes.randOf(challenge.attribute(EapAkaAttributes.AT_RAND));
            autn = EapAkaAttributes.autnOf(challenge.attribute(EapAkaAttributes.AT_AUTN));
            EapAkaAttributes.macOf(challenge.attribute(EapAkaAttributes.AT_MAC));
        } catch (IllegalArgumentException malformedAttribute) {
            return clientError(identifier);
        }

        // RFC 4187 §9.3: the peer runs AKA on AT_RAND and AT_AUTN first.
        byte[] ak = milenage.f5(rand);
        byte[] sqnOctets = new byte[SQN_LEN];
        for (int i = 0; i < SQN_LEN; i++) {
            sqnOctets[i] = (byte) (autn[i] ^ ak[i]);
        }
        byte[] amf = Arrays.copyOfRange(autn, 6, 8);
        byte[] mac = Arrays.copyOfRange(autn, 8, 16);
        if (!MessageDigest.isEqual(milenage.f1(rand, sqnOctets, amf), mac)) {
            // RFC 4187 §9.5: no attribute.
            return answer(Answer.AUTHENTICATION_REJECT, EapAkaMessage.of(EapPacket.Code.RESPONSE, identifier,
                    EapAkaMessage.SUBTYPE_AUTHENTICATION_REJECT, List.of()));
        }

        long sqn = 0;
        for (byte b : sqnOctets) {
            sqn = (sqn << 8) | (b & 0xff);
        }
        long seq = sqn >>> IND_BITS;
        int ind = (int) (sqn & (ARRAY_SIZE - 1));
        // Annex C.2.1: no jump of more than delta. Annex C.2.2 (a)/(b): fresh for its index.
        boolean acceptable = seq - (sqnMs >>> IND_BITS) <= DELTA && seq > seqMs[ind];
        if (!acceptable) {
            // RFC 4187 §9.6: AT_AUTS and no AT_MAC.
            return answer(Answer.SYNCHRONIZATION_FAILURE, EapAkaMessage.of(EapPacket.Code.RESPONSE, identifier,
                    EapAkaMessage.SUBTYPE_SYNCHRONIZATION_FAILURE,
                    List.of(EapAkaAttributes.auts(auts(rand)))));
        }
        seqMs[ind] = seq;
        if (sqn > sqnMs) {
            sqnMs = sqn;
        }

        byte[] ck = milenage.f3(rand);
        byte[] ik = milenage.f4(rand);
        // RFC 4187 §7: MK = SHA1(Identity|IK|CK), K_aut from it.
        EapAkaKeys.SessionKeys keys = EapAkaKeys.deriveSessionKeys(ck, ik, identity);
        EapAkaKeys.wipe(ck);
        EapAkaKeys.wipe(ik);
        try {
            // RFC 4187 §9.3, §10.15: the network is authenticated only when AT_MAC verifies;
            // §6.3.1: an invalid AT_MAC is a Client-Error. No AT_RES leaves the card before.
            if (!challenge.verifyMac(keys.kAut(), NO_EXTRA_DATA)) {
                return clientError(identifier);
            }
            // RFC 4187 §9.4: AT_RES and AT_MAC; §10.15: the MAC covers the whole packet,
            // with no message-specific data for this message.
            return answer(Answer.CHALLENGE_RESPONSE, EapAkaMessage.of(EapPacket.Code.RESPONSE, identifier,
                            EapAkaMessage.SUBTYPE_CHALLENGE,
                            List.of(EapAkaAttributes.mac(new byte[16]),
                                    EapAkaAttributes.res(milenage.f2(rand))))
                    .withMac(keys.kAut(), NO_EXTRA_DATA));
        } finally {
            keys.wipe();
        }
    }

    /** AUTS for the current SQNms and this RAND (TS 33.102 clause 6.3.3, figure 10). */
    private byte[] auts(byte[] rand) {
        byte[] sqnOctets = new byte[SQN_LEN];
        long v = sqnMs;
        for (int i = SQN_LEN - 1; i >= 0; i--) {
            sqnOctets[i] = (byte) v;
            v >>>= 8;
        }
        byte[] akStar = milenage.f5star(rand);
        // The AMF that enters MAC-S is all zeros (clause 6.3.3).
        byte[] macS = milenage.f1star(rand, sqnOctets, new byte[2]);
        byte[] auts = new byte[EapAkaAttributes.AUTS_LEN];
        for (int i = 0; i < SQN_LEN; i++) {
            auts[i] = (byte) (sqnOctets[i] ^ akStar[i]);
        }
        System.arraycopy(macS, 0, auts, SQN_LEN, macS.length);
        return auts;
    }

    /**
     * RFC 4187 §9.3 and §10.1: AT_RAND, AT_AUTN and AT_MAC exactly once. AT_IV,
     * AT_ENCR_DATA, AT_RESULT_IND and AT_CHECKCODE may be there: the first two would
     * only carry identities this peer does not use, the third is an offer it does not
     * take up (§6.2), and a checkcode has to be the empty one because no AKA-Identity
     * round took place (§10.13). Anything else that RFC 4187 defines does not belong in
     * a Challenge, and an unknown attribute is ignored only when it is skippable (§8.1).
     */
    private static boolean attributesAcceptable(EapAkaMessage challenge) {
        if (EapAkaAttributes.firstDuplicate(challenge.attributes()) >= 0) {
            return false;
        }
        for (Attribute attribute : challenge.attributes()) {
            int type = attribute.type();
            switch (type) {
                case EapAkaAttributes.AT_RAND, EapAkaAttributes.AT_AUTN, EapAkaAttributes.AT_MAC,
                        EapAkaAttributes.AT_IV, EapAkaAttributes.AT_ENCR_DATA,
                        EapAkaAttributes.AT_RESULT_IND -> {
                    // allowed
                }
                case EapAkaAttributes.AT_CHECKCODE -> {
                    if (EapAkaAttributes.checkcodeOf(attribute).length != 0) {
                        return false;
                    }
                }
                default -> {
                    if (EapAkaAttributes.isEapAka(type) || !EapAkaAttributes.isSkippable(type)) {
                        return false;
                    }
                }
            }
        }
        return challenge.attribute(EapAkaAttributes.AT_RAND) != null
                && challenge.attribute(EapAkaAttributes.AT_AUTN) != null
                && challenge.attribute(EapAkaAttributes.AT_MAC) != null;
    }

    /** RFC 4187 §9.9, §10.20: AT_CLIENT_ERROR_CODE 0, "unable to process packet". */
    private String clientError(int identifier) {
        return answer(Answer.CLIENT_ERROR, EapAkaMessage.of(EapPacket.Code.RESPONSE, identifier,
                EapAkaMessage.SUBTYPE_CLIENT_ERROR,
                List.of(EapAkaAttributes.clientErrorCode(EapAkaAttributes.CLIENT_ERROR_UNABLE_TO_PROCESS))));
    }

    private String answer(Answer kind, EapAkaMessage message) {
        lastAnswer = kind;
        return Base64.getEncoder().encodeToString(message.encode());
    }

    private static EapAkaMessage decodeChallenge(String challengeB64) {
        EapAkaMessage challenge;
        try {
            EapPacket packet = EapPacket.parse(Base64.getDecoder().decode(challengeB64.trim()), 0);
            if (packet.type() == EapAkaMessage.METHOD_AKA_PRIME) {
                // This card runs EAP-AKA (RFC 4187) only; say so instead of faking a KDF.
                throw new IllegalStateException("server asked for EAP-AKA', which this card does not run");
            }
            if (packet.code() != EapPacket.Code.REQUEST || packet.type() != EapAkaMessage.METHOD_AKA) {
                throw new IllegalStateException("not an EAP-Request/AKA-Challenge");
            }
            challenge = EapAkaMessage.parse(packet);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("challenge is not a decodable EAP-AKA packet: "
                    + e.getMessage(), e);
        }
        if (challenge.subtype() != EapAkaMessage.SUBTYPE_CHALLENGE) {
            throw new IllegalStateException("not an EAP-Request/AKA-Challenge");
        }
        return challenge;
    }
}
