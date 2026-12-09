/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * CAMARA Number Verification v2 device side. Java 8 / Android minSdk 24.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import java.io.IOException;
import java.util.Arrays;

/**
 * The SIM seam of {@link Ts43TokenSource}: the USIM's AKA function, one call per
 * EAP-AKA Challenge.
 *
 * <p>On a handset the implementation is {@link TelephonyIccAuthenticator}, which
 * asks the USIM through {@code TelephonyManager.getIccAuthentication()} (carrier
 * privilege required). In tests and in the lab an implementation with the
 * subscriber's K and OPc computes the same answers with MILENAGE.</p>
 *
 * <p>The USIM decides, from RAND and AUTN (3GPP TS 31.102 §7.1.2.1, the
 * AUTHENTICATE command in the 3G security context), one of three outcomes:</p>
 * <pre>
 *  AUTN accepted, sequence number fresh  ─► {@link AkaResult#success}   RES, CK, IK
 *  AUTN accepted, sequence number stale  ─► {@link AkaResult#synchronisationFailure} AUTS
 *  AUTN rejected (MAC wrong)             ─► {@link AkaResult#authenticationRejected}
 *  the card or the platform failed       ─► IOException
 * </pre>
 *
 * <p>Implementations never log RAND, AUTN, RES, CK, IK, AUTS or the IMSI.</p>
 */
public interface IccAuthenticator {

    /**
     * @return the IMSI of the SIM this authenticator talks to (decimal digits),
     *         or null when there is no SIM or it is not ready
     * @throws IOException when the platform refused to read it (no carrier privilege)
     */
    String subscriberId() throws IOException;

    /**
     * Runs the USIM's authentication function once.
     *
     * @param rand the 16-octet RAND of the Challenge
     * @param autn the 16-octet AUTN of the Challenge
     * @return the card's answer, never null
     * @throws IOException when the card could not be asked or its answer is malformed
     */
    AkaResult authenticate(byte[] rand, byte[] autn) throws IOException;

    /**
     * What the USIM answered. Holds key material: {@link #toString()} names the
     * outcome only, and {@link #wipe()} clears it once used.
     */
    final class AkaResult {

        /** The three outcomes of the USIM authentication function. */
        public enum Kind {
            /** RES, CK and IK. */
            SUCCESS,
            /** AUTS: the network's sequence number is out of range. */
            SYNCHRONISATION_FAILURE,
            /** The MAC in AUTN did not verify: the challenge is not from the home network. */
            AUTHENTICATION_REJECTED
        }

        /** TS 33.102: RES is 32 to 128 bits (RFC 4187 §10.8 restates the range). */
        static final int RES_MIN = 4;
        static final int RES_MAX = 16;
        /** CK and IK are 128 bits. */
        static final int KEY_LEN = 16;
        /** AUTS is 112 bits (RFC 4187 §10.9). */
        static final int AUTS_LEN = 14;

        private final Kind kind;
        private final byte[] res;
        private final byte[] ck;
        private final byte[] ik;
        private final byte[] auts;

        private AkaResult(Kind kind, byte[] res, byte[] ck, byte[] ik, byte[] auts) {
            this.kind = kind;
            this.res = res;
            this.ck = ck;
            this.ik = ik;
            this.auts = auts;
        }

        /**
         * @throws IllegalArgumentException when a length is outside TS 33.102 / RFC 4187
         */
        public static AkaResult success(byte[] res, byte[] ck, byte[] ik) {
            if (res == null || res.length < RES_MIN || res.length > RES_MAX) {
                throw new IllegalArgumentException("RES must be 4 to 16 octets");
            }
            if (ck == null || ck.length != KEY_LEN || ik == null || ik.length != KEY_LEN) {
                throw new IllegalArgumentException("CK and IK must be 16 octets");
            }
            return new AkaResult(Kind.SUCCESS, res.clone(), ck.clone(), ik.clone(), null);
        }

        /**
         * @throws IllegalArgumentException when AUTS is not 14 octets
         */
        public static AkaResult synchronisationFailure(byte[] auts) {
            if (auts == null || auts.length != AUTS_LEN) {
                throw new IllegalArgumentException("AUTS must be 14 octets");
            }
            return new AkaResult(Kind.SYNCHRONISATION_FAILURE, null, null, null, auts.clone());
        }

        public static AkaResult authenticationRejected() {
            return new AkaResult(Kind.AUTHENTICATION_REJECTED, null, null, null, null);
        }

        public Kind kind() {
            return kind;
        }

        /** RES; only for {@link Kind#SUCCESS}. */
        byte[] res() {
            return res;
        }

        /** CK; only for {@link Kind#SUCCESS}. */
        byte[] ck() {
            return ck;
        }

        /** IK; only for {@link Kind#SUCCESS}. */
        byte[] ik() {
            return ik;
        }

        /** AUTS; only for {@link Kind#SYNCHRONISATION_FAILURE}. */
        byte[] auts() {
            return auts;
        }

        /** Overwrites the key material held here. */
        public void wipe() {
            for (byte[] secret : new byte[][] {res, ck, ik, auts}) {
                if (secret != null) {
                    Arrays.fill(secret, (byte) 0);
                }
            }
        }

        @Override
        public String toString() {
            return "AkaResult[" + kind + "]";
        }
    }
}
