/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap.ref;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * EAP-AKA key hierarchy on full authentication, RFC 4187 section 7:
 *
 * <pre>
 *   MK = SHA1(Identity | IK | CK)
 *   PRF(MK) -> K_encr (16 octets) | K_aut (16) | MSK (64) | EMSK (64)
 * </pre>
 *
 * <p>Identity is the peer identity string as sent, without a terminating NUL: the one of
 * the last AT_IDENTITY of the exchange, or that of EAP-Response/Identity when AT_IDENTITY
 * was not used.</p>
 */
record RefAkaKeys(byte[] kEncr, byte[] kAut, byte[] msk, byte[] emsk) {

    static RefAkaKeys derive(byte[] identity, byte[] ik, byte[] ck) {
        MessageDigest sha1;
        try {
            sha1 = MessageDigest.getInstance("SHA-1");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 unavailable", e);
        }
        sha1.update(identity);
        sha1.update(ik);
        sha1.update(ck);
        byte[] mk = sha1.digest();
        byte[] stream = RefFips186Prf.generate(mk, 16 + 16 + 64 + 64);
        return new RefAkaKeys(
                Arrays.copyOfRange(stream, 0, 16),
                Arrays.copyOfRange(stream, 16, 32),
                Arrays.copyOfRange(stream, 32, 96),
                Arrays.copyOfRange(stream, 96, 160));
    }
}
