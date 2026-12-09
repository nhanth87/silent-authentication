/*
 * HSS / 3GPP AAA simulator for the Silent Auth SAS lab (Restlink, Ethiopia).
 * Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.testapp;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Mutable per-subscriber state, keyed by IMSI or MSISDN in {@link HssSimulator}.
 *
 * <p>{@code authVectorsAvailable == 0} models an empty vector set: the SAS must
 * fail closed (S6a AIA-empty / SWx MAR-empty). {@code attached == false} models
 * a detached UE; {@code barred == true} models operator-determined barring.</p>
 *
 * <p>Each subscriber also has an authentication centre: K, OPc and a sequence number from
 * which SWx authentication vectors are computed with MILENAGE. The default key material is
 * public test data (3GPP TS 35.208 test set 1) and is still never logged or printed.</p>
 */
public final class SubscriberState {

    private final String imsi;
    private final String msisdn;
    private final AtomicLong lastEapAuthSuccess = new AtomicLong(0L);

    private volatile boolean attached = true;
    private volatile boolean barred = false;
    private volatile int authVectorsAvailable = 1;
    private volatile String subscribedRat = "EUTRAN";

    /** A subscriber with the documented lab K/OPc/AMF and a sequence number of 0. */
    public SubscriberState(String imsi, String msisdn) {
        this(imsi, msisdn, java.util.HexFormat.of().parseHex(LAB_K_HEX),
                java.util.HexFormat.of().parseHex(LAB_OPC_HEX),
                java.util.HexFormat.of().parseHex(LAB_AMF_HEX), 0L);
    }

    /** Lab subscriber key: K of 3GPP TS 35.208 clause 4.3.1 (test set 1). Public test data. */
    public static final String LAB_K_HEX = "465b5ce8b199b49faa5f0a2ee238a6bc";
    /** Lab OPc: OPc of 3GPP TS 35.208 clause 4.3.1 (test set 1), i.e. OP cdc202d5123e20f62b6d676ac72cb318. */
    public static final String LAB_OPC_HEX = "cd63cb71954a9f4e48a5994e37a02baf";
    /**
     * Lab AMF: only the separation bit (bit 0, the most significant) is set. 3GPP TS 33.102
     * Annex H reserves that bit for EPS use and RFC 9048 section 3.3 requires it to be 1 for
     * EAP-AKA'; EAP-AKA (RFC 4187) does not look at it.
     */
    public static final String LAB_AMF_HEX = "8000";

    /** Outcome of a re-synchronisation request (3GPP TS 33.102 clause 6.3.5). */
    public enum Resync {
        /** AUTS verified; the sequence number now equals the card's. */
        RESET,
        /** The sequence number was already ahead of the card; nothing changed. */
        IN_RANGE,
        /** AUTS malformed or its MAC-S wrong; nothing changed and no vector may be issued. */
        REJECTED
    }

    private final byte[] k;
    private final byte[] opc;
    private final byte[] amf;
    private final long initialSqn;
    /** The subscriber's authentication centre; replaced by {@link #resetDefaults()}. */
    private AkaAuthCentre auc;

    /** A subscriber with its own K, OPc, AMF and starting sequence number. */
    public SubscriberState(String imsi, String msisdn, byte[] k, byte[] opc, byte[] amf, long sqn) {
        this.imsi = imsi;
        this.msisdn = msisdn;
        this.k = k.clone();
        this.opc = opc.clone();
        this.amf = amf.clone();
        this.initialSqn = sqn;
        this.auc = new AkaAuthCentre(k, opc, sqn, amf);
    }

    /**
     * The quintuplets of one authentication answer, one per RAND, each as
     * {@code {RAND, XRES, CK, IK, AUTN}}: MILENAGE (3GPP TS 35.206) from this subscriber's
     * K/OPc and sequence number, {@code AUTN = (SQN xor AK) || AMF || MAC} (3GPP TS 33.102
     * clause 6.3.2). One answer is one batch: consecutive SEQ values under one index
     * (TS 33.102 Annex C.1.1.2, C.3.4).
     */
    public synchronized java.util.List<byte[][]> mintQuintuplets(java.util.List<byte[]> rands) {
        java.util.List<byte[][]> out = new java.util.ArrayList<>(rands.size());
        for (AkaAuthCentre.Vector v : auc.batch(rands)) {
            out.add(new byte[][] {v.rand(), v.xres(), v.ck(), v.ik(), v.autn()});
        }
        return out;
    }

    /** Re-synchronisation with the refused RAND and the card's AUTS (TS 33.102 clause 6.3.5). */
    public synchronized Resync resynchronise(byte[] rand, byte[] auts) {
        return Resync.valueOf(auc.resynchronise(rand, auts).name());
    }

    /** The last sequence number used (SQNhe). Not a secret. */
    public synchronized long sqn() {
        return auc.sqn();
    }

    public String imsi() {
        return imsi;
    }

    public String msisdn() {
        return msisdn;
    }

    public boolean attached() {
        return attached;
    }

    public void setAttached(boolean attached) {
        this.attached = attached;
    }

    public boolean barred() {
        return barred;
    }

    public void setBarred(boolean barred) {
        this.barred = barred;
    }

    public int authVectorsAvailable() {
        return authVectorsAvailable;
    }

    public void setAuthVectorsAvailable(int authVectorsAvailable) {
        this.authVectorsAvailable = Math.max(0, authVectorsAvailable);
    }

    public String subscribedRat() {
        return subscribedRat;
    }

    public void setSubscribedRat(String subscribedRat) {
        this.subscribedRat = subscribedRat == null || subscribedRat.isBlank()
                ? "EUTRAN" : subscribedRat.trim().toUpperCase();
    }

    public long lastEapAuthSuccess() {
        return lastEapAuthSuccess.get();
    }

    /** Stamp the EAP-AKA success time (called on a non-empty MAA mint). */
    public void markEapAuthSuccess(long epochMs) {
        lastEapAuthSuccess.set(epochMs);
    }

    /** Restore the default lab state: attached, not barred, one vector, initial sequence number. */
    public synchronized void resetDefaults() {
        auc = new AkaAuthCentre(k, opc, initialSqn, amf);
        attached = true;
        barred = false;
        authVectorsAvailable = 1;
        subscribedRat = "EUTRAN";
        lastEapAuthSuccess.set(0L);
    }
}
