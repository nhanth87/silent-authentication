/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.hlrsim;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Subscriber data for the lab HLR, plus the AKA vector material it hands out.
 *
 * <p>An <b>IMSI ↔ MSISDN table</b> (so MAP {@code SendIMSI} and the entitlement binding
 * path have something to answer with) and, per subscriber, an <b>authentication centre</b>
 * that issues UMTS quintuplets for {@code SendAuthenticationInfo}.</p>
 *
 * <p><strong>Vectors are real by default.</strong> In {@link VectorMode#MILENAGE} every
 * subscriber has a K, an OPc and a sequence number, and a quintuplet is computed with
 * MILENAGE (3GPP TS 35.206) exactly as an AuC does (3GPP TS 33.102 clause 6.3.2):
 * {@code XRES = f2}, {@code CK = f3}, {@code IK = f4} and
 * {@code AUTN = (SQN xor AK) || AMF || MAC}. A USIM holding the same K/OPc accepts that
 * AUTN, and a made-up AUTN is rejected by it — which is the point. Re-synchronisation
 * (clause 6.3.5) is supported: a verified AUTS moves the counter to the card's value.</p>
 *
 * <p>The lab key material is public on purpose: the default subscriber uses K and OPc of
 * test set 1 of 3GPP TS 35.208 (clause 4.3.1). It is lab data and is still never logged.</p>
 *
 * <p>{@link VectorMode#LAB_SHA256} is the former key-less fiction, kept only so the lab
 * card of {@code sas-entitlement} (which re-derives RES/CK/IK with the same rule and holds
 * no key) keeps working until it is replaced: the "quintuplet" is
 * {@code SHA-256("TS43-LAB-QUINTUPLET"|imsi|"|"|label|RAND)} cut to length, its AUTN
 * verifies on no SIM, and there is no sequence number to resynchronise.</p>
 */
public final class SimState {

    /** How quintuplets are produced. */
    public enum VectorMode {
        /** MILENAGE from K/OPc/SQN with a real AUTN (default). */
        MILENAGE,
        /** The former deterministic SHA-256 derivation without a key; lab card compatibility only. */
        LAB_SHA256;

        /** Parses the option value: {@code milenage} or {@code lab-sha256}. */
        public static VectorMode parse(String value) {
            String v = value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
            return switch (v) {
                case "milenage" -> MILENAGE;
                case "lab-sha256" -> LAB_SHA256;
                default -> throw new IllegalArgumentException(
                        "vector mode must be milenage or lab-sha256");
            };
        }
    }

    /** The demo subscriber seeded so the lab works out of the box. */
    public static final String DEFAULT_IMSI = "655010000000001";
    public static final String DEFAULT_MSISDN = "+251911111111";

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

    private final VectorMode mode;
    private final byte[] defaultK;
    private final byte[] defaultOpc;
    private final byte[] amf;
    private final long defaultSqn;

    private final Map<String, Subscriber> byImsi = new LinkedHashMap<>();
    private final Map<String, String> msisdnToImsi = new LinkedHashMap<>();
    private final Map<String, AkaAuthCentre> aucByImsi = new LinkedHashMap<>();
    /** The handset each number is in, as the VLR would report it (IMEI or IMEISV digits). */
    private final Map<String, String> imeiByMsisdn = new LinkedHashMap<>();
    private final Map<String, Integer> cellByMsisdn = new LinkedHashMap<>();
    /** The serving cell id until a test moves the subscriber (LAC 100, PLMN 636-01). */
    public static final int DEFAULT_CELL_ID = 1001;
    /** Active forwarding services per number, by SS-Code (TS 29.002 MAP-SS-Code). */
    private final Map<String, java.util.Set<Integer>> forwardingByMsisdn = new LinkedHashMap<>();

    /** The default handset of a lab subscriber: an IMEI with a valid Luhn digit (TS 23.003 clause 6.2.1). */
    public static final String DEFAULT_IMEI = "356938035643809";
    private int issued;

    public SimState() {
        this(VectorMode.MILENAGE);
    }

    public SimState(VectorMode mode) {
        this(mode, HexFormat.of().parseHex(LAB_K_HEX), HexFormat.of().parseHex(LAB_OPC_HEX),
                HexFormat.of().parseHex(LAB_AMF_HEX), 0L);
    }

    /**
     * @param mode how quintuplets are produced
     * @param k    K of the default subscriber and of subscribers added without a key, 16 octets
     * @param opc  OPc for the same subscribers, 16 octets
     * @param amf  AMF put into every AUTN, 2 octets
     * @param sqn  starting sequence number SQNhe of those subscribers
     */
    public SimState(VectorMode mode, byte[] k, byte[] opc, byte[] amf, long sqn) {
        this.mode = mode;
        this.defaultK = k.clone();
        this.defaultOpc = opc.clone();
        this.amf = amf.clone();
        this.defaultSqn = sqn;
        new AkaAuthCentre(k, opc, sqn, amf); // refuse unusable credentials at start-up, not at the first SAI
        add(DEFAULT_IMSI, DEFAULT_MSISDN);
    }

    public VectorMode vectorMode() {
        return mode;
    }

    /** OPc = OP xor E[OP]K (3GPP TS 35.206 clause 4.1), for operators that configure OP. */
    public static byte[] opcFromOp(byte[] k, byte[] op) {
        return Milenage.opc(k, op);
    }

    /**
     * One simulated subscriber. Key material is deliberately not part of this record: it
     * is printed by the control UI.
     *
     * @param imsi    SIM identity, digits only
     * @param msisdn  the E.164 number bound to it
     * @param attached whether the HLR considers it reachable
     * @param vectors how many quintuplets it is still willing to serve
     */
    public record Subscriber(String imsi, String msisdn, boolean attached, int vectors) {

        public boolean umtsCapable() {
            return true;
        }
    }

    /** Adds a subscriber with the simulator's default lab K/OPc and starting SQN. */
    public synchronized Subscriber add(String imsi, String msisdn) {
        return add(imsi, msisdn, defaultK, defaultOpc, defaultSqn);
    }

    /** Adds a subscriber with its own K, OPc and starting sequence number. */
    public synchronized Subscriber add(String imsi, String msisdn, byte[] k, byte[] opc, long sqn) {
        String key = normalise(imsi);
        AkaAuthCentre auc = new AkaAuthCentre(k, opc, sqn, amf);
        // Indexed by digits only: MAP carries the number as a national significant
        // number (no '+'), while the control UI and the demo use E.164 with one.
        msisdnToImsi.put(digits(msisdn), key);
        aucByImsi.put(key, auc);
        return byImsi.put(key, new Subscriber(key, msisdn.trim(), true, 1));
    }

    public synchronized Optional<Subscriber> byImsi(String imsi) {
        return Optional.ofNullable(byImsi.get(normalise(imsi)));
    }

    /** The number → IMSI direction, i.e. what MAP {@code SendIMSI} answers. */
    public synchronized Optional<Subscriber> byMsisdn(String msisdn) {
        if (msisdn == null) {
            return Optional.empty();
        }
        String key = msisdnToImsi.get(msisdn.trim());
        return key == null ? Optional.empty() : Optional.ofNullable(byImsi.get(key));
    }

    /** The handset the number is in now; the default lab IMEI until a test changes it. */
    public synchronized String imei(String msisdn) {
        return imeiByMsisdn.getOrDefault(digits(msisdn), DEFAULT_IMEI);
    }

    /** A device swap (or, with the same first 14 digits, only a new software version). */
    public synchronized void setImei(String msisdn, String imei) {
        if (imei == null || !imei.matches("[0-9]{15,16}")) {
            throw new IllegalArgumentException("imei must be 15 (IMEI) or 16 (IMEISV) digits");
        }
        imeiByMsisdn.put(digits(msisdn), imei);
    }

    /** The cell the number is served by now. */
    public synchronized int cellId(String msisdn) {
        return cellByMsisdn.getOrDefault(digits(msisdn), DEFAULT_CELL_ID);
    }

    /** Moves the subscriber to another cell (the ATI answer reports it as the CGI). */
    public synchronized void setCellId(String msisdn, int cellId) {
        if (cellId < 0 || cellId > 0xFFFF) {
            throw new IllegalArgumentException("cell must be 0..65535");
        }
        cellByMsisdn.put(digits(msisdn), cellId);
    }

    /** Whether the forwarding service {@code ssCode} is active for the number. */
    public synchronized boolean forwardingActive(String msisdn, int ssCode) {
        return forwardingByMsisdn.getOrDefault(digits(msisdn), java.util.Set.of()).contains(ssCode);
    }

    public synchronized void setForwarding(String msisdn, int ssCode, boolean active) {
        java.util.Set<Integer> set = new java.util.TreeSet<>(
                forwardingByMsisdn.getOrDefault(digits(msisdn), java.util.Set.of()));
        if (active) {
            set.add(ssCode);
        } else {
            set.remove(ssCode);
        }
        forwardingByMsisdn.put(digits(msisdn), java.util.Set.copyOf(set));
    }

    /**
     * A SIM swap: the number moves to a new SIM with a new IMSI (default lab K/OPc). The old
     * SIM stays known by its IMSI but no longer answers SendIMSI for the number.
     */
    public synchronized Subscriber swapSim(String msisdn, String newImsi) {
        if (newImsi == null || !newImsi.matches("[0-9]{6,15}")) {
            throw new IllegalArgumentException("imsi must be 6 to 15 digits");
        }
        Subscriber old = byMsisdn(digits(msisdn)).orElseThrow(
                () -> new IllegalArgumentException("unknown msisdn"));
        Subscriber fresh = add(newImsi, old.msisdn());
        return fresh == null ? byImsi(newImsi).orElseThrow() : fresh;
    }

    public synchronized List<Subscriber> all() {
        return List.copyOf(byImsi.values());
    }

    /** Legacy single-subscriber controls, kept so the existing control UI still works. */
    public boolean attached() {
        return all().stream().findFirst().map(Subscriber::attached).orElse(false);
    }

    public void setAttached(boolean attached) {
        setAttachedForAll(attached);
    }

    public synchronized void setAttachedForAll(boolean attached) {
        List<String> keys = List.copyOf(byImsi.keySet());
        for (String key : keys) {
            Subscriber s = byImsi.get(key);
            byImsi.put(key, new Subscriber(s.imsi(), s.msisdn(), attached, s.vectors()));
        }
    }

    public int vectors() {
        return all().stream().findFirst().map(Subscriber::vectors).orElse(0);
    }

    public void setVectors(int vectors) {
        setVectorsForAll(vectors);
    }

    public synchronized void setVectorsForAll(int vectors) {
        int clamped = Math.max(0, vectors);
        List<String> keys = List.copyOf(byImsi.keySet());
        for (String key : keys) {
            Subscriber s = byImsi.get(key);
            byImsi.put(key, new Subscriber(s.imsi(), s.msisdn(), s.attached(), clamped));
        }
    }

    /** Reset every scenario back to the demo defaults, sequence numbers included. */
    public synchronized void reset() {
        byImsi.clear();
        msisdnToImsi.clear();
        aucByImsi.clear();
        imeiByMsisdn.clear();
        forwardingByMsisdn.clear();
        issued = 0;
        add(DEFAULT_IMSI, DEFAULT_MSISDN);
    }

    /**
     * One UMTS quintuplet for a subscriber, as {@code {RAND, XRES, CK, IK, AUTN}}.
     *
     * @see #mintQuintuplets(Subscriber, List)
     */
    public synchronized byte[][] mintQuintuplet(Subscriber subscriber, byte[] rand) {
        return mintQuintuplets(subscriber, List.of(rand)).get(0);
    }

    /**
     * The quintuplets of one {@code SendAuthenticationInfo} answer, one per RAND, each as
     * {@code {RAND, XRES, CK, IK, AUTN}}. In MILENAGE mode they form one batch: consecutive
     * SEQ values under one index (3GPP TS 33.102 Annex C.1.1.2, C.3.4).
     *
     * @throws IllegalArgumentException if the subscriber is not provisioned here
     */
    public synchronized List<byte[][]> mintQuintuplets(Subscriber subscriber, List<byte[]> rands) {
        List<byte[][]> out = new ArrayList<>(rands.size());
        if (mode == VectorMode.LAB_SHA256) {
            for (byte[] rand : rands) {
                out.add(labQuintuplet(subscriber.imsi(), rand));
            }
        } else {
            for (AkaAuthCentre.Vector v : auc(subscriber).batch(rands)) {
                out.add(new byte[][] {v.rand(), v.xres(), v.ck(), v.ik(), v.autn()});
            }
        }
        issued += out.size();
        return out;
    }

    /**
     * Re-synchronisation requested with RAND and AUTS (3GPP TS 33.102 clause 6.3.5).
     *
     * @return {@code RESET} when AUTS verified and the counter moved to the card's value,
     *         {@code IN_RANGE} when the counter was already ahead of the card, and
     *         {@code REJECTED} — no vector may be issued — for anything else, including the
     *         key-less legacy mode, which has no sequence number
     */
    synchronized AkaAuthCentre.Resync resynchronise(Subscriber subscriber, byte[] rand, byte[] auts) {
        if (mode != VectorMode.MILENAGE) {
            return AkaAuthCentre.Resync.REJECTED;
        }
        return auc(subscriber).resynchronise(rand, auts);
    }

    /** The last sequence number used for a subscriber (SQNhe), or -1 if unknown. Not a secret. */
    public synchronized long sqn(String imsi) {
        AkaAuthCentre auc = aucByImsi.get(normalise(imsi));
        return auc == null ? -1 : auc.sqn();
    }

    private AkaAuthCentre auc(Subscriber subscriber) {
        AkaAuthCentre auc = aucByImsi.get(subscriber.imsi());
        if (auc == null) {
            throw new IllegalArgumentException("subscriber is not provisioned in this HLR");
        }
        return auc;
    }

    /** How many vectors this simulator has served, for the control UI. */
    public synchronized int issuedCount() {
        return issued;
    }

    public void setIssuedCount(int ignored) {
        // kept for the legacy control UI; the counter is derived from the vectors served
    }

    /**
     * LAB_SHA256 mode only: the {@code RES} a key-less demo device must present for a
     * {@code RAND}. With real keys this is empty — an HLR that answers "what is RES for
     * this RAND" would let anyone impersonate the SIM, and asking must not consume a
     * sequence number.
     */
    public synchronized Optional<byte[]> expectedRes(String imsi, byte[] rand) {
        if (mode != VectorMode.LAB_SHA256) {
            return Optional.empty();
        }
        return byImsi(imsi).map(s -> labQuintuplet(s.imsi(), rand)[1]);
    }

    // ---- the key-less legacy derivation (LAB_SHA256) -----------------------------------------

    private static byte[][] labQuintuplet(String imsi, byte[] rand) {
        return new byte[][] {rand.clone(), derive(imsi, rand, "RES", 8), derive(imsi, rand, "CK", 16),
                derive(imsi, rand, "IK", 16), derive(imsi, rand, "AUTN", 16)};
    }

    private static byte[] derive(String imsi, byte[] rand, String label, int length) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update("TS43-LAB-QUINTUPLET".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            digest.update((byte) '|');
            digest.update(imsi.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            digest.update((byte) '|');
            digest.update(label.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            digest.update(rand);
            return java.util.Arrays.copyOf(digest.digest(), length);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /** E.164 digits: strip a leading '+' and any formatting, keep the digits. */
    private static String digits(String number) {
        if (number == null) {
            return "";
        }
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < number.length(); i++) {
            char c = number.charAt(i);
            if (c >= '0' && c <= '9') {
                out.append(c);
            }
        }
        return out.toString();
    }

    private static String normalise(String identity) {
        if (identity == null) {
            return "";
        }
        String value = identity.trim();
        int at = value.indexOf('@');
        if (at > 0) {
            value = value.substring(0, at);
        }
        return value.startsWith("+") ? value.substring(1) : value;
    }
}
