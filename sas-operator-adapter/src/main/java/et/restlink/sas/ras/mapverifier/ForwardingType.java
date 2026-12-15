/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.mapverifier;

/**
 * The four call-forwarding supplementary services, with their SS-Code. Values from the
 * MAP-SS-Code module, 3GPP TS 29.002 clause 17.7.5: cfu '00100001'B, cfb '00101001'B,
 * cfnry '00101010'B, cfnrc '00101011'B. The group codes (allForwardingSS '00100000'B,
 * allCondForwardingSS) are never asked: the answer of an any-time subscription
 * interrogation (CallForwardingData, clause 17.7.1) carries no SS-Code per feature, so
 * one question per service is the only way to know which service a feature belongs to.
 */
public enum ForwardingType {
    UNCONDITIONAL(0x21),
    BUSY(0x29),
    NO_REPLY(0x2A),
    NOT_REACHABLE(0x2B);

    private final int ssCode;

    ForwardingType(int ssCode) {
        this.ssCode = ssCode;
    }

    /** The SS-Code octet (TS 29.002 clause 17.7.5). */
    public int ssCode() {
        return ssCode;
    }

    /** The type of an SS-Code, or null when it is not one of the four. */
    public static ForwardingType ofSsCode(int code) {
        for (ForwardingType t : values()) {
            if (t.ssCode == code) {
                return t;
            }
        }
        return null;
    }
}
