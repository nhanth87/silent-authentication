/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.signals;

/**
 * The four call-forwarding services the own HLR reports through MAP ATSI (TS 29.002 clause
 * 8.11.3), with the names CAMARA Call Forwarding Signal 0.5.0 gives them.
 */
public enum Forwarding {
    UNCONDITIONAL("unconditional"),
    BUSY("conditional_busy"),
    NOT_REACHABLE("conditional_not_reachable"),
    NO_REPLY("conditional_no_answer");

    private final String camaraName;

    Forwarding(String camaraName) {
        this.camaraName = camaraName;
    }

    /** The value in a CAMARA {@code CallForwardingSignal} array. */
    public String camaraName() {
        return camaraName;
    }

    /** The exposure contract's type name ({@code UNCONDITIONAL}, {@code BUSY}, {@code NO_REPLY}, {@code NOT_REACHABLE}), or null. */
    public static Forwarding ofExposureType(String type) {
        if (type == null) {
            return null;
        }
        for (Forwarding f : values()) {
            if (f.name().equals(type)) {
                return f;
            }
        }
        return null;
    }
}
