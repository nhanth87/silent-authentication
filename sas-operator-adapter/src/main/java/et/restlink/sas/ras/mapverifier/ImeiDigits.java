/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.mapverifier;

import java.util.Optional;

/**
 * The device part of an IMEI as MAP carries it.
 *
 * <p>MAP {@code IMEI} is a TBCD-STRING of 8 octets holding the IMEI and the software
 * version number (SVN) in its last octet, or the digit 0 and a filler when no SVN is
 * present (3GPP TS 29.002 clause 17.7.8). The device itself is identified by the first
 * 14 digits, the 8-digit TAC and the 6-digit serial number (3GPP TS 29.272 clause 7.3.4;
 * the EIR identifies a device the same way, clause 6.2.1). Comparing on those 14 digits
 * keeps a software update — a new SVN on the same handset — from counting as a device
 * change.</p>
 */
public final class ImeiDigits {

    /** TAC (8) + SNR (6). */
    public static final int TAC_SNR_DIGITS = 14;

    private ImeiDigits() {
    }

    /**
     * @param imei the digits MAP decoded (14 to 16 digits)
     * @return the first 14 digits, or empty when the value is not an IMEI (fail closed:
     *         nothing is recorded from a malformed value)
     */
    public static Optional<String> tacSnr(String imei) {
        if (imei == null) {
            return Optional.empty();
        }
        String digits = imei.trim();
        if (digits.length() < TAC_SNR_DIGITS || digits.length() > 16 || !digits.chars().allMatch(Character::isDigit)) {
            return Optional.empty();
        }
        return Optional.of(digits.substring(0, TAC_SNR_DIGITS));
    }
}
