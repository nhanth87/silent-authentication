/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The {@code EAP_ID} of an entitlement request (GSMA TS.43 v13.0 clause 2.8.1, Figure 2:
 * the Root NAI), read as the permanent EAP-AKA identity of RFC 4187 §4.1.1.6:
 * {@code "0" | IMSI}, then {@code @} and a realm. The Google carrier onboarding guide
 * v2.0 (Annex A, "EAP-AKA Round 1") shows the same shape,
 * {@code 0<IMSI>@<realm>.mnc<MNC>.mcc<MCC>.3gppnetwork.org}.
 *
 * <p>No other identity is usable here. This surface runs no AKA-Identity round
 * (RFC 4187 §4.1.4), so it cannot ask a peer that sent a pseudonym or a fast
 * re-authentication identity for its permanent one, and it offers EAP-AKA only, so the
 * {@code "6" | IMSI} of EAP-AKA' (RFC 5448 §3) is not a way in either.</p>
 *
 * @param identity the string exactly as the client sent it — RFC 4187 §7 puts the
 *                 identity into the master key unchanged
 * @param imsi     the subscriber the operator is asked about
 * @param realm    the part after {@code @}
 */
public record EapIdentity(byte[] identity, String imsi, String realm) {

    /** RFC 4187 §4.1.1.1: an IMSI is not more than 15 digits. */
    private static final int IMSI_MAX_DIGITS = 15;

    /**
     * RFC 4187 §4.1.1.1: MCC of 3 digits, MNC of 2 or 3 — so an IMSI with a subscriber
     * number in it has at least 6.
     */
    private static final int IMSI_MIN_DIGITS = 6;

    /** Longest identity accepted: an EAP_ID is a user name and a DNS name. */
    private static final int MAX_LENGTH = 253 + 1 + 16;

    /** A realm is a DNS name: letters, digits, hyphen and dot. */
    private static final Pattern REALM = Pattern.compile("[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?");

    /** The network labels of a 3GPP realm, as the Google guide shows them (RFC 4187 §4.1.1.5). */
    private static final Pattern REALM_PLMN =
            Pattern.compile("(?:^|\\.)mnc([0-9]{2,3})\\.mcc([0-9]{3})\\.3gppnetwork\\.org$",
                    Pattern.CASE_INSENSITIVE);

    /** A home network: its MCC and MNC as they stand at the head of its IMSIs. */
    public record Plmn(String mcc, String mnc) {

        private static final Pattern FORM = Pattern.compile("([0-9]{3})-([0-9]{2,3})");

        /**
         * Parses {@code "MCC-MNC[, MCC-MNC …]"}; blank is the empty set.
         *
         * @throws IllegalArgumentException for an entry of another form
         */
        public static Set<Plmn> parseList(String list) {
            Set<Plmn> out = new LinkedHashSet<>();
            if (list == null || list.isBlank()) {
                return out;
            }
            for (String entry : list.split(",")) {
                Matcher m = FORM.matcher(entry.trim());
                if (!m.matches()) {
                    throw new IllegalArgumentException(
                            "a home network is MCC-MNC, three digits and two or three (got '" + entry.trim() + "')");
                }
                out.add(new Plmn(m.group(1), m.group(2)));
            }
            return out;
        }
    }

    /** Null when the string is not a permanent EAP-AKA identity with a realm. */
    public static EapIdentity parse(String eapId) {
        if (eapId == null || eapId.isEmpty() || eapId.length() > MAX_LENGTH) {
            return null;
        }
        int at = eapId.indexOf('@');
        if (at < 0 || at != eapId.lastIndexOf('@')) {
            return null;
        }
        String username = eapId.substring(0, at);
        String realm = eapId.substring(at + 1);
        if (!REALM.matcher(realm).matches()) {
            return null;
        }
        // RFC 4187 §4.1.1.6: "0" | IMSI, the IMSI in decimal digits.
        if (username.length() < 1 + IMSI_MIN_DIGITS || username.length() > 1 + IMSI_MAX_DIGITS
                || username.charAt(0) != '0') {
            return null;
        }
        for (int i = 1; i < username.length(); i++) {
            char c = username.charAt(i);
            if (c < '0' || c > '9') {
                return null;
            }
        }
        return new EapIdentity(eapId.getBytes(StandardCharsets.UTF_8), username.substring(1), realm);
    }

    /**
     * True when the identity is one of ours: its IMSI starts with the MCC and MNC of a
     * home network and its realm names that same network. With no home network
     * configured there is nothing to check against and every identity passes — the lab
     * shape; the vector source still decides whether the subscriber exists.
     *
     * <p>The realm's MNC label is compared as a number: realms pad a two-digit MNC to
     * three, and comparing numbers makes this check independent of the padding rule.</p>
     */
    public boolean belongsTo(Set<Plmn> homeNetworks) {
        if (homeNetworks == null || homeNetworks.isEmpty()) {
            return true;
        }
        Matcher m = REALM_PLMN.matcher(realm);
        if (!m.find()) {
            return false;
        }
        int realmMnc = Integer.parseInt(m.group(1));
        String realmMcc = m.group(2);
        for (Plmn home : homeNetworks) {
            if (imsi.startsWith(home.mcc() + home.mnc()) && home.mcc().equals(realmMcc)
                    && Integer.parseInt(home.mnc()) == realmMnc) {
                return true;
            }
        }
        return false;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof EapIdentity that && java.util.Arrays.equals(identity, that.identity);
    }

    @Override
    public int hashCode() {
        return java.util.Arrays.hashCode(identity);
    }

    @Override
    public String toString() {
        // It names the subscriber: never printed.
        return "EapIdentity[realm=" + realm + "]";
    }
}
