/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.kyc;

import et.restlink.sas.subscriber.dto.KycAgeInfo;
import et.restlink.sas.subscriber.dto.KycAgeReq;

import java.text.Normalizer;
import java.time.LocalDate;
import java.time.Period;
import java.util.Locale;

/**
 * The CAMARA KYC Age Verification decision for one contract holder (r2.3, API 0.3.0).
 *
 * <ul>
 *   <li>{@code ageCheck}: {@code true} when holder age >= threshold, {@code false} below,
 *       {@code not_available} when the operator holds no birthdate. Always about the contract
 *       holder, whatever attributes the request carries (spec Note3).</li>
 *   <li>{@code verifiedStatus} and {@code identityMatchScore} are sent only when an age check
 *       was possible.</li>
 *   <li>{@code identityMatchScore}: the share of the supplied attributes that equal what the
 *       operator holds, 0..100; absent when the request supplies none. A mismatch only lowers
 *       the score.</li>
 *   <li>{@code contentLock} / {@code parentalControl}: only when asked for; {@code not_available}
 *       when the operator does not know. Independent of the age check.</li>
 * </ul>
 */
public final class KycAgeEvaluator {

    private KycAgeEvaluator() {
    }

    public static KycAgeInfo evaluate(KycSource.Holder h, KycAgeReq req, LocalDate today, String eventTime,
                                      String evidenceSource) {
        String ageCheck = "not_available";
        Boolean verified = null;
        Integer score = null;
        if (h.birthdate() != null && !h.birthdate().isAfter(today)) {
            int age = Period.between(h.birthdate(), today).getYears();
            ageCheck = age >= req.ageThreshold() ? "true" : "false";
            verified = h.verified();
            score = score(h, req);
        }
        return new KycAgeInfo(ageCheck, verified, score,
                Boolean.TRUE.equals(req.includeContentLock()) ? flag(h.contentLock()) : null,
                Boolean.TRUE.equals(req.includeParentalControl()) ? flag(h.parentalControl()) : null,
                eventTime, evidenceSource);
    }

    private static String flag(Boolean b) {
        return b == null ? "not_available" : b.toString();
    }

    /** Share of supplied attributes equal to the operator's, as a whole percent; null when none supplied. */
    static Integer score(KycSource.Holder h, KycAgeReq q) {
        int supplied = 0;
        int equal = 0;
        String[][] pairs = {
                {q.idDocument(), h.idDocument()}, {q.givenName(), h.givenName()},
                {q.familyName(), h.familyName()}, {q.middleNames(), h.middleNames()},
                {q.familyNameAtBirth(), h.familyNameAtBirth()}, {q.email(), h.email()},
                {q.birthdate(), h.birthdate() == null ? null : h.birthdate().toString()},
                {q.name(), fullName(h)}};
        for (String[] p : pairs) {
            if (p[0] == null) {
                continue;
            }
            supplied++;
            if (p[1] != null && norm(p[0]).equals(norm(p[1]))) {
                equal++;
            }
        }
        return supplied == 0 ? null : Math.round(100f * equal / supplied);
    }

    private static String fullName(KycSource.Holder h) {
        if (h.givenName() == null || h.familyName() == null) {
            return null;
        }
        return h.givenName() + " " + (h.middleNames() == null ? "" : h.middleNames() + " ") + h.familyName();
    }

    /** Case, accents and spacing do not make two names different. */
    static String norm(String s) {
        String folded = Normalizer.normalize(s, Normalizer.Form.NFD).replaceAll("\\p{M}", "");
        return folded.trim().replaceAll("\\s+", " ").toLowerCase(Locale.ROOT);
    }
}
