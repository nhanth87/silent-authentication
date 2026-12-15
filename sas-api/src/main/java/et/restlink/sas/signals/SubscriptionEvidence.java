/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.signals;

import java.time.LocalDate;
import java.util.Objects;

/**
 * The operator's subscription record of a number, as the entitlement server reads it.
 *
 * @param subscriberSince     start of the current continuous subscription of the number
 *                            (resets on porting): the tenure start
 * @param numberAssignedSince the day the current contract holder got the number: a later
 *                            day than the API consumer's reference date means the number was
 *                            recycled after it
 * @param contractType        {@code PAYG}, {@code PAYM}, {@code BUSINESS} or {@code null}
 * @param evaluableFrom       the earliest day the operator answers for (its regulatory
 *                            threshold); a question about an earlier day is out of range
 */
public record SubscriptionEvidence(LocalDate subscriberSince, LocalDate numberAssignedSince,
                                   String contractType, LocalDate evaluableFrom) {

    public SubscriptionEvidence {
        Objects.requireNonNull(subscriberSince, "subscriberSince");
        Objects.requireNonNull(numberAssignedSince, "numberAssignedSince");
        Objects.requireNonNull(evaluableFrom, "evaluableFrom");
    }
}
