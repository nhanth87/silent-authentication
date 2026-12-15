/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.subscription;

import java.time.LocalDate;
import java.util.Objects;
import java.util.Optional;

/**
 * Where the subscription history of a number comes from — tenure, number assignment and
 * contract type. This is operator BSS data: no network signal can derive it. Empty means no
 * evidence (fail closed), never "a new subscriber".
 */
public interface SubscriptionSource {

    /**
     * The subscription record of the current holder of a number.
     *
     * @param subscriberSince     since when the current holder is a subscriber (tenure)
     * @param numberAssignedSince since when the number is assigned to that holder
     * @param contractType        PAYG, PAYM or BUSINESS; null when the source does not say
     * @param evaluableFrom       start of the window the operator can evaluate
     */
    record Record(LocalDate subscriberSince, LocalDate numberAssignedSince, String contractType,
                  LocalDate evaluableFrom) {

        public Record {
            Objects.requireNonNull(subscriberSince, "subscriberSince");
            Objects.requireNonNull(numberAssignedSince, "numberAssignedSince");
            Objects.requireNonNull(evaluableFrom, "evaluableFrom");
        }
    }

    Optional<Record> lookup(String msisdnE164);

    /** evidenceSource label of every answer of this source. */
    String evidenceSource();

    /** The production default until an operator BSS adapter exists: no evidence for anyone. */
    SubscriptionSource NONE = new SubscriptionSource() {
        @Override
        public Optional<Record> lookup(String msisdnE164) {
            return Optional.empty();
        }

        @Override
        public String evidenceSource() {
            return "NONE";
        }
    };
}
