/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.kyc;

import java.time.LocalDate;
import java.util.Optional;

/**
 * Where the contract holder's identity data comes from: operator BSS/KYC records. No network
 * signal can derive it. Empty means the number is unknown to the source (fail closed).
 * Nothing read from here is ever logged.
 */
public interface KycSource {

    /**
     * What the operator holds about the contract holder. Every field may be null: an unknown
     * birthdate makes the age check {@code not_available}.
     *
     * @param verified      the data was checked against an official identification document
     * @param contentLock   the subscription has a content lock; null = the operator does not know
     * @param parentalControl the subscription has parental control; null = unknown
     */
    record Holder(String idDocument, String givenName, String familyName, String middleNames,
                  String familyNameAtBirth, LocalDate birthdate, String email, boolean verified,
                  Boolean contentLock, Boolean parentalControl) {
    }

    Optional<Holder> lookup(String msisdnE164);

    /** evidenceSource label of every answer of this source. */
    String evidenceSource();

    /** The production default until an operator KYC adapter exists: nobody is known. */
    KycSource NONE = new KycSource() {
        @Override
        public Optional<Holder> lookup(String msisdnE164) {
            return Optional.empty();
        }

        @Override
        public String evidenceSource() {
            return "NONE";
        }
    };
}
