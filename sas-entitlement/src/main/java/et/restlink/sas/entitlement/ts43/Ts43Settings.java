/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import java.util.Set;

/**
 * What the entitlement SBB needs to know to answer on the TS.43 wire; a plain value, so
 * the SBB can be built in a test without a container.
 *
 * @param versVersion         {@code VERS.version} of every document (GSMA TS.43 v13.0
 *                            clause 2.9.3, Table 10)
 * @param versValiditySeconds {@code VERS.validity}: the seconds a document stays valid
 * @param homeNetworks        the networks whose subscribers this server authenticates;
 *                            empty = not checked (lab)
 * @param retryAfterSeconds   {@code Retry-After} of a 503 that is not a rate limit
 *                            (clause 2.10, Table 13)
 */
public record Ts43Settings(int versVersion, long versValiditySeconds, Set<EapIdentity.Plmn> homeNetworks,
                           long retryAfterSeconds) {

    public Ts43Settings {
        homeNetworks = homeNetworks == null ? Set.of() : Set.copyOf(homeNetworks);
        if (versValiditySeconds <= 0 || retryAfterSeconds <= 0) {
            throw new IllegalArgumentException("validity and retry-after must be positive");
        }
    }
}
