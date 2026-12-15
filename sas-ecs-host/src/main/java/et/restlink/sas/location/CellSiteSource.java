/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.location;

import et.restlink.sas.model.CellIdentity;

import java.util.Optional;

/**
 * Where the area of a serving cell comes from: the operator's cell-site database. The ATI answer
 * names a cell, never a coordinate; this table turns it into the circle CAMARA Location returns.
 * Empty means no evidence (fail closed). The cell identity stays in sas-ecs.
 */
public interface CellSiteSource {

    /** Centre and radius of a cell's coverage: latitude/longitude in degrees, radius in metres. */
    record Site(double latitude, double longitude, double radius) {

        public Site {
            if (latitude < -90 || latitude > 90 || longitude < -180 || longitude > 180 || radius < 1
                    || Double.isNaN(latitude + longitude + radius)) {
                throw new IllegalArgumentException("latitude -90..90, longitude -180..180, radius >= 1 m");
            }
        }
    }

    Optional<Site> lookup(CellIdentity cell);

    /** evidenceSource label of every answer of this source. */
    String evidenceSource();

    /** The production default until an operator cell database exists: no evidence for anyone. */
    CellSiteSource NONE = new CellSiteSource() {
        @Override
        public Optional<Site> lookup(CellIdentity cell) {
            return Optional.empty();
        }

        @Override
        public String evidenceSource() {
            return "NONE";
        }
    };
}
