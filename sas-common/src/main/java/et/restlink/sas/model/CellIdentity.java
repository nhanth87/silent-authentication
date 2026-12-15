/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.model;

/**
 * The cell a subscriber was last located in, as a MAP ATI answer reports it (CGI: MCC, MNC,
 * LAC, cell id). Held inside sas-ecs only: it is turned into an area by the cell-site table
 * and never crosses the exposure boundary (layered ADR R8, exposure 1.3.0).
 */
public record CellIdentity(String mcc, String mnc, int lac, int cellId) {

    public CellIdentity {
        if (mcc == null || !mcc.matches("[0-9]{3}") || mnc == null || !mnc.matches("[0-9]{2,3}")) {
            throw new IllegalArgumentException("mcc must be 3 digits, mnc 2-3 digits");
        }
        if (lac < 0 || lac > 0xFFFF || cellId < 0 || cellId > 0xFFFF) {
            throw new IllegalArgumentException("lac and cellId are 16-bit");
        }
    }

    /** The key a cell-site table uses: {@code mcc-mnc-lac-cellId}. */
    public String key() {
        return mcc + "-" + mnc + "-" + lac + "-" + cellId;
    }

    @Override
    public String toString() {
        return "cell:" + key();
    }
}
