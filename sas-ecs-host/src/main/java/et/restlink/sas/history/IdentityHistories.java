/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.history;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import javax.sql.DataSource;

/**
 * The two network-observed histories of the entitlement server, on its database: SIM
 * (MSISDN → IMSI, fed by every MAP SendIMSI answer) and device (MSISDN → IMEI TAC+SNR, fed by
 * every MAP ATI answer that carries an IMEI).
 */
@ApplicationScoped
public class IdentityHistories {

    @Inject
    DataSource dataSource;

    private volatile JdbcIdentityHistory imsi;
    private volatile JdbcIdentityHistory imei;

    public synchronized IdentityHistory imsi() {
        if (imsi == null) {
            imsi = new JdbcIdentityHistory(dataSource, JdbcIdentityHistory.Kind.IMSI);
        }
        return imsi;
    }

    public synchronized IdentityHistory imei() {
        if (imei == null) {
            imei = new JdbcIdentityHistory(dataSource, JdbcIdentityHistory.Kind.IMEI);
        }
        return imei;
    }
}
