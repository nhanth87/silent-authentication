/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.history;

import et.restlink.sas.id.PhoneNumberNormalizer;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * {@link IdentityHistory} on the entitlement server's database (Flyway
 * {@code V2__ecs_identity_history.sql}; H2 in the lab, PostgreSQL in production, like the
 * operator-token ledger). Writes of one store are serialized in this process; a second
 * instance sharing the database may at worst open a duplicate episode for the same identity,
 * which reads as "no change" because only a different earlier identity counts as a change.
 */
public final class JdbcIdentityHistory implements IdentityHistory {

    /** The two histories and their tables. */
    public enum Kind {
        /** MSISDN → IMSI (MAP SendIMSI): SIM change. */
        IMSI("ecs_msisdn_imsi_history", 15),
        /** MSISDN → IMEI TAC+SNR (MAP ATI): device change. */
        IMEI("ecs_msisdn_imei_history", 14);

        private final String table;
        private final int maxDigits;

        Kind(String table, int maxDigits) {
            this.table = table;
            this.maxDigits = maxDigits;
        }

        public String table() {
            return table;
        }
    }

    private final DataSource dataSource;
    private final Kind kind;
    private final String latest;
    private final String update;
    private final String insert;
    private final String earlier;

    public JdbcIdentityHistory(DataSource dataSource, Kind kind) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
        this.kind = Objects.requireNonNull(kind, "kind");
        String t = kind.table;
        this.latest = "SELECT id, identity, first_seen, last_seen FROM " + t
                + " WHERE msisdn = ? ORDER BY first_seen DESC, id DESC LIMIT 1";
        this.update = "UPDATE " + t + " SET last_seen = ? WHERE id = ? AND last_seen < ?";
        this.insert = "INSERT INTO " + t + " (msisdn, identity, first_seen, last_seen) VALUES (?, ?, ?, ?)";
        this.earlier = "SELECT COUNT(*) FROM " + t + " WHERE msisdn = ? AND identity <> ?";
    }

    public Kind kind() {
        return kind;
    }

    @Override
    public synchronized void observe(String msisdnE164, String identity, Instant at) {
        String number = number(msisdnE164);
        if (identity == null || identity.isEmpty() || identity.length() > kind.maxDigits
                || !identity.chars().allMatch(Character::isDigit)) {
            throw new IllegalArgumentException("not a " + kind + " identity");
        }
        long when = at.toEpochMilli();
        try (Connection c = dataSource.getConnection()) {
            Row row = latest(c, number);
            if (row != null && row.identity.equals(identity)) {
                try (PreparedStatement ps = c.prepareStatement(update)) {
                    ps.setLong(1, when);
                    ps.setLong(2, row.id);
                    ps.setLong(3, when);
                    ps.executeUpdate();
                }
                return;
            }
            try (PreparedStatement ps = c.prepareStatement(insert)) {
                ps.setString(1, number);
                ps.setString(2, identity);
                ps.setLong(3, when);
                ps.setLong(4, when);
                ps.executeUpdate();
            }
        } catch (SQLException e) {
            // The message may quote the statement, never a value: values are bound.
            throw new IllegalStateException(kind + " history unavailable: " + e.getSQLState(), e);
        }
    }

    @Override
    public Optional<Summary> summary(String msisdnE164) {
        String number = number(msisdnE164);
        try (Connection c = dataSource.getConnection()) {
            Row row = latest(c, number);
            if (row == null) {
                return Optional.empty();
            }
            long others;
            try (PreparedStatement ps = c.prepareStatement(earlier)) {
                ps.setString(1, number);
                ps.setString(2, row.identity);
                try (ResultSet rs = ps.executeQuery()) {
                    others = rs.next() ? rs.getLong(1) : 0L;
                }
            }
            return Optional.of(new Summary(new Episode(row.identity, Instant.ofEpochMilli(row.firstSeen),
                    Instant.ofEpochMilli(row.lastSeen)), others > 0));
        } catch (SQLException e) {
            throw new IllegalStateException(kind + " history unavailable: " + e.getSQLState(), e);
        }
    }

    private record Row(long id, String identity, long firstSeen, long lastSeen) {
    }

    private Row latest(Connection c, String number) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(latest)) {
            ps.setString(1, number);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? new Row(rs.getLong(1), rs.getString(2), rs.getLong(3), rs.getLong(4)) : null;
            }
        }
    }

    private static String number(String msisdn) {
        return PhoneNumberNormalizer.toE164(msisdn)
                .orElseThrow(() -> new IllegalArgumentException("not a phone number"));
    }
}
