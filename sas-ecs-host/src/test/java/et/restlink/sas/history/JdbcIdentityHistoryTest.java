/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.history;

import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.Statement;
import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The identity history on the V2 migration (H2 in PostgreSQL mode, as in the lab). */
class JdbcIdentityHistoryTest {

    private static final String NUMBER = "+251911111111";
    private static final Instant T0 = Instant.parse("2026-12-01T08:00:00Z");

    private JdbcDataSource ds;

    @BeforeEach
    void setUp() throws Exception {
        ds = new JdbcDataSource();
        ds.setURL("jdbc:h2:mem:" + UUID.randomUUID()
                + ";MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        for (String file : new String[] {"V1__ecs_operator_token_ledger.sql", "V2__ecs_identity_history.sql"}) {
            String sql = Files.readString(Path.of("src/main/resources/db/migration/" + file));
            try (Connection c = ds.getConnection(); Statement st = c.createStatement()) {
                for (String stmt : sql.replaceAll("(?m)^--.*$", "").split(";")) {
                    if (!stmt.isBlank()) {
                        st.execute(stmt);
                    }
                }
            }
        }
    }

    @Test
    void nothingObservedIsNoSummary() {
        assertTrue(new JdbcIdentityHistory(ds, JdbcIdentityHistory.Kind.IMSI).summary(NUMBER).isEmpty());
    }

    @Test
    void theSameIdentityExtendsOneEpisode() {
        IdentityHistory h = new JdbcIdentityHistory(ds, JdbcIdentityHistory.Kind.IMSI);
        h.observe(NUMBER, "655010000000001", T0);
        h.observe("251911111111", "655010000000001", T0.plusSeconds(3600));
        IdentityHistory.Summary s = h.summary(NUMBER).orElseThrow();
        assertFalse(s.changedBefore(), "only one SIM ever seen");
        assertEquals(T0, s.current().firstSeen());
        assertEquals(T0.plusSeconds(3600), s.current().lastSeen());
    }

    @Test
    void aDifferentIdentityStartsAnEpisodeAndCountsAsAChange() {
        IdentityHistory h = new JdbcIdentityHistory(ds, JdbcIdentityHistory.Kind.IMSI);
        h.observe(NUMBER, "655010000000001", T0);
        h.observe(NUMBER, "655010000000002", T0.plusSeconds(60));
        IdentityHistory.Summary s = h.summary(NUMBER).orElseThrow();
        assertTrue(s.changedBefore());
        assertEquals("655010000000002", s.current().identity());
        assertEquals(T0.plusSeconds(60), s.current().firstSeen(), "the change is dated by the new SIM's first sighting");
    }

    @Test
    void goingBackToAnEarlierIdentityIsAnotherChange() {
        IdentityHistory h = new JdbcIdentityHistory(ds, JdbcIdentityHistory.Kind.IMSI);
        h.observe(NUMBER, "655010000000001", T0);
        h.observe(NUMBER, "655010000000002", T0.plusSeconds(60));
        h.observe(NUMBER, "655010000000001", T0.plusSeconds(120));
        IdentityHistory.Summary s = h.summary(NUMBER).orElseThrow();
        assertTrue(s.changedBefore());
        assertEquals(T0.plusSeconds(120), s.current().firstSeen(), "not the first episode of that SIM");
    }

    @Test
    void numbersAndKindsAreKeptApart() {
        IdentityHistory imsi = new JdbcIdentityHistory(ds, JdbcIdentityHistory.Kind.IMSI);
        IdentityHistory imei = new JdbcIdentityHistory(ds, JdbcIdentityHistory.Kind.IMEI);
        imsi.observe(NUMBER, "655010000000001", T0);
        imsi.observe("+251922222222", "655010000000009", T0);
        imei.observe(NUMBER, "35209900176148", T0);
        assertFalse(imsi.summary(NUMBER).orElseThrow().changedBefore());
        assertEquals("35209900176148", imei.summary(NUMBER).orElseThrow().current().identity());
    }

    @Test
    void anIdentityOutsideItsKindIsRefused() {
        IdentityHistory imei = new JdbcIdentityHistory(ds, JdbcIdentityHistory.Kind.IMEI);
        assertThrows(IllegalArgumentException.class, () -> imei.observe(NUMBER, "352099001761480", T0),
                "an IMEI is kept as its 14 TAC+SNR digits only");
        assertThrows(IllegalArgumentException.class, () -> imei.observe("not a number", "35209900176148", T0));
    }

    @Test
    void aBrokenStoreIsAnErrorNotAnAnswer() {
        JdbcDataSource broken = new JdbcDataSource();
        broken.setURL("jdbc:h2:mem:" + UUID.randomUUID() + ";MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE");
        IdentityHistory h = new JdbcIdentityHistory(broken, JdbcIdentityHistory.Kind.IMSI);
        assertThrows(IllegalStateException.class, () -> h.summary(NUMBER), "no table: fail closed");
    }
}
