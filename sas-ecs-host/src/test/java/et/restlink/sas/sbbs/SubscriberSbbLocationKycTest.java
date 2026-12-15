/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.sbbs;

import com.microjainslee.api.RaCommandPort;
import et.restlink.sas.events.SubscriberQueryEvent;
import et.restlink.sas.events.SubscriberQueryEvent.Operation;
import et.restlink.sas.exposure.ExposureCoordinator;
import et.restlink.sas.kyc.KycSource;
import et.restlink.sas.kyc.LabKycTable;
import et.restlink.sas.location.CellSiteSource;
import et.restlink.sas.location.LabLocationTable;
import et.restlink.sas.model.CellIdentity;
import et.restlink.sas.model.LocationEvidence;
import et.restlink.sas.ras.mapverifier.AtiResult;
import et.restlink.sas.ras.mapverifier.MapUserError;
import et.restlink.sas.ras.mapverifier.command.MapInterrogateCommand;
import et.restlink.sas.subscriber.ExposureContext;
import et.restlink.sas.subscriber.ExposureOutcome;
import et.restlink.sas.subscriber.dto.KycAgeInfo;
import et.restlink.sas.subscriber.dto.KycAgeReq;
import et.restlink.sas.subscriber.dto.LocationAreaInfo;
import et.restlink.sas.subscriber.dto.LocationReq;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.time.Instant;
import java.time.LocalDate;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** Exposure 1.3.0 on the entitlement server: location from an ATI cell, KYC age from the source. */
class SubscriberSbbLocationKycTest {

    private static final String NUMBER = "251911111111";
    private static final String E164 = "+" + NUMBER;
    private static final String TABLE = "{\"cells\":[{\"lac\":100,\"cellId\":1001,\"latitude\":9.03,"
            + "\"longitude\":38.74,\"radius\":800}],\"subscribers\":[{\"msisdn\":\"+251911111111\","
            + "\"lac\":100,\"cellId\":1001}]}";

    private final ExposureCoordinator coordinator = new ExposureCoordinator();

    private SubscriberSbb sbb(CellSiteSource sites, KycSource kyc) {
        return new SubscriberSbb(coordinator, new SubscriberSbb.Sources("LAB_RESOLVER", false, "MAP_ATI", "LAB_HSS",
                msisdn -> Optional.empty(), null, null, "IMEI_HISTORY", "MAP_ATSI",
                et.restlink.sas.subscription.SubscriptionSource.NONE, sites, kyc), null);
    }

    private static void hlr(SubscriberSbb sbb, AtiResult answer) throws Exception {
        Field f = SubscriberSbb.class.getDeclaredField("mapVerifierRa");
        f.setAccessible(true);
        RaCommandPort port = cmd -> {
            if (cmd instanceof MapInterrogateCommand i) {
                i.reply().complete(answer);
            }
        };
        f.set(sbb, port);
    }

    @SuppressWarnings("unchecked")
    private <T> ExposureOutcome<T> run(SubscriberSbb sbb, Operation op, Object req) throws Exception {
        String key = op + "-" + System.nanoTime();
        CompletableFuture<ExposureOutcome<?>> f = coordinator.register(key).future();
        sbb.onEvent(new SubscriberQueryEvent("act-" + key, key, op,
                new ExposureContext("req-00000001", 2500), req, "sas-camara"), null);
        return (ExposureOutcome<T>) f.get(5, TimeUnit.SECONDS);
    }

    private ExposureOutcome<LocationAreaInfo> locate(SubscriberSbb sbb) throws Exception {
        return run(sbb, Operation.LOCATION, new LocationReq("sas-camara", NUMBER, null));
    }

    private static AtiResult answer(CellIdentity cell, Integer ageMinutes) {
        return AtiResult.answered(true, true, new LocationEvidence(ageMinutes, "636", "01"), false, cell);
    }

    // ---- location ----

    @Test
    void theServingCellBecomesAnAreaAndTheCellStaysInside() throws Exception {
        SubscriberSbb sbb = sbb(LabLocationTable.parse(TABLE).source(), KycSource.NONE);
        hlr(sbb, answer(new CellIdentity("636", "01", 100, 1001), 3));
        Instant before = Instant.now();
        ExposureOutcome<LocationAreaInfo> out = locate(sbb);
        assertTrue(out.ok(), String.valueOf(out.problem()));
        LocationAreaInfo a = out.value();
        assertEquals(9.03, a.latitude());
        assertEquals(38.74, a.longitude());
        assertEquals(800, a.radius());
        assertEquals("LAB_CELL_SITES", a.evidenceSource());
        Instant located = Instant.parse(a.lastLocationTime());
        assertTrue(located.isBefore(before.minusSeconds(170)) && located.isAfter(before.minusSeconds(190)),
                "the answer's age of 3 minutes dates the location");
        assertFalse(a.toString().contains("1001"), "no cell id in the answer");
    }

    @Test
    void noCellOrUnknownCellOrNoSourceIsNoEvidence() throws Exception {
        SubscriberSbb sbb = sbb(LabLocationTable.parse(TABLE).source(), KycSource.NONE);
        hlr(sbb, answer(null, 1));
        assertEquals("NO_EVIDENCE", locate(sbb).cause());
        hlr(sbb, answer(new CellIdentity("636", "01", 100, 9999), 1));
        assertEquals("NO_EVIDENCE", locate(sbb).cause());
        SubscriberSbb none = sbb(CellSiteSource.NONE, KycSource.NONE);
        hlr(none, answer(new CellIdentity("636", "01", 100, 1001), 1));
        assertEquals("NO_EVIDENCE", locate(none).cause());
        hlr(sbb, AtiResult.answered(false, true, null, false, new CellIdentity("636", "01", 100, 1001)));
        assertEquals("NO_EVIDENCE", locate(sbb).cause(), "a detached subscriber is not located");
        hlr(sbb, AtiResult.refused(MapUserError.UNKNOWN_SUBSCRIBER));
        assertFalse(locate(sbb).ok());
    }

    // ---- KYC age ----

    private static final String KYC = "[{\"msisdn\":\"+251911111111\",\"birthdate\":\"1990-05-01\","
            + "\"givenName\":\"Abebe\",\"familyName\":\"Kebede\",\"idDocument\":\"ET123\",\"verified\":true,"
            + "\"contentLock\":false},{\"msisdn\":\"+251922222222\",\"givenName\":\"Sara\"}]";

    private ExposureOutcome<KycAgeInfo> age(SubscriberSbb sbb, String number, int threshold, String given,
                                            Boolean lock, Boolean parental) throws Exception {
        return run(sbb, Operation.KYC_AGE, new KycAgeReq("sas-camara", number, threshold, null, null, given, null,
                null, null, null, null, lock, parental));
    }

    @Test
    void ageIsComputedFromTheHoldersBirthdate() throws Exception {
        SubscriberSbb sbb = sbb(CellSiteSource.NONE, LabKycTable.parse(KYC).source());
        KycAgeInfo adult = age(sbb, NUMBER, 18, null, null, null).value();
        assertEquals("true", adult.ageCheck());
        assertTrue(adult.verifiedStatus());
        assertNull(adult.identityMatchScore(), "no attribute supplied, no score");
        assertNull(adult.contentLock(), "not asked for");
        assertEquals("false", age(sbb, NUMBER, 120, null, null, null).value().ageCheck());
        int years = java.time.Period.between(LocalDate.parse("1990-05-01"),
                LocalDate.now(java.time.ZoneOffset.UTC)).getYears();
        assertEquals("true", age(sbb, NUMBER, years, null, null, null).value().ageCheck(), "equal counts");
        assertEquals("false", age(sbb, NUMBER, years + 1, null, null, null).value().ageCheck());
    }

    @Test
    void aMismatchOnlyLowersTheScoreAndOptionalFlagsAreHonest() throws Exception {
        SubscriberSbb sbb = sbb(CellSiteSource.NONE, LabKycTable.parse(KYC).source());
        assertEquals(100, age(sbb, NUMBER, 18, "  \u00e1bebe ", null, null).value().identityMatchScore());
        KycAgeInfo wrong = age(sbb, NUMBER, 18, "Chaltu", true, true).value();
        assertEquals("true", wrong.ageCheck(), "the subject of ageCheck is the holder, not the attributes");
        assertEquals(0, wrong.identityMatchScore());
        assertEquals("false", wrong.contentLock());
        assertEquals("not_available", wrong.parentalControl(), "the operator does not know");
    }

    @Test
    void noBirthdateIsNotAvailableAndAnUnknownNumberIsNoEvidence() throws Exception {
        SubscriberSbb sbb = sbb(CellSiteSource.NONE, LabKycTable.parse(KYC).source());
        KycAgeInfo unknownAge = age(sbb, "251922222222", 18, "Sara", true, null).value();
        assertEquals("not_available", unknownAge.ageCheck());
        assertNull(unknownAge.verifiedStatus());
        assertNull(unknownAge.identityMatchScore());
        assertEquals("not_available", unknownAge.contentLock(), "independent of the age check");
        assertEquals("NO_EVIDENCE", age(sbb, "251900000000", 18, null, null, null).cause());
        assertEquals("NO_EVIDENCE", age(sbb(CellSiteSource.NONE, KycSource.NONE), NUMBER, 18, null, null, null).cause());
    }

    // ---- lab tables refuse a half-read fixture ----

    @Test
    void labTablesAreStrict() {
        assertThrows(IllegalStateException.class, () -> LabLocationTable.parse("[]"));
        assertThrows(IllegalStateException.class, () -> LabLocationTable.parse("{\"cell\":[]}"));
        assertThrows(IllegalStateException.class, () -> LabLocationTable.parse(
                "{\"cells\":[{\"lac\":1,\"cellId\":1,\"latitude\":99,\"longitude\":0,\"radius\":5}]}"));
        assertThrows(IllegalStateException.class, () -> LabLocationTable.parse(
                "{\"subscribers\":[{\"msisdn\":\"0911\",\"lac\":1,\"cellId\":1}]}"));
        assertThrows(IllegalStateException.class, () -> LabKycTable.parse("[{\"msisdn\":\"+251911111111\",\"x\":1}]"));
        assertThrows(IllegalStateException.class, () -> LabKycTable.parse(
                "[{\"msisdn\":\"+251911111111\",\"birthdate\":\"01/05/1990\"}]"));
        assertEquals(1, LabKycTable.parse(KYC.substring(0, KYC.indexOf(",{")) + "]").size());
        assertEquals(1, LabLocationTable.parse(TABLE).serving().size());
    }
}
