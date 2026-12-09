/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The request parameters of GSMA TS.43 v13.0 clauses 2.3 (Table 4), 2.4 and 6.2 (Table 27),
 * in the shapes the Google carrier onboarding guide v2.0 (Annex A) says Android Telephony
 * and the Firebase server send.
 */
class Ts43RequestTest {

    private static final String NAI = "0636010000000001@nai.epc.mnc001.mcc636.3gppnetwork.org";

    private static Map<String, List<String>> query(String... pairs) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.computeIfAbsent(pairs[i], k -> new java.util.ArrayList<>()).add(pairs[i + 1]);
        }
        return out;
    }

    /** Annex A, "EAP-AKA Round 1": the GET Android Telephony sends. */
    private static Map<String, List<String>> androidRound1() {
        return query("EAP_ID", NAI, "terminal_id", "356938035643809", "GID1", "FF",
                "app_name", "Google-OGI", "app", "ap2014", "terminal_vendor", "v",
                "terminal_model", "m", "terminal_sw_version", "s", "vers", "1",
                "entitlement_version", "12.0");
    }

    @Test
    void androidRoundOneIsRead() {
        Ts43Request request = Ts43Request.ofQuery(androidRound1());
        assertEquals(NAI, request.eapId());
        assertEquals("356938035643809", request.terminalId());
        assertEquals(List.of("ap2014"), request.apps());
        assertEquals("Google-OGI", request.appName());
        assertEquals("12.0", request.entitlementVersion());
        assertEquals("1", request.vers());
        assertEquals("FF", request.gid1());
        assertNull(request.operation());
        assertEquals(List.of(), request.operationTargets());
        assertNull(request.token());
    }

    @Test
    void bothSpellingsOfTheEapIdentityAreAccepted() {
        // The guide's field list says eap_id, its example and TS.43 Figure 2 say EAP_ID.
        Map<String, List<String>> lower = androidRound1();
        lower.put("eap_id", lower.remove("EAP_ID"));
        assertEquals(NAI, Ts43Request.ofQuery(lower).eapId());

        Map<String, List<String>> both = androidRound1();
        both.put("eap_id", List.of("0636010000000002@nai.epc.mnc001.mcc636.3gppnetwork.org"));
        assertEquals(400, assertThrows(Ts43Request.Rejected.class, () -> Ts43Request.ofQuery(both)).status(),
                "two different identities in one request");
    }

    @Test
    void acquireTemporaryTokenIsRead() {
        // Annex A, "Step 2 - AcquireTemporaryToken"; TS.43 clause 6.4.6.
        Ts43Request request = Ts43Request.ofQuery(query("IMSI", "636010000000001", "token", "tok",
                "terminal_id", "356938035643809", "app_name", "Google-OGI", "app", "ap2014",
                "terminal_vendor", "v", "terminal_model", "m", "terminal_sw_version", "s", "vers", "1",
                "entitlement_version", "10.0", "operation", "AcquireTemporaryToken",
                "operation_targets", "GetPhoneNumber"));
        assertEquals("AcquireTemporaryToken", request.operation());
        assertEquals(List.of("GetPhoneNumber"), request.operationTargets());
        assertEquals("636010000000001", request.imsi());
        assertEquals("tok", request.token());
    }

    @Test
    void operationTargetsAreACommaSeparatedList() {
        // TS.43 clause 6.4.6: operation_targets = ManageSubscription%2CAcquireConfiguration (decoded here).
        Map<String, List<String>> q = androidRound1();
        q.put("operation", List.of("AcquireTemporaryToken"));
        q.put("operation_targets", List.of("ManageSubscription, AcquireConfiguration"));
        assertEquals(List.of("ManageSubscription", "AcquireConfiguration"),
                Ts43Request.ofQuery(q).operationTargets());
        q.put("operation_targets", List.of("GetPhoneNumber,,"));
        assertEquals(400, assertThrows(Ts43Request.Rejected.class, () -> Ts43Request.ofQuery(q)).status());
    }

    @Test
    void severalAppIdsInAGetAreRepeatedParameters() {
        Map<String, List<String>> q = androidRound1();
        q.put("app", List.of("ap2004", "ap2014"));
        assertEquals(List.of("ap2004", "ap2014"), Ts43Request.ofQuery(q).apps());
    }

    @Test
    void thePostBodyIsAJsonObjectAndAppMayBeAnArray() {
        // TS.43 clause 2.4 (Table 6) and Annex A "Vanilla TS.43 Step 4".
        Ts43Request request = Ts43Request.ofJson("""
                {"requestor_id":"191fd7cc-f7cd-4bb4-a5d2-455ae1fb9a19","temporary_token":"tt",
                 "access_token":"at","terminal_id":"x","terminal_vendor":"v","terminal_model":"m",
                 "terminal_sw_version":"s","entitlement_version":"12.0","app":"ap2014",
                 "app_name":"firebase","operation":"GetPhoneNumber","vers":"1"}""");
        assertEquals("191fd7cc-f7cd-4bb4-a5d2-455ae1fb9a19", request.requestorId());
        assertEquals("tt", request.temporaryToken());
        assertEquals("at", request.accessToken());
        assertEquals("GetPhoneNumber", request.operation());
        assertEquals(List.of("ap2014"), request.apps());

        assertEquals(List.of("ap2003", "ap2014"), Ts43Request.ofJson(
                "{\"terminal_id\":\"x\",\"entitlement_version\":\"12.0\",\"app\":[\"ap2003\",\"ap2014\"]}").apps());
    }

    @Test
    void aBodyThatIsNotAFlatJsonObjectIsRefused() {
        for (String body : new String[] {"", "[]", "\"x\"", "{", "{\"app\":{\"a\":1}}",
                "{\"terminal_id\":[\"a\"]}", "{\"app\":[1]}", "{\"vers\":true}",
                "{\"app\":\"ap2014\",\"app\":\"ap2014\"}", "{\"app\":\"ap2014\"} x"}) {
            assertEquals(400, assertThrows(Ts43Request.Rejected.class, () -> Ts43Request.ofJson(body),
                    body).status(), body);
        }
    }

    @Test
    void malformedParametersAreRefused() {
        // TS.43 clause 2.10, Table 13: 400 for invalid or missing parameters or wrong format.
        String[][] bad = {
                {"entitlement_version", "12"}, {"entitlement_version", "v12.0"}, {"entitlement_version", "12.0.1"},
                {"app", "phone"}, {"app", "ap20140"}, {"vers", "one"}, {"IMSI", "63601x"},
                {"IMSI", "6360100000000012"}, {"operation", "Get Phone"}, {"operation", ""},
                {"terminal_id", ""}, {"token", "a b"}, {"token", "x".repeat(5000)}};
        for (String[] change : bad) {
            Map<String, List<String>> q = androidRound1();
            q.put(change[0], List.of(change[1]));
            assertEquals(400, assertThrows(Ts43Request.Rejected.class, () -> Ts43Request.ofQuery(q),
                    change[0] + "=" + change[1]).status(), change[0]);
        }
        Map<String, List<String>> twice = androidRound1();
        twice.put("token", List.of("a", "b"));
        assertEquals(400, assertThrows(Ts43Request.Rejected.class, () -> Ts43Request.ofQuery(twice)).status(),
                "a single-valued parameter given twice");
    }

    @Test
    void whatTheServerNeedsFromEveryRequest() {
        // Table 4: entitlement_version is required; terminal_id unless requestor_id is there;
        // clause 2.3: the AppID is how a client asks for an entitlement at all.
        for (String missing : new String[] {"entitlement_version", "app", "terminal_id"}) {
            Map<String, List<String>> q = androidRound1();
            q.remove(missing);
            Ts43Request request = Ts43Request.ofQuery(q);
            assertEquals(400, assertThrows(Ts43Request.Rejected.class, request::requireBasics, missing).status());
        }
        Map<String, List<String>> server = androidRound1();
        server.remove("terminal_id");
        server.put("requestor_id", List.of("191fd7cc-f7cd-4bb4-a5d2-455ae1fb9a19"));
        Ts43Request.ofQuery(server).requireBasics();
        Ts43Request.ofQuery(androidRound1()).requireBasics();
    }

    @Test
    void theProtocolVersionIsCheckedAgainstWhatTheServerImplements() {
        // TS.43 clause 2.5: 406 when the server does not support the client's version.
        for (String ok : new String[] {"10.0", "12.0", "13.0", "11.10"}) {
            Map<String, List<String>> q = androidRound1();
            q.put("entitlement_version", List.of(ok));
            Ts43Request.ofQuery(q).requireSupportedVersion(10, 13);
        }
        for (String no : new String[] {"9.0", "14.0", "2.0", "99999999999.0"}) {
            Map<String, List<String>> q = androidRound1();
            q.put("entitlement_version", List.of(no));
            Ts43Request request = Ts43Request.ofQuery(q);
            assertEquals(406, assertThrows(Ts43Request.Rejected.class,
                    () -> request.requireSupportedVersion(10, 13), no).status(), no);
        }
    }

    @Test
    void unknownParametersAreIgnoredAndNothingSecretIsPrinted() {
        Map<String, List<String>> q = androidRound1();
        q.put("notif_action", List.of("2"));
        q.put("token", List.of("secret-token"));
        q.put("IMSI", List.of("636010000000001"));
        Ts43Request request = Ts43Request.ofQuery(q);
        String printed = request.toString();
        assertFalse(printed.contains("secret-token"));
        assertFalse(printed.contains("636010000000001"));
        assertFalse(printed.contains("356938035643809"));
        assertTrue(printed.contains("ap2014"));
    }
}
