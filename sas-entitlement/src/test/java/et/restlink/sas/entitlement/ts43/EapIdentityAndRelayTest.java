/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code EAP_ID} (GSMA TS.43 v13.0 clause 2.8.1, Figure 2; RFC 4187 §4.1.1.6) and the EAP
 * relay body {@code {"eap-relay-packet": "<base64>"}} of the same figure.
 */
class EapIdentityAndRelayTest {

    private static final String NAI = "0636010000000001@nai.epc.mnc001.mcc636.3gppnetwork.org";

    // ---- EAP_ID ------------------------------------------------------------------------

    @Test
    void thePermanentIdentityYieldsTheImsiAndIsKeptAsSent() {
        EapIdentity identity = EapIdentity.parse(NAI);
        assertEquals("636010000000001", identity.imsi());
        assertEquals("nai.epc.mnc001.mcc636.3gppnetwork.org", identity.realm());
        // RFC 4187 §7: the identity enters the master key as the peer sent it.
        assertArrayEquals(NAI.getBytes(StandardCharsets.UTF_8), identity.identity());
        assertFalse(identity.toString().contains("636010000000001"), "never printed");
    }

    @Test
    void onlyAPermanentEapAkaIdentityWithARealmIsUsable() {
        for (String bad : new String[] {
                null, "", " ", "636010000000001",                       // no leading 0, no realm
                "0636010000000001",                                     // no realm
                "0636010000000001@",                                    // empty realm
                "6636010000000001@nai.epc.mnc001.mcc636.3gppnetwork.org", // EAP-AKA' (RFC 5448 §3)
                "2pseudonym@nai.epc.mnc001.mcc636.3gppnetwork.org",     // pseudonym
                "063601000000000x@nai.epc.mnc001.mcc636.3gppnetwork.org",
                "0@nai.epc.mnc001.mcc636.3gppnetwork.org",
                "06360100000000012@nai.epc.mnc001.mcc636.3gppnetwork.org", // 16 digits
                "063601@nai.epc.mnc001.mcc636.3gppnetwork.org",         // shorter than MCC+MNC+1
                "0636010000000001@a@b", "0636010000000001@nai epc",
                "0636010000000001@" + "a".repeat(300)}) {
            assertNull(EapIdentity.parse(bad), String.valueOf(bad));
        }
    }

    @Test
    void theHomeNetworkIsCheckedInTheImsiAndInTheRealm() {
        Set<EapIdentity.Plmn> home = EapIdentity.Plmn.parseList("636-01");
        assertTrue(EapIdentity.parse(NAI).belongsTo(home));
        // Another operator's subscriber.
        assertFalse(EapIdentity.parse("0655010000000001@nai.epc.mnc001.mcc655.3gppnetwork.org").belongsTo(home));
        // Our IMSI under another network's realm, and a realm that names no network.
        assertFalse(EapIdentity.parse("0636010000000001@nai.epc.mnc001.mcc655.3gppnetwork.org").belongsTo(home));
        assertFalse(EapIdentity.parse("0636010000000001@example.org").belongsTo(home));
        // No home network configured (lab): nothing to check against.
        assertTrue(EapIdentity.parse("0655010000000001@nai.epc.mnc001.mcc655.3gppnetwork.org")
                .belongsTo(Set.of()));
        // A three-digit MNC is not a prefix match of a two-digit one.
        Set<EapIdentity.Plmn> threeDigit = EapIdentity.Plmn.parseList("310-150, 636-01");
        assertTrue(EapIdentity.parse("0310150123456789@nai.epc.mnc150.mcc310.3gppnetwork.org")
                .belongsTo(threeDigit));
        assertFalse(EapIdentity.parse("0310150123456789@nai.epc.mnc015.mcc310.3gppnetwork.org")
                .belongsTo(threeDigit));
        assertThrows(IllegalArgumentException.class, () -> EapIdentity.Plmn.parseList("63601"));
        assertThrows(IllegalArgumentException.class, () -> EapIdentity.Plmn.parseList("636-1"));
    }

    // ---- relay body --------------------------------------------------------------------

    @Test
    void aPacketTravelsAsOneBase64Field() {
        byte[] packet = {1, 7, 0, 8, 23, 1, 0, 0};
        String body = EapRelay.encode(packet);
        assertEquals("{\"eap-relay-packet\":\"" + Base64.getEncoder().encodeToString(packet) + "\"}", body);
        assertArrayEquals(packet, EapRelay.decode(body));
        assertArrayEquals(packet, EapRelay.decode("{ \"eap-relay-packet\" : \"AQcACBcBAAA=\" }"));
    }

    @Test
    void anythingElseIsNotARelayBody() {
        for (String bad : List.of("", "null", "[]", "{}", "{\"eap-relay-packet\":1}",
                "{\"eap-relay-packet\":\"\"}", "{\"eap-relay-packet\":\"not base64!\"}",
                "{\"eap-relay-packet\":\"AQcACBcBAAA=\",\"extra\":1}",
                "{\"eap-relay-packet\":\"AQcACBcBAAA=\",\"eap-relay-packet\":\"AQcACBcBAAA=\"}",
                "{\"eap-relay-packet\":\"AQcACBcBAAA=\"} trailing",
                "{\"eap-relay-packet\":\"" + "A".repeat(200_000) + "\"}")) {
            assertThrows(EapRelay.MalformedException.class, () -> EapRelay.decode(bad),
                    bad.length() > 80 ? "oversized" : bad);
        }
        assertThrows(EapRelay.MalformedException.class, () -> EapRelay.decode(null));
    }
}
