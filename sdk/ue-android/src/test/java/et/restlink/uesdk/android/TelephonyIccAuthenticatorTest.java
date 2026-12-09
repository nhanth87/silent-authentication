/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * Tests: TelephonyIccAuthenticator — the AUTHENTICATE data and response formats of
 * 3GPP TS 31.102 §7.1.2.1 through TelephonyManager (reflection), the missing carrier
 * privilege, and every malformed answer.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TelephonyIccAuthenticatorTest {

    /** Stands in for android.telephony.TelephonyManager; found by method name. */
    public static final class FakeTelephony {
        String answer;
        RuntimeException refusal;
        String imsi = "655010000000001";
        RuntimeException imsiRefusal;
        int appType = -1;
        int authType = -1;
        String data;
        final Map<Integer, FakeTelephony> perSubscription = new HashMap<Integer, FakeTelephony>();

        public String getIccAuthentication(int appType, int authType, String data) {
            this.appType = appType;
            this.authType = authType;
            this.data = data;
            if (refusal != null) {
                throw refusal;
            }
            return answer;
        }

        public String getSubscriberId() {
            if (imsiRefusal != null) {
                throw imsiRefusal;
            }
            return imsi;
        }

        String simOperator = "65501";

        public String getSimOperator() {
            return simOperator;
        }

        public Object createForSubscriptionId(int subscriptionId) {
            return perSubscription.get(subscriptionId);
        }
    }

    /** Stands in for android.content.Context. */
    public static final class FakeContext {
        final Object telephony;

        FakeContext(Object telephony) {
            this.telephony = telephony;
        }

        public Object getSystemService(String name) {
            return "phone".equals(name) ? telephony : null;
        }
    }

    static final byte[] RAND = range(0x10, 16);
    static final byte[] AUTN = range(0x40, 16);
    static final byte[] RES = range(0x70, 8);
    static final byte[] CK = range(0x80, 16);
    static final byte[] IK = range(0xa0, 16);
    static final byte[] AUTS = range(0xc0, 14);

    static byte[] range(int start, int n) {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++) {
            b[i] = (byte) (start + i);
        }
        return b;
    }

    static byte[] cat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) {
            n += p.length;
        }
        byte[] out = new byte[n];
        int o = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, o, p.length);
            o += p.length;
        }
        return out;
    }

    static String b64(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    static byte[] one(int v) {
        return new byte[] {(byte) v};
    }

    FakeTelephony tm = new FakeTelephony();
    TelephonyIccAuthenticator sim = TelephonyIccAuthenticator.forDefaultSubscription(new FakeContext(tm));

    @Test
    void theHomeNetworkComesFromTheSimOperator() throws IOException {
        // getSimOperator: MCC+MNC of the SIM, readable without any permission.
        assertArrayEquals(new String[] {"655", "01"}, sim.homeNetwork());
        tm.simOperator = "310260";
        assertArrayEquals(new String[] {"310", "260"}, sim.homeNetwork());
        tm.simOperator = "";
        assertNull(sim.homeNetwork(), "no SIM");
        tm.simOperator = "65a01";
        assertNull(sim.homeNetwork(), "not digits");
    }

    @Test
    void successIsDbWithResCkIk() throws IOException {
        tm.answer = b64(cat(one(0xDB), one(8), RES, one(16), CK, one(16), IK));
        IccAuthenticator.AkaResult r = sim.authenticate(RAND, AUTN);

        assertEquals(IccAuthenticator.AkaResult.Kind.SUCCESS, r.kind());
        assertArrayEquals(RES, r.res());
        assertArrayEquals(CK, r.ck());
        assertArrayEquals(IK, r.ik());
        assertEquals(2, tm.appType, "APPTYPE_USIM");
        assertEquals(129, tm.authType, "AUTHTYPE_EAP_AKA");
        assertArrayEquals(cat(one(16), RAND, one(16), AUTN), Base64.getDecoder().decode(tm.data),
                "TS 31.102 7.1.2.1: L(RAND) RAND L(AUTN) AUTN, base64");
    }

    @Test
    void successWithTheOptionalKcIsAccepted() throws IOException {
        tm.answer = b64(cat(one(0xDB), one(8), RES, one(16), CK, one(16), IK, one(8), range(0xe0, 8)));
        assertEquals(IccAuthenticator.AkaResult.Kind.SUCCESS, sim.authenticate(RAND, AUTN).kind());
    }

    @Test
    void synchronisationFailureIsDcWithAuts() throws IOException {
        tm.answer = b64(cat(one(0xDC), one(14), AUTS));
        IccAuthenticator.AkaResult r = sim.authenticate(RAND, AUTN);
        assertEquals(IccAuthenticator.AkaResult.Kind.SYNCHRONISATION_FAILURE, r.kind());
        assertArrayEquals(AUTS, r.auts());
    }

    @Test
    void nullIsTheCardRejectingAutn() throws IOException {
        tm.answer = null;
        assertEquals(IccAuthenticator.AkaResult.Kind.AUTHENTICATION_REJECTED, sim.authenticate(RAND, AUTN).kind());
    }

    @Test
    void noCarrierPrivilegeIsAnIoExceptionThatSaysSo() {
        tm.refusal = new SecurityException("uid 10123 does not have carrier privileges");
        IOException e = assertThrows(IOException.class, () -> sim.authenticate(RAND, AUTN));
        assertTrue(e.getMessage().contains("carrier privilege"), e.getMessage());
        tm.refusal = new UnsupportedOperationException("no FEATURE_TELEPHONY_SUBSCRIPTION");
        assertThrows(IOException.class, () -> sim.authenticate(RAND, AUTN));
    }

    @Test
    void malformedAnswersAreIoExceptions() {
        String[] bad = {
            "not base64!",
            b64(cat(one(0x9F), one(8), RES)),                          // unknown tag
            b64(cat(one(0xDB), one(8), RES, one(16), CK, one(16))),     // IK missing
            b64(cat(one(0xDB), one(3), range(0, 3), one(16), CK, one(16), IK)), // RES too short
            b64(cat(one(0xDB), one(8), RES, one(15), range(0, 15), one(16), IK)), // CK not 16
            b64(cat(one(0xDC), one(13), range(0, 13))),                 // AUTS not 14
            b64(cat(one(0xDC), one(14), range(0, 10))),                 // truncated
            b64(cat(one(0xDB), one(8), RES, one(16), CK, one(16), IK, one(7))), // trailing junk
            "",
        };
        for (String answer : bad) {
            tm.answer = answer;
            IOException e = assertThrows(IOException.class, () -> sim.authenticate(RAND, AUTN), answer);
            assertFalse(e.getMessage().contains(answer.isEmpty() ? "\u0000" : answer), "no raw answer in the message");
        }
    }

    @Test
    void wrongChallengeLengthsAreRefusedBeforeTheCard() {
        assertThrows(IllegalArgumentException.class, () -> sim.authenticate(new byte[15], AUTN));
        assertThrows(IllegalArgumentException.class, () -> sim.authenticate(RAND, null));
        assertNull(tm.data, "the card was not asked");
    }

    @Test
    void subscriberIdNeedsThePrivilegeToo() throws IOException {
        assertEquals("655010000000001", sim.subscriberId());
        tm.imsi = null;
        assertNull(sim.subscriberId(), "no SIM / not ready");
        tm.imsiRefusal = new SecurityException("getSubscriberId: no carrier privileges");
        IOException e = assertThrows(IOException.class, sim::subscriberId);
        assertTrue(e.getMessage().contains("carrier privilege"), e.getMessage());
    }

    @Test
    void aChosenSubscriptionIsAskedThroughItsOwnTelephonyManager() throws IOException {
        FakeTelephony second = new FakeTelephony();
        second.imsi = "655010000000002";
        second.answer = b64(cat(one(0xDC), one(14), AUTS));
        tm.perSubscription.put(5, second);
        TelephonyIccAuthenticator slot = TelephonyIccAuthenticator.forSubscription(new FakeContext(tm), 5);
        assertEquals("655010000000002", slot.subscriberId());
        assertEquals(IccAuthenticator.AkaResult.Kind.SYNCHRONISATION_FAILURE, slot.authenticate(RAND, AUTN).kind());
        assertNull(tm.data, "the default subscription was not asked");

        TelephonyIccAuthenticator missing = TelephonyIccAuthenticator.forSubscription(new FakeContext(tm), 9);
        assertThrows(IOException.class, () -> missing.authenticate(RAND, AUTN));
    }

    @Test
    void noTelephonyServiceIsAnIoException() {
        TelephonyIccAuthenticator none = TelephonyIccAuthenticator.forDefaultSubscription(new FakeContext(null));
        assertThrows(IOException.class, () -> none.authenticate(RAND, AUTN));
        assertThrows(IOException.class, none::subscriberId);
        assertThrows(IOException.class, () -> TelephonyIccAuthenticator.forDefaultSubscription(null).subscriberId());
    }

    @Test
    void toStringNamesNoIdentifier() throws IOException {
        TelephonyIccAuthenticator slot = TelephonyIccAuthenticator.forSubscription(new FakeContext(tm), 5);
        assertFalse(slot.toString().contains("655010000000001"));
        assertTrue(slot.toString().contains("5"), slot.toString());
        assertFalse(Arrays.asList(sim.toString().split("")).isEmpty());
    }
}
