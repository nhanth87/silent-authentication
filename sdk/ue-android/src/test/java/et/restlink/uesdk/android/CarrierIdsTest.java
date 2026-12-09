/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * Tests: permission-free carrier ids for the SIM-based path — API-level
 * branches, dual SIM, and that nothing ever reaches the caller as an exception.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import android.telephony.SubscriptionManager;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CarrierIdsTest {

    private static final int API_28 = 28;
    private static final int API_29 = 29;
    private static final int API_30 = 30;

    /** Stands in for android.telephony.TelephonyManager; found by method name. */
    public static final class FakeTelephony {
        int carrierId = -1;
        int activeModems = -1;
        int phones = -1;
        boolean refuses;
        final Map<Integer, FakeTelephony> perSubscription = new HashMap<Integer, FakeTelephony>();
        int modemCountCalls;
        int phoneCountCalls;

        public int getSimCarrierId() {
            if (refuses) {
                throw new SecurityException("no carrier id for you");
            }
            return carrierId;
        }

        public int getActiveModemCount() {
            modemCountCalls++;
            return activeModems;
        }

        public int getPhoneCount() {
            phoneCountCalls++;
            return phones;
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

    private static FakeTelephony sim(int carrierId) {
        FakeTelephony tm = new FakeTelephony();
        tm.carrierId = carrierId;
        return tm;
    }

    @AfterEach
    void clearSlots() {
        SubscriptionManager.SLOTS.clear();
    }

    @Test
    void belowApi29OnlyTheDefaultSimIsRead() {
        FakeTelephony tm = sim(1839);
        tm.activeModems = 2;
        assertEquals(Collections.singletonList(1839),
                CarrierIds.active(new FakeContext(tm), API_28, CarrierIds.PLATFORM));
        assertEquals(0, tm.modemCountCalls + tm.phoneCountCalls, "no slot walk below API 29");
    }

    @Test
    void anUnknownCarrierIsNotReported() {
        assertTrue(CarrierIds.active(new FakeContext(sim(-1)), API_28, CarrierIds.PLATFORM).isEmpty());
    }

    @Test
    void dualSimReportsOneIdPerSlotOnApi30() {
        FakeTelephony tm = sim(1839);
        tm.activeModems = 2;
        tm.perSubscription.put(7, sim(1839));
        tm.perSubscription.put(9, sim(1840));
        SubscriptionManager.SLOTS.put(0, 7);
        SubscriptionManager.SLOTS.put(1, 9);

        assertEquals(Arrays.asList(1839, 1840),
                CarrierIds.active(new FakeContext(tm), API_30, CarrierIds.PLATFORM));
        assertEquals(1, tm.modemCountCalls);
        assertEquals(0, tm.phoneCountCalls, "API 30 counts modems, not phones");
    }

    @Test
    void api29CountsPhones() {
        FakeTelephony tm = sim(1839);
        tm.phones = 2;
        tm.perSubscription.put(7, sim(1839));
        tm.perSubscription.put(9, sim(1840));
        SubscriptionManager.SLOTS.put(0, 7);
        SubscriptionManager.SLOTS.put(1, 9);

        assertEquals(Arrays.asList(1839, 1840),
                CarrierIds.active(new FakeContext(tm), API_29, CarrierIds.PLATFORM));
        assertEquals(1, tm.phoneCountCalls);
        assertEquals(0, tm.modemCountCalls);
    }

    @Test
    void twoSimsOfOneCarrierAreReportedOnce() {
        FakeTelephony tm = sim(1839);
        tm.activeModems = 2;
        tm.perSubscription.put(7, sim(1839));
        tm.perSubscription.put(9, sim(1839));
        SubscriptionManager.SLOTS.put(0, 7);
        SubscriptionManager.SLOTS.put(1, 9);

        assertEquals(Collections.singletonList(1839),
                CarrierIds.active(new FakeContext(tm), API_30, CarrierIds.PLATFORM));
    }

    @Test
    void anEmptySlotAndAnUnknownCarrierAreSkipped() {
        FakeTelephony tm = sim(-1);
        tm.activeModems = 3;
        tm.perSubscription.put(9, sim(1840));
        tm.perSubscription.put(11, sim(-1));
        SubscriptionManager.SLOTS.put(1, 9);      // slot 0 has no subscription
        SubscriptionManager.SLOTS.put(2, 11);     // slot 2: a SIM Android cannot name

        assertEquals(Collections.singletonList(1840),
                CarrierIds.active(new FakeContext(tm), API_30, CarrierIds.PLATFORM));
    }

    @Test
    void whenSlotsCannotBeWalkedTheDefaultSimIsStillReported() {
        // A platform level where the per-slot lookup is not there: the id of the
        // default SIM is better than telling the Aggregator "no SIM".
        FakeTelephony tm = sim(1839);
        tm.activeModems = 2;
        CarrierIds.Subscriptions absent = new CarrierIds.Subscriptions() {
            @Override
            public Integer subscriptionId(Object context, int slot) {
                return null;
            }
        };
        assertEquals(Collections.singletonList(1839),
                CarrierIds.active(new FakeContext(tm), API_30, absent));
    }

    @Test
    void anAbsurdSlotCountIsBounded() {
        FakeTelephony tm = sim(1839);
        tm.activeModems = Integer.MAX_VALUE;
        final int[] asked = new int[1];
        CarrierIds.Subscriptions counting = new CarrierIds.Subscriptions() {
            @Override
            public Integer subscriptionId(Object context, int slot) {
                asked[0]++;
                return null;
            }
        };
        CarrierIds.active(new FakeContext(tm), API_30, counting);
        assertTrue(asked[0] <= CarrierIds.MAX_SLOTS, "walked " + asked[0] + " slots");
    }

    @Test
    void nothingEverReachesTheCaller() {
        FakeTelephony refusing = sim(1839);
        refusing.refuses = true;
        assertTrue(CarrierIds.active(null).isEmpty(), "no context");
        assertTrue(CarrierIds.active(new Object()).isEmpty(), "not a context");
        assertTrue(CarrierIds.active(new FakeContext(null)).isEmpty(), "no telephony service");
        assertTrue(CarrierIds.active(new FakeContext("not a telephony manager")).isEmpty());
        assertTrue(CarrierIds.active(new FakeContext(refusing)).isEmpty(), "SecurityException");
        FakeTelephony dual = sim(1839);
        dual.activeModems = 2;
        assertTrue(CarrierIds.active(new FakeContext(dual), API_30, new CarrierIds.Subscriptions() {
            @Override
            public Integer subscriptionId(Object context, int slot) {
                throw new IllegalStateException("broken ROM");
            }
        }).isEmpty(), "a throwing lookup yields no ids, not an exception");
    }

    @Test
    void offDeviceThePublicEntryUsesTheDefaultSim() {
        // No android.os.Build on the JVM: the level reads as 0, the oldest branch.
        assertEquals(Collections.singletonList(1839), CarrierIds.active(new FakeContext(sim(1839))));
    }

    @Test
    void theListCannotBeModified() {
        List<Integer> ids = CarrierIds.active(new FakeContext(sim(1839)));
        assertThrows(UnsupportedOperationException.class, () -> ids.add(1));
    }
}
