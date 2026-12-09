/*
 * Test-only stand-in for the Android framework class. Lives under src/test, so it
 * is never compiled into the jar and never reaches a device.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package android.telephony;

import java.util.HashMap;
import java.util.Map;

/**
 * Carries only the two static calls {@code CarrierIds} makes, so the JVM tests
 * can drive the reflective path the way a device would: by class name, with no
 * instance. The slot table is set by each test and cleared after it.
 */
public final class SubscriptionManager {

    /** slot index -> subscription id; a missing slot answers the invalid id. */
    public static final Map<Integer, Integer> SLOTS = new HashMap<Integer, Integer>();

    /** What the framework answers for a slot with no subscription. */
    public static final int INVALID_SUBSCRIPTION_ID = -1;

    private SubscriptionManager() {
    }

    public static int getSubscriptionId(int slotIndex) {
        Integer id = SLOTS.get(slotIndex);
        return id == null ? INVALID_SUBSCRIPTION_ID : id.intValue();
    }

    public static boolean isValidSubscriptionId(int subscriptionId) {
        return subscriptionId > INVALID_SUBSCRIPTION_ID;
    }
}
