/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * CAMARA Number Verification v2 device side. Java 8 / Android minSdk 24.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The Android canonical carrier id of every active SIM — the eligibility input
 * of the SIM-based path. The app sends the list to the Aggregator
 * ({@code carrier_ids}); the Aggregator answers with a credential request or a
 * fallback before the user has seen anything.
 *
 * <p>Source: CAMARA Number Verification r4.2 "Operator Token Acquisition"
 * companion guide, Step 1.1 ({@code activeCarrierIds()}), restated here with
 * reflection because this artifact compiles without {@code android.jar}:</p>
 * <pre>
 *  level &lt; Q (29)   TelephonyManager.getSimCarrierId()            the default SIM only
 *  level = Q        slots = TelephonyManager.getPhoneCount()
 *  level &gt;= R (30)  slots = TelephonyManager.getActiveModemCount()
 *  each slot        SubscriptionManager.getSubscriptionId(slot)   skip when not valid
 *                   createForSubscriptionId(subId).getSimCarrierId()
 *  result           distinct ids, UNKNOWN_CARRIER_ID left out
 * </pre>
 *
 * <p><strong>No permission, no identifier.</strong> A carrier id names an
 * operator, not a subscriber, and none of these calls needs a runtime
 * permission per the guide (section 7). The SDK reads no IMSI, ICCID or number.</p>
 *
 * <p><strong>One addition to the guide.</strong> When the slot walk yields
 * nothing — for instance because the per-slot lookup is not there on this
 * platform level — the default SIM's carrier id is reported, the one call
 * Android's own "Implement phone number verification" page makes on every
 * level. Reporting no SIM at all would send every such device to OTP.</p>
 *
 * <p><strong>Never throws.</strong> Any failure — no context, no telephony
 * service, a {@code SecurityException} on a ROM that disagrees with the guide —
 * is an empty list: the Aggregator then answers with its fallback. The ids are
 * eligibility hints only; which SIM is used is decided by the user on the OS
 * consent sheet and reported inside the token, not here (guide, Step 1.4).</p>
 */
public final class CarrierIds {

    private static final String CTX = "android.content.Context";
    private static final String TM = "android.telephony.TelephonyManager";
    private static final String SM = "android.telephony.SubscriptionManager";
    private static final String TELEPHONY_SERVICE = "phone";

    /** A phone has one to three SIM slots; a larger count is a broken answer, not a loop bound. */
    static final int MAX_SLOTS = 8;

    /** Looks a slot's subscription up; the seam the unit tests replace. */
    interface Subscriptions {

        /** @return the valid subscription id of {@code slot}, or null when there is none */
        Integer subscriptionId(Object context, int slot);
    }

    /** The framework's static calls, by name. */
    static final Subscriptions PLATFORM = new Subscriptions() {
        @Override
        public Integer subscriptionId(Object context, int slot) {
            Object id = callStatic(SM, "getSubscriptionId", new Object[] {slot});
            if (!(id instanceof Integer)) {
                return null;
            }
            Object valid = callStatic(SM, "isValidSubscriptionId", new Object[] {id});
            return Boolean.TRUE.equals(valid) ? (Integer) id : null;
        }
    };

    private CarrierIds() {
    }

    /**
     * @param context an {@code android.content.Context}; typed {@code Object}
     *                because this module compiles without {@code android.jar}
     * @return the distinct carrier ids of the active SIMs, in slot order; empty
     *         when none can be read. Unmodifiable. Never null, never an exception.
     */
    public static List<Integer> active(Object context) {
        return active(context,
                CellularBearer.intConstant("android.os.Build$VERSION", "SDK_INT", 0), PLATFORM);
    }

    /** Same, for an explicit platform level and subscription lookup. */
    static List<Integer> active(Object context, int level, Subscriptions subscriptions) {
        try {
            return Collections.unmodifiableList(read(context, level, subscriptions));
        } catch (Throwable anything) {
            // A broken ROM or lookup must cost the user the silent path, not the app.
            return Collections.emptyList();
        }
    }

    private static List<Integer> read(Object context, int level, Subscriptions subscriptions) {
        List<Integer> ids = new ArrayList<Integer>();
        Object telephony = CellularBearer.call(context, CTX, "getSystemService",
                new Class<?>[] {String.class}, new Object[] {TELEPHONY_SERVICE});
        if (telephony == null) {
            return ids;
        }
        int unknown = CellularBearer.intConstant(TM, "UNKNOWN_CARRIER_ID", -1);
        // Level numbers are read from the framework; the literals serve off-device only.
        int q = CellularBearer.intConstant("android.os.Build$VERSION_CODES", "Q", 29);
        int r = CellularBearer.intConstant("android.os.Build$VERSION_CODES", "R", 30);
        if (level >= q) {
            Object slots = CellularBearer.call(telephony, TM,
                    level >= r ? "getActiveModemCount" : "getPhoneCount",
                    new Class<?>[0], new Object[0]);
            int count = slots instanceof Integer ? Math.min(((Integer) slots).intValue(), MAX_SLOTS) : 0;
            for (int slot = 0; slot < count; slot++) {
                Integer subscription = subscriptions.subscriptionId(context, slot);
                if (subscription == null) {
                    continue;
                }
                Object perSim = CellularBearer.call(telephony, TM, "createForSubscriptionId",
                        new Class<?>[] {int.class}, new Object[] {subscription});
                add(ids, carrierId(perSim), unknown);
            }
        }
        if (ids.isEmpty()) {
            add(ids, carrierId(telephony), unknown);
        }
        return ids;
    }

    private static Object carrierId(Object telephony) {
        return CellularBearer.call(telephony, TM, "getSimCarrierId", new Class<?>[0], new Object[0]);
    }

    private static void add(List<Integer> ids, Object carrierId, int unknown) {
        if (carrierId instanceof Integer && ((Integer) carrierId).intValue() != unknown
                && !ids.contains(carrierId)) {
            ids.add((Integer) carrierId);
        }
    }

    /** A static framework call taking ints; null when the class or method is not there. */
    private static Object callStatic(String owner, String method, Object[] args) {
        try {
            Class<?>[] types = new Class<?>[args.length];
            for (int k = 0; k < args.length; k++) {
                types[k] = int.class;
            }
            Method m = Class.forName(owner).getMethod(method, types);
            return m.invoke(null, args);
        } catch (Throwable notOnThisPlatform) {
            return null;
        }
    }
}
