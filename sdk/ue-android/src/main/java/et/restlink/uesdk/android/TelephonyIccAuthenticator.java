/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * CAMARA Number Verification v2 device side. Java 8 / Android minSdk 24.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Arrays;

/**
 * The USIM of the handset behind {@link IccAuthenticator}, through
 * {@code android.telephony.TelephonyManager} (by reflection: this module compiles
 * without {@code android.jar}, like {@link CarrierIds} and {@link CellularBearer}).
 *
 * <h2>The calls</h2>
 * <pre>
 *  Context.getSystemService("phone")                       → TelephonyManager
 *  [createForSubscriptionId(subId)]                         → the chosen SIM (dual SIM)
 *  getSubscriberId()                                        → IMSI
 *  getIccAuthentication(APPTYPE_USIM, AUTHTYPE_EAP_AKA,
 *                       base64(L RAND | RAND | L AUTN | AUTN)) → base64 response, or null
 * </pre>
 * Constants: {@code APPTYPE_USIM} = 2 and {@code AUTHTYPE_EAP_AKA} = 129, from the
 * Android reference page of {@code TelephonyManager}; read from the framework at run
 * time, the literals serve off-device only. The reference documents the data argument
 * as base64 of the challenge of 3GPP TS 31.102 §7.1.2, and a null return for, among
 * others, "Authentication error, incorrect MAC".
 *
 * <h2>Data and response (3GPP TS 31.102 V17.18.0 §7.1.2.1, 3G security context)</h2>
 * <pre>
 *  command  L(RAND)=16 | RAND | L(AUTN)=16 | AUTN
 *  success  'DB' | L(RES) | RES | L(CK) | CK | L(IK) | IK [ | L(Kc)=8 | Kc ]
 *  sync     'DC' | L(AUTS)=14 | AUTS
 * </pre>
 * A null answer is reported as {@link AkaResult#authenticationRejected()}: the
 * platform folds the card's '98 62' (incorrect MAC) and other refusals into null, and
 * none of them may authenticate. Any other shape is an {@link IOException}.
 *
 * <h2>Who may call it</h2>
 * Both calls need carrier privileges for the SIM (the operator lists the app's
 * signing certificate in the SIM's access rules, ARA-M or ARF) or a permission only
 * system apps hold. Without them the platform throws {@code SecurityException}, which
 * arrives here as an {@link IOException} saying so.
 *
 * <p>Never logs; never puts RAND, AUTN, RES, CK, IK, AUTS or the IMSI in a message.</p>
 */
public final class TelephonyIccAuthenticator implements IccAuthenticator {

    private static final String CTX = "android.content.Context";
    private static final String TM = "android.telephony.TelephonyManager";
    private static final String TELEPHONY_SERVICE = "phone";

    /** {@code TelephonyManager.APPTYPE_USIM} (Android reference: 2). */
    static final int APPTYPE_USIM = CellularBearer.intConstant(TM, "APPTYPE_USIM", 2);
    /** {@code TelephonyManager.AUTHTYPE_EAP_AKA} (Android reference: 129, 0x81). */
    static final int AUTHTYPE_EAP_AKA = CellularBearer.intConstant(TM, "AUTHTYPE_EAP_AKA", 129);

    /** TS 31.102 §7.1.2.1: "Successful 3G authentication" tag. */
    static final int TAG_SUCCESS = 0xDB;
    /** TS 31.102 §7.1.2.1: "Synchronisation failure" tag. */
    static final int TAG_SYNC_FAILURE = 0xDC;
    /** TS 31.102 §7.1.2.1: Kc, when the card returns it, is 8 octets. */
    static final int KC_LEN = 8;

    private final Object context;
    /** Null for the default subscription. */
    private final Integer subscriptionId;

    private TelephonyIccAuthenticator(Object context, Integer subscriptionId) {
        this.context = context;
        this.subscriptionId = subscriptionId;
    }

    /**
     * @param context an {@code android.content.Context}, typed {@code Object} because this
     *                module compiles without {@code android.jar}
     */
    public static TelephonyIccAuthenticator forDefaultSubscription(Object context) {
        return new TelephonyIccAuthenticator(context, null);
    }

    /** The SIM of {@code subscriptionId} (dual SIM: {@code createForSubscriptionId}). */
    public static TelephonyIccAuthenticator forSubscription(Object context, int subscriptionId) {
        return new TelephonyIccAuthenticator(context, subscriptionId);
    }

    /**
     * The SIM's home network, {@code [mcc, mnc]}, from {@code TelephonyManager.getSimOperator()}
     * (MCC + MNC of the SIM, 5 or 6 digits; readable without any permission); null when there is
     * no SIM or the value is not 5 or 6 digits.
     */
    public String[] homeNetwork() throws IOException {
        Object op = invoke(telephony(), "getSimOperator", new Class<?>[0], new Object[0]);
        if (!(op instanceof String) || !((String) op).matches("[0-9]{5,6}")) {
            return null;
        }
        String s = (String) op;
        return new String[] {s.substring(0, 3), s.substring(3)};
    }

    @Override
    public String subscriberId() throws IOException {
        Object imsi = invoke(telephony(), "getSubscriberId", new Class<?>[0], new Object[0]);
        return imsi instanceof String && !((String) imsi).isEmpty() ? (String) imsi : null;
    }

    @Override
    public AkaResult authenticate(byte[] rand, byte[] autn) throws IOException {
        if (rand == null || rand.length != 16 || autn == null || autn.length != 16) {
            throw new IllegalArgumentException("RAND and AUTN are 16 octets each");
        }
        byte[] data = new byte[34];
        data[0] = 16;
        System.arraycopy(rand, 0, data, 1, 16);
        data[17] = 16;
        System.arraycopy(autn, 0, data, 18, 16);
        Object answer = invoke(telephony(), "getIccAuthentication",
                new Class<?>[] {int.class, int.class, String.class},
                new Object[] {APPTYPE_USIM, AUTHTYPE_EAP_AKA, Ts43TokenSource.base64Encode(data)});
        Arrays.fill(data, (byte) 0);
        if (answer == null) {
            return AkaResult.authenticationRejected();
        }
        if (!(answer instanceof String)) {
            throw new IOException("getIccAuthentication returned something that is not text");
        }
        byte[] response;
        try {
            response = Ts43TokenSource.base64Decode((String) answer);
        } catch (IOException e) {
            throw new IOException("the SIM's AKA answer is not base64");
        }
        try {
            return parse(response);
        } finally {
            Arrays.fill(response, (byte) 0);
        }
    }

    /** TS 31.102 §7.1.2.1, response cases 1 and 2 of the 3G security context. */
    static AkaResult parse(byte[] r) throws IOException {
        if (r.length < 2) {
            throw new IOException("the SIM's AKA answer is too short");
        }
        int tag = r[0] & 0xff;
        int p = 1;
        if (tag == TAG_SYNC_FAILURE) {
            byte[] auts = field(r, p);
            if (auts.length != AkaResult.AUTS_LEN || p + 1 + auts.length != r.length) {
                throw new IOException("the SIM's synchronisation failure is malformed");
            }
            return AkaResult.synchronisationFailure(auts);
        }
        if (tag != TAG_SUCCESS) {
            throw new IOException("the SIM's AKA answer has an unknown tag");
        }
        byte[] res = field(r, p);
        p += 1 + res.length;
        byte[] ck = field(r, p);
        p += 1 + ck.length;
        byte[] ik = field(r, p);
        p += 1 + ik.length;
        if (p != r.length) {
            byte[] kc = field(r, p); // present iff service n°27 is available; not used here
            p += 1 + kc.length;
            if (kc.length != KC_LEN || p != r.length) {
                throw new IOException("the SIM's AKA answer has trailing data");
            }
        }
        if (res.length < AkaResult.RES_MIN || res.length > AkaResult.RES_MAX
                || ck.length != AkaResult.KEY_LEN || ik.length != AkaResult.KEY_LEN) {
            throw new IOException("the SIM's AKA answer has a RES, CK or IK of the wrong length");
        }
        return AkaResult.success(res, ck, ik);
    }

    /** One length-prefixed field at {@code p}. */
    private static byte[] field(byte[] r, int p) throws IOException {
        if (p >= r.length || p + 1 + (r[p] & 0xff) > r.length) {
            throw new IOException("the SIM's AKA answer is truncated");
        }
        return Arrays.copyOfRange(r, p + 1, p + 1 + (r[p] & 0xff));
    }

    private Object telephony() throws IOException {
        if (context == null) {
            throw new IOException("no Android context: the SIM cannot be reached");
        }
        Object tm = invoke(context, CTX, "getSystemService", new Class<?>[] {String.class},
                new Object[] {TELEPHONY_SERVICE});
        if (tm != null && subscriptionId != null) {
            tm = invoke(tm, "createForSubscriptionId", new Class<?>[] {int.class}, new Object[] {subscriptionId});
        }
        if (tm == null) {
            throw new IOException("no telephony service for the chosen SIM");
        }
        return tm;
    }

    private static Object invoke(Object target, String method, Class<?>[] types, Object[] args) throws IOException {
        return invoke(target, TM, method, types, args);
    }

    /**
     * Calls {@code method} as the framework class {@code owner} declares it, or on the
     * target's own class (fakes, renamed holders). Unlike {@link CellularBearer#call} it
     * keeps the reason of a refusal: a missing carrier privilege must be reported as such.
     */
    private static Object invoke(Object target, String owner, String method, Class<?>[] types, Object[] args)
            throws IOException {
        Method m = resolve(target, owner, method, types);
        if (m == null) {
            throw new IOException("TelephonyManager." + method + " is not available on this device");
        }
        try {
            m.setAccessible(true);
            return m.invoke(target, args);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof SecurityException) {
                throw new IOException("TelephonyManager." + method
                        + " refused: the app holds no carrier privilege for this SIM");
            }
            if (cause instanceof UnsupportedOperationException) {
                throw new IOException("TelephonyManager." + method + " is not supported on this device");
            }
            throw new IOException("TelephonyManager." + method + " failed");
        } catch (IllegalAccessException | RuntimeException e) {
            throw new IOException("TelephonyManager." + method + " could not be called");
        }
    }

    private static Method resolve(Object target, String owner, String method, Class<?>[] types) {
        try {
            Class<?> declared = Class.forName(owner);
            if (declared.isInstance(target)) {
                return declared.getMethod(method, types);
            }
        } catch (Throwable ownerAbsent) {
            // a JVM test, or a ROM without the class under that name: look on the target
        }
        try {
            return target.getClass().getMethod(method, types);
        } catch (Throwable absent) {
            return null;
        }
    }

    @Override
    public String toString() {
        return "TelephonyIccAuthenticator[" + (subscriptionId == null ? "default subscription"
                : "subscription " + subscriptionId) + "]";
    }
}
