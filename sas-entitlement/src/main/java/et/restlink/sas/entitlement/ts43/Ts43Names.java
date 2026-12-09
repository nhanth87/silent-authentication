/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import java.util.Set;

/**
 * Names and codes of GSMA TS.43 v13.0 used by the entitlement surface. Each constant
 * names the clause or table it was read from.
 */
public final class Ts43Names {

    private Ts43Names() {
    }

    // ---- media types -------------------------------------------------------------------

    /** Clause 2.8.1, Figure 2: the EAP relay exchange. */
    public static final String MEDIA_EAP_RELAY = "application/vnd.gsma.eap-relay.v1.0+json";

    /** Clause 2.8.1, Figure 2 step 6: the XML configuration document. */
    public static final String MEDIA_XML = "text/vnd.wap.connectivity-xml";

    /** Clause 2.4 (request body) and clause 2.9.4 (JSON configuration document). */
    public static final String MEDIA_JSON = "application/json";

    /** Clause 2.8.1, Figure 2: the one field of a relay body. */
    public static final String RELAY_FIELD = "eap-relay-packet";

    // ---- applications ------------------------------------------------------------------

    /** Clause 2.3: Device and User Information. The only application this server offers. */
    public static final String APP_DEVICE_AND_USER_INFO = "ap2014";

    // ---- operations (clause 6.2, Table 27) ---------------------------------------------

    public static final String OP_ACQUIRE_TEMPORARY_TOKEN = "AcquireTemporaryToken";
    public static final String OP_GET_PHONE_NUMBER = "GetPhoneNumber";

    /**
     * Every value Table 27 lists for {@code operation}. One that is in this set but not
     * offered here is "known by the server but not supported" (clause 2.10, Table 13:
     * 405); one that is not in it is an invalid operation (clause 6.5.1, Table 38: 101).
     */
    public static final Set<String> KNOWN_OPERATIONS = Set.of("CheckEligibility", "ManageSubscription",
            "ManageService", "AcquireConfiguration", "AcquirePlan", OP_ACQUIRE_TEMPORARY_TOKEN,
            OP_GET_PHONE_NUMBER, "VerifyPhoneNumber", "GetSubscriberInfo");

    // ---- OperationResult (clause 6.5.1, Table 38) --------------------------------------

    public static final int RESULT_SUCCESS = 1;
    public static final int RESULT_GENERAL_ERROR = 100;
    public static final int RESULT_INVALID_OPERATION = 101;
    public static final int RESULT_INVALID_PARAMETER = 102;

    // ---- configuration parameters ------------------------------------------------------

    /** Clause 2.9.2: every APPLICATION characteristic carries its AppID. */
    public static final String PARM_APP_ID = "AppID";
    /** Clause 6.5.1, Table 38. */
    public static final String PARM_OPERATION_RESULT = "OperationResult";
    /** Clause 6.5.7, Table 48. */
    public static final String PARM_TEMPORARY_TOKEN = "TemporaryToken";
    public static final String PARM_TEMPORARY_TOKEN_EXPIRY = "TemporaryTokenExpiry";
    public static final String PARM_OPERATION_TARGETS = "OperationTargets";
    /** Clause 6.5.8, Table 49. */
    public static final String PARM_MSISDN = "MSISDN";

    // ---- protocol versions (clause 2.5) ------------------------------------------------

    /**
     * Lowest and highest major {@code entitlement_version} served. 13 is the version this
     * surface was written against; 10 is the oldest one the Google carrier onboarding
     * guide v2.0 says Android Telephony sends ("10.0 or 12.0").
     */
    public static final int MIN_ENTITLEMENT_MAJOR = 10;
    public static final int MAX_ENTITLEMENT_MAJOR = 13;
}
