/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * Tests: SIM-based path on Android (Digital Credentials API) — the request
 * envelope built from the Aggregator's answer, its fallback answer, and the
 * strict extraction of the SD-JWT from the OS response.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DigitalCredentialTest {

    private static final String JWT = "eyJhbGciOiJFUzI1NiIsIng1YyI6WyJNSUlCIl19.eyJub25jZSI6Im4tMSJ9.c2lnbmF0dXJl";
    private static final String SD_JWT = "eyJpc3MiOiJUZWxlcGhvbnkifQ.eyJ2Y3QiOiJ4In0.c2ln~eyJiaW5kaW5nIjoxfQ.a2I";
    private static final String NONCE = "n-0S6_WzA2Mj";

    private static final String CREDENTIAL = "{\n"
            + "  \"id\": \"aggregator1\",\n"
            + "  \"format\": \"dc-authorization+sd-jwt\",\n"
            + "  \"meta\": {\n"
            + "    \"vct_values\": [\"number-verification/device-phone-number/ts43\"],\n"
            + "    \"credential_authorization_jwt\": \"" + JWT + "\"\n"
            + "  },\n"
            + "  \"claims\": [ { \"path\": [\"subscription_hint\"], \"values\": [1] } ]\n"
            + "}";

    private static String openid4vp(String credential) {
        return "{\"response_type\":\"vp_token\",\"response_mode\":\"dc_api\",\"nonce\":\"" + NONCE
                + "\",\"dcql_query\":{\"credentials\":[" + credential + "]}}";
    }

    private static String refused(String aggregatorJson, String nonce) {
        DigitalCredentialException ex = assertThrows(DigitalCredentialException.class,
                () -> DigitalCredentialRequest.fromAggregator(aggregatorJson, nonce));
        assertEquals("invalid_credential_request", ex.error());
        assertFalse(ex.getMessage().contains(JWT), "the authorization JWT never reaches a message");
        return ex.getMessage();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> at(Map<String, Object> object, String key) {
        return (Map<String, Object>) object.get(key);
    }

    // ---- the request: Aggregator answer -> Digital Credentials API envelope ----

    @Test
    @SuppressWarnings("unchecked")
    void aCredentialIsWrappedIntoTheEnvelope() throws Exception {
        DigitalCredentialRequest request = DigitalCredentialRequest.fromAggregator(CREDENTIAL, NONCE);

        assertTrue(request.eligible());
        assertEquals("aggregator1", request.aggregatorId());
        assertEquals(Collections.singletonList("number-verification/device-phone-number/ts43"),
                request.vctValues());
        assertNull(request.error());
        assertTrue(request.fallbackOptions().isEmpty());

        Map<String, Object> envelope = JsonTree.object(request.requestJson());
        List<Object> requests = (List<Object>) envelope.get("requests");
        assertEquals(1, requests.size());
        Map<String, Object> only = (Map<String, Object>) requests.get(0);
        assertEquals("openid4vp-v1-unsigned", only.get("protocol"));
        Map<String, Object> data = at(only, "data");
        assertEquals("vp_token", data.get("response_type"));
        assertEquals("dc_api", data.get("response_mode"));
        assertEquals(NONCE, data.get("nonce"));
        List<Object> credentials = (List<Object>) at(data, "dcql_query").get("credentials");
        assertEquals(1, credentials.size());
        Map<String, Object> credential = (Map<String, Object>) credentials.get(0);
        assertEquals("aggregator1", credential.get("id"));
        assertEquals(JWT, at(credential, "meta").get("credential_authorization_jwt"));
        assertTrue(credential.containsKey("claims"), "what the Aggregator sent is carried whole");
    }

    @Test
    void theCredentialIsCarriedByteForByte() throws Exception {
        // Re-serialising could change what the Aggregator signed over or expects back.
        String odd = CREDENTIAL.replace("\"values\": [1]", "\"values\": [1.0e0, \"caf\\u00e9\"]");
        assertTrue(DigitalCredentialRequest.fromAggregator(odd, NONCE).requestJson().contains(odd.trim()));
    }

    @Test
    void aNonceThatNeedsEscapingStaysValidJson() throws Exception {
        String envelope = DigitalCredentialRequest.fromAggregator(CREDENTIAL, "a\"b\\c").requestJson();
        Map<String, Object> first = at2(envelope);
        assertEquals("a\"b\\c", at(first, "data").get("nonce"));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> at2(String envelope) throws Exception {
        return (Map<String, Object>) ((List<Object>) JsonTree.object(envelope).get("requests")).get(0);
    }

    @Test
    void anOpenId4VpRequestFromTheBackendIsWrappedAsIs() throws Exception {
        String wrapped = openid4vp(CREDENTIAL);
        DigitalCredentialRequest request = DigitalCredentialRequest.fromAggregator(wrapped, null);
        assertEquals("aggregator1", request.aggregatorId());
        assertEquals("{\"requests\":[{\"protocol\":\"openid4vp-v1-unsigned\",\"data\":" + wrapped + "}]}",
                request.requestJson());
        // the app may pass the nonce it expects: a different one is refused
        DigitalCredentialRequest.fromAggregator(wrapped, NONCE);
        assertTrue(refused(wrapped, "another-nonce").contains("nonce"));
    }

    @Test
    void aFullEnvelopeFromTheBackendIsCheckedAndPassedThrough() throws Exception {
        String envelope = "{\"requests\":[{\"protocol\":\"openid4vp-v1-unsigned\",\"data\":"
                + openid4vp(CREDENTIAL) + "}]}";
        DigitalCredentialRequest request = DigitalCredentialRequest.fromAggregator(envelope, null);
        assertEquals(envelope, request.requestJson());
        assertEquals("aggregator1", request.aggregatorId());
        assertTrue(refused(envelope.replace("openid4vp-v1-unsigned", "openid4vp-v1-signed"), null)
                .contains("protocol"));
        assertTrue(refused("{\"requests\":[]}", null).contains("protocol"));
    }

    @Test
    void everyRuleTheAppMustCheckIsEnforced() {
        assertTrue(refused(CREDENTIAL.replace("dc-authorization+sd-jwt", "dc+sd-jwt"), NONCE).contains("format"));
        assertTrue(refused(CREDENTIAL.replace("\"format\": \"dc-authorization+sd-jwt\",", ""), NONCE)
                .contains("format"));
        assertTrue(refused(CREDENTIAL.replace("\"aggregator1\"", "\"\""), NONCE).contains("id"));
        assertTrue(refused(CREDENTIAL.replace("\"aggregator1\"", "17"), NONCE).contains("id"));
        assertTrue(refused(CREDENTIAL.replace("[\"number-verification/device-phone-number/ts43\"]", "[]"), NONCE)
                .contains("vct_values"));
        assertTrue(refused(CREDENTIAL.replace("[\"number-verification/device-phone-number/ts43\"]", "[\" \"]"),
                NONCE).contains("vct_values"));
        assertTrue(refused(CREDENTIAL.replace("[\"number-verification/device-phone-number/ts43\"]",
                "\"number-verification/device-phone-number/ts43\""), NONCE).contains("vct_values"));
        assertTrue(refused(CREDENTIAL.replace("\"" + JWT + "\"", "\"\""), NONCE)
                .contains("credential_authorization_jwt"));
        assertTrue(refused(CREDENTIAL.replace("\"" + JWT + "\"", "null"), NONCE)
                .contains("credential_authorization_jwt"));
        assertTrue(refused("{\"id\":\"aggregator1\",\"format\":\"dc-authorization+sd-jwt\"}", NONCE)
                .contains("meta"));
        assertTrue(refused(CREDENTIAL, null).contains("nonce"));
        assertTrue(refused(CREDENTIAL, "  ").contains("nonce"));
    }

    @Test
    void theOpenId4VpRequestShapeIsChecked() {
        assertTrue(refused(openid4vp(CREDENTIAL).replace("\"vp_token\"", "\"code\""), null)
                .contains("response_type"));
        assertTrue(refused(openid4vp(CREDENTIAL).replace("dc_api", "direct_post"), null)
                .contains("response_mode"));
        assertTrue(refused(openid4vp(CREDENTIAL).replace("\"nonce\":\"" + NONCE + "\",", ""), null)
                .contains("nonce"));
        assertTrue(refused(openid4vp(""), null).contains("credential"));
        assertTrue(refused(openid4vp("{\"id\":\"mdl\",\"format\":\"mso_mdoc\"}"), null).contains("credential"));
        assertTrue(refused(openid4vp("\"aggregator1\""), null).contains("credential"));
    }

    @Test
    void anythingThatIsNotOneJsonObjectIsRefused() {
        refused(null, NONCE);
        refused("", NONCE);
        refused("[" + CREDENTIAL + "]", NONCE);
        refused(CREDENTIAL + CREDENTIAL, NONCE);
        refused(CREDENTIAL.substring(0, CREDENTIAL.length() - 1), NONCE);
        refused(CREDENTIAL.replace("\"id\": \"aggregator1\",",
                "\"id\": \"aggregator1\", \"id\": \"aggregator2\","), NONCE);
    }

    @Test
    void theFallbackAnswerIsATypedResultNotAnException() throws Exception {
        DigitalCredentialRequest fallback = DigitalCredentialRequest.fromAggregator(
                "{\"error\":\"carrier_not_supported\","
                        + "\"error_description\":\"None of the provided carrier IDs are eligible.\","
                        + "\"fallback_options\":[\"sms_otp\",\"totp\"]}", NONCE);
        assertFalse(fallback.eligible());
        assertEquals("carrier_not_supported", fallback.error());
        assertEquals("None of the provided carrier IDs are eligible.", fallback.errorDescription());
        assertEquals(Arrays.asList("sms_otp", "totp"), fallback.fallbackOptions());
        assertNull(fallback.aggregatorId());
        assertThrows(IllegalStateException.class, fallback::requestJson,
                "there is no request to hand to the OS: nothing is shown to the user");
        assertFalse(fallback.toString().contains("None of the provided"),
                "free text from the Aggregator stays out of toString");
    }

    @Test
    void anErrorWinsOverACredentialInTheSameAnswer() throws Exception {
        String both = CREDENTIAL.replace("\"id\": \"aggregator1\",",
                "\"id\": \"aggregator1\", \"error\": \"carrier_not_supported\",");
        DigitalCredentialRequest result = DigitalCredentialRequest.fromAggregator(both, NONCE);
        assertFalse(result.eligible(), "fail closed");
        assertThrows(IllegalStateException.class, result::requestJson);
    }

    @Test
    void aFallbackWithUnusableFieldsStaysAFallback() throws Exception {
        DigitalCredentialRequest odd = DigitalCredentialRequest.fromAggregator(
                "{\"error\":\"subscriber +251911234567 is not eligible\",\"fallback_options\":[\"sms_otp\",7,"
                        + "\"call +251911234567\",null]}", NONCE);
        assertFalse(odd.eligible());
        assertEquals("invalid_response", odd.error(), "a sentence is not a code");
        assertEquals(Collections.singletonList("sms_otp"), odd.fallbackOptions());
        assertFalse(odd.toString().contains("251911234567"));

        DigitalCredentialRequest bare = DigitalCredentialRequest.fromAggregator("{\"error\":null}", NONCE);
        assertFalse(bare.eligible());
        assertEquals("invalid_response", bare.error());
        assertTrue(bare.fallbackOptions().isEmpty());
    }

    @Test
    void toStringOfARequestCarriesNoJwtAndNoNonce() throws Exception {
        String text = DigitalCredentialRequest.fromAggregator(CREDENTIAL, NONCE).toString();
        assertFalse(text.contains(JWT));
        assertFalse(text.contains(NONCE));
        assertTrue(text.contains("aggregator1"));
    }

    // ---- the response: credentialJson -> SD-JWT ----

    private static String response(String vpToken) {
        return "{\n  \"protocol\": \"openid4vp-v1-unsigned\",\n  \"data\": {\n    \"vp_token\": "
                + vpToken + "\n  }\n}";
    }

    private static DigitalCredentialException unusable(String credentialJson, String aggregatorId) {
        DigitalCredentialException ex = assertThrows(DigitalCredentialException.class,
                () -> DigitalCredentialResponse.sdJwt(credentialJson, aggregatorId));
        assertFalse(ex.getMessage().contains("eyJ"), "no token in the message: " + ex.getMessage());
        assertFalse(String.valueOf(ex.description()).contains("eyJ"));
        return ex;
    }

    @Test
    void theSdJwtIsReadFromTheAggregatorsEntry() throws Exception {
        String json = response("{\"aggregator1\": [\"" + SD_JWT + "\"]}");
        assertEquals(SD_JWT, DigitalCredentialResponse.sdJwt(json, "aggregator1"));

        DigitalCredentialResponse parsed = DigitalCredentialResponse.parse(json, "aggregator1");
        assertEquals(SD_JWT, parsed.sdJwt());
        assertEquals("aggregator1", parsed.aggregatorId());
        assertFalse(parsed.toString().contains("eyJ"), "toString must redact the SD-JWT");
        assertTrue(parsed.toString().contains("redacted"));
    }

    @Test
    void theSdJwtIsNeverTouched() throws Exception {
        // Not trimmed, not decoded, not split on '~': the Aggregator checks sd_hash over it.
        String odd = "eyJ.a b.c~~ ";
        assertEquals(odd, DigitalCredentialResponse.sdJwt(
                response("{\"aggregator1\": [\"" + odd + "\"]}"), "aggregator1"));
    }

    @Test
    void everyShapeButTheExactOneIsRefused() {
        String good = "{\"aggregator1\": [\"" + SD_JWT + "\"]}";
        assertEquals("invalid_response", unusable(response(good), "aggregator2").error());
        assertEquals("invalid_response", unusable(response(good), null).error());
        assertEquals("invalid_response", unusable(response(good), " ").error());
        assertEquals("invalid_response", unusable(response("{\"aggregator1\": []}"), "aggregator1").error());
        assertEquals("invalid_response", unusable(response("{\"aggregator1\": [17]}"), "aggregator1").error());
        assertEquals("invalid_response", unusable(response("{\"aggregator1\": [null]}"), "aggregator1").error());
        assertEquals("invalid_response", unusable(response("{\"aggregator1\": [\"\"]}"), "aggregator1").error());
        assertEquals("invalid_response", unusable(response("{\"aggregator1\": [[\"" + SD_JWT + "\"]]}"),
                "aggregator1").error());
        assertEquals("invalid_response", unusable(response("{\"aggregator1\": \"" + SD_JWT + "\"}"),
                "aggregator1").error());
        assertEquals("invalid_response", unusable(response("\"" + SD_JWT + "\""), "aggregator1").error());
        assertEquals("invalid_response", unusable(response("[\"" + SD_JWT + "\"]"), "aggregator1").error());
        assertEquals("invalid_response", unusable("{\"protocol\":\"openid4vp-v1-unsigned\"}", "aggregator1").error());
        assertEquals("invalid_response", unusable("{\"data\":{\"vp_token\":" + good + "}}", "aggregator1").error());
        assertEquals("invalid_response", unusable(
                response(good).replace("openid4vp-v1-unsigned", "openid4vp-v1-signed"), "aggregator1").error());
        assertEquals("invalid_response", unusable(response(good).replace("openid4vp-v1-unsigned", "org-iso-mdoc"),
                "aggregator1").error());
        assertEquals("invalid_response", unusable(null, "aggregator1").error());
        assertEquals("invalid_response", unusable("", "aggregator1").error());
        assertEquals("invalid_response", unusable(SD_JWT, "aggregator1").error());
        assertEquals("invalid_response", unusable(response(good) + "x", "aggregator1").error());
        assertEquals("invalid_response", unusable(
                response("{\"aggregator1\": [\"" + SD_JWT + "\"], \"aggregator1\": [\"" + SD_JWT + "\"]}"),
                "aggregator1").error(), "a repeated member is refused, not resolved");
    }

    @Test
    void anErrorFromTheOsIsATypedRefusal() {
        DigitalCredentialException ex = unusable("{\"protocol\":\"openid4vp-v1-unsigned\",\"data\":{"
                + "\"error\":\"server_error\",\"error_description\":\"TS.43 failed for the SIM\"}}", "aggregator1");
        assertEquals("server_error", ex.error());
        assertEquals("TS.43 failed for the SIM", ex.description());
        assertFalse(ex.getMessage().contains("TS.43 failed"), "the description stays out of the message");

        DigitalCredentialException odd = unusable("{\"protocol\":\"openid4vp-v1-unsigned\",\"data\":{"
                + "\"error\":\"no number for +251911234567\"}}", "aggregator1");
        assertEquals("invalid_response", odd.error());
        assertFalse(odd.getMessage().contains("251911234567"));
    }

    @Test
    void anErrorWinsOverATokenInTheSameResponse() {
        DigitalCredentialException ex = unusable("{\"protocol\":\"openid4vp-v1-unsigned\",\"data\":{"
                + "\"error\":\"invalid_request\",\"vp_token\":{\"aggregator1\":[\"" + SD_JWT + "\"]}}}",
                "aggregator1");
        assertEquals("invalid_request", ex.error());
    }

    @Test
    void everyRefusalIsAnIoExceptionSoTheFallbackCatchesIt() {
        assertTrue(java.io.IOException.class.isAssignableFrom(DigitalCredentialException.class));
    }

    // ---- the reader both sides stand on ----

    @Test
    void theReaderIsStrict() throws Exception {
        assertEquals("caf\u00e9 \"x\" /", JsonTree.object("{\"a\":\"caf\\u00e9 \\\"x\\\" \\/\"}").get("a"));
        assertEquals(Boolean.TRUE, JsonTree.object(" {\"a\" : true } ").get("a"));
        assertEquals(JsonTree.NULL, JsonTree.object("{\"a\":null}").get("a"));
        for (String bad : new String[] {
                "{\"a\":01}", "{\"a\":1,}", "{'a':1}", "{\"a\":tru}", "{\"a\":\"x\ny\"}", "{\"a\":\"\\q\"}",
                "{\"a\":\"\\u12g4\"}", "{\"a\":1 \"b\":2}", "{\"a\"}", "{", "{\"a\":[1,]}", "{\"a\":-}",
                "{\"a\":1.}", "{\"a\":1e}", "\"just a string\"", "{} {}"}) {
            assertThrows(JsonTree.Malformed.class, () -> JsonTree.object(bad), bad);
        }
    }

    @Test
    void theReaderBoundsDepthAndSize() {
        StringBuilder deep = new StringBuilder("{\"a\":");
        for (int i = 0; i < 2000; i++) {
            deep.append('[');
        }
        assertThrows(JsonTree.Malformed.class, () -> JsonTree.object(deep.toString()),
                "deep nesting must not become a StackOverflowError");
        StringBuilder big = new StringBuilder("{\"a\":\"");
        for (int i = 0; i < JsonTree.MAX_CHARS; i++) {
            big.append('x');
        }
        big.append("\"}");
        assertThrows(JsonTree.Malformed.class, () -> JsonTree.object(big.toString()));
    }
}
