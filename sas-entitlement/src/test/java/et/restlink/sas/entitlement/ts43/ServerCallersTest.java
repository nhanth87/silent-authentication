/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jwt.JWTClaimsSet;

import et.restlink.sas.token.Es256Jws;
import et.restlink.sas.token.Es256Keys;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Who may call GetPhoneNumber with a temporary token (GSMA TS.43 v13.0 clause 13.1.2,
 * Figure 61 steps 5–7; clause 2.8.3): the application servers the operator registered,
 * each proving who it is before any token is looked at.
 */
class ServerCallersTest {

    private static final String FIREBASE = "191fd7cc-f7cd-4bb4-a5d2-455ae1fb9a19";
    private static final String ISSUER = "https://camara.lab.restlink.et";
    private static final String AUDIENCE = "https://ecs.lab.restlink.et/ts43";

    private final ECKey gatewayKey = Es256Keys.generate(KeyUse.SIGNATURE);

    private static String sha256Hex(String value) throws Exception {
        return HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    }

    private AccessTokenCheck check() {
        return AccessTokenCheck.of(ISSUER, AUDIENCE, Es256Keys.publicJwks(List.of(gatewayKey)));
    }

    private static Ts43Request request(String requestorId, String appName, String accessToken) {
        java.util.Map<String, List<String>> q = new java.util.LinkedHashMap<>();
        q.put("entitlement_version", List.of("12.0"));
        q.put("app", List.of("ap2014"));
        q.put("operation", List.of("GetPhoneNumber"));
        q.put("temporary_token", List.of("tt"));
        if (requestorId != null) {
            q.put("requestor_id", List.of(requestorId));
        }
        if (appName != null) {
            q.put("app_name", List.of(appName));
        }
        if (accessToken != null) {
            q.put("access_token", List.of(accessToken));
        }
        return Ts43Request.ofQuery(q);
    }

    private String accessToken(String clientId, String audience, Instant expiry, ECKey key, String typ) {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(ISSUER).audience(audience).subject(clientId).claim("client_id", clientId)
                .issueTime(Date.from(Instant.now().minusSeconds(5))).expirationTime(Date.from(expiry))
                .jwtID("jti-1").build();
        return Es256Jws.sign(claims, key, new JOSEObjectType(typ));
    }

    // ---- no table -------------------------------------------------------------------------

    @Test
    void withNoCallerRegisteredNobodyIsAllowed() {
        ServerCallers none = ServerCallers.parse(null, null);
        assertTrue(none.isEmpty());
        assertEquals(ServerCallers.Verdict.UNKNOWN_REQUESTOR, none.authenticate(request(FIREBASE, "firebase", null), "k"));
    }

    // ---- API key --------------------------------------------------------------------------

    @Test
    void anApiKeyCallerIsAllowedOnlyWithItsKey() throws Exception {
        ServerCallers callers = ServerCallers.parse("[{\"requestorId\":\"" + FIREBASE
                + "\",\"appNames\":[\"firebase\"],\"apiKeySha256\":\"" + sha256Hex("s3cret-key") + "\"}]", null);
        assertEquals(ServerCallers.Verdict.ALLOWED, callers.authenticate(request(FIREBASE, "firebase", null), "s3cret-key"));
        assertEquals(ServerCallers.Verdict.ALLOWED, callers.authenticate(request(FIREBASE, "Firebase", null), "s3cret-key"),
                "app_name is compared without case");
        assertEquals(ServerCallers.Verdict.NOT_AUTHENTICATED, callers.authenticate(request(FIREBASE, "firebase", null), "wrong"));
        assertEquals(ServerCallers.Verdict.NOT_AUTHENTICATED, callers.authenticate(request(FIREBASE, "firebase", null), null));
        assertEquals(ServerCallers.Verdict.NOT_ALLOWED, callers.authenticate(request(FIREBASE, "google-pnv", null), "s3cret-key"),
                "an app_name the caller is not registered for");
        assertEquals(ServerCallers.Verdict.UNKNOWN_REQUESTOR,
                callers.authenticate(request("9ce40bea-4c28-4788-bd13-379d5ddc5eac", "firebase", null), "s3cret-key"));
        assertEquals(ServerCallers.Verdict.UNKNOWN_REQUESTOR, callers.authenticate(request(null, "firebase", null), "s3cret-key"));
    }

    // ---- access token (clause 2.8.3; RFC 9068) --------------------------------------------

    @Test
    void anAccessTokenCallerIsAllowedOnlyWithATokenOfTheGatewayForThisResource() {
        ServerCallers callers = ServerCallers.parse("[{\"requestorId\":\"" + FIREBASE
                + "\",\"accessToken\":true,\"clientId\":\"firebase\"}]", check());
        Instant soon = Instant.now().plusSeconds(120);
        String good = accessToken("firebase", AUDIENCE, soon, gatewayKey, "at+jwt");
        assertEquals(ServerCallers.Verdict.ALLOWED, callers.authenticate(request(FIREBASE, "firebase", good), null));

        Map<String, String> refused = Map.of(
                "another audience", accessToken("firebase", "https://other.example", soon, gatewayKey, "at+jwt"),
                "expired", accessToken("firebase", AUDIENCE, Instant.now().minusSeconds(120), gatewayKey, "at+jwt"),
                "another client", accessToken("google-pnv", AUDIENCE, soon, gatewayKey, "at+jwt"),
                "not an access token", accessToken("firebase", AUDIENCE, soon, gatewayKey, "JWT"),
                "another signer", accessToken("firebase", AUDIENCE, soon, Es256Keys.generate(KeyUse.SIGNATURE), "at+jwt"),
                "garbage", "abc.def.ghi");
        refused.forEach((why, token) -> assertEquals(ServerCallers.Verdict.NOT_AUTHENTICATED,
                callers.authenticate(request(FIREBASE, "firebase", token), null), why));
        assertEquals(ServerCallers.Verdict.NOT_AUTHENTICATED, callers.authenticate(request(FIREBASE, "firebase", null), null),
                "no access token at all");
    }

    @Test
    void aCallerWithBothCredentialsNeedsBoth() throws Exception {
        ServerCallers callers = ServerCallers.parse("[{\"requestorId\":\"" + FIREBASE
                + "\",\"accessToken\":true,\"apiKeySha256\":\"" + sha256Hex("k") + "\"}]", check());
        String token = accessToken("anyone", AUDIENCE, Instant.now().plusSeconds(60), gatewayKey, "at+jwt");
        assertEquals(ServerCallers.Verdict.ALLOWED, callers.authenticate(request(FIREBASE, null, token), "k"));
        assertEquals(ServerCallers.Verdict.NOT_AUTHENTICATED, callers.authenticate(request(FIREBASE, null, token), null));
        assertEquals(ServerCallers.Verdict.NOT_AUTHENTICATED, callers.authenticate(request(FIREBASE, null, null), "k"));
    }

    // ---- the table itself -----------------------------------------------------------------

    @Test
    void aTableThatCannotAuthenticateItsCallersRefusesTheBoot() throws Exception {
        String key = sha256Hex("k");
        for (String bad : new String[] {
                "{}", "[1]", "not json",
                "[{\"requestorId\":\"" + FIREBASE + "\"}]",                                  // no credential at all
                "[{\"requestorId\":\"" + FIREBASE + "\",\"accessToken\":false}]",
                "[{\"apiKeySha256\":\"" + key + "\"}]",                                       // no requestor
                "[{\"requestorId\":\"\",\"apiKeySha256\":\"" + key + "\"}]",
                "[{\"requestorId\":\"" + FIREBASE + "\",\"apiKeySha256\":\"abc\"}]",          // not a SHA-256
                "[{\"requestorId\":\"" + FIREBASE + "\",\"apiKeySha256\":\"" + key + "\",\"apiKey\":\"k\"}]", // unknown field
                "[{\"requestorId\":\"a\",\"apiKeySha256\":\"" + key + "\"},{\"requestorId\":\"a\",\"apiKeySha256\":\"" + key + "\"}]"}) {
            assertThrows(IllegalArgumentException.class, () -> ServerCallers.parse(bad, null), bad);
        }
        // An access-token caller without the means to verify a token.
        assertThrows(IllegalArgumentException.class, () -> ServerCallers.parse(
                "[{\"requestorId\":\"" + FIREBASE + "\",\"accessToken\":true}]", null));
        // Half an access-token configuration.
        assertThrows(IllegalArgumentException.class, () -> AccessTokenCheck.of(ISSUER, null, null));
        assertThrows(IllegalArgumentException.class, () -> AccessTokenCheck.of(ISSUER, AUDIENCE, "{\"keys\":[]}"));
        assertEquals(null, AccessTokenCheck.of(null, null, null), "nothing configured is not an error");
    }
}
