/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.token;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jwt.JWTClaimsSet;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The scope of a TS.43 temporary token: GSMA TS.43 v13.0 clause 6.5.7 (Table 48) limits a
 * temporary token to the operation targets it was asked for and to the AppID of the
 * AcquireTemporaryToken request.
 */
class OperatorTokenScopeTest {

    private static final String ISS = "https://ecs.lab.restlink.et";
    private static final String MSISDN = "+251911111111";

    private final ECKey ecsSig = Es256Keys.generate(KeyUse.SIGNATURE);
    private final ECKey ecsEnc = Es256Keys.generate(KeyUse.ENCRYPTION);
    private final Clock clock = Clock.fixed(Instant.parse("2026-12-09T10:00:00Z"), ZoneOffset.UTC);

    private OperatorToken.Policy policy() {
        return new OperatorToken.Policy(Map.of(ISS, List.of(ecsSig.toPublicJWK())), ISS,
                List.of(ecsEnc), true, 30);
    }

    private String issue(OperatorToken.Scope scope) {
        return OperatorToken.issue(ISS, ISS, MSISDN, OperatorToken.EAP_AKA, 300, ecsSig,
                ecsEnc.toPublicJWK(), clock, scope);
    }

    @Test
    void scopeTravelsInsideTheToken() {
        OperatorToken.Claims claims = OperatorToken.verify(
                issue(new OperatorToken.Scope("ap2014", List.of("GetPhoneNumber"))), policy(), clock);
        assertEquals("ap2014", claims.appId());
        assertEquals(List.of("GetPhoneNumber"), claims.operationTargets());
        assertTrue(claims.scoped());
        assertTrue(claims.allows("ap2014", "GetPhoneNumber"));
        assertFalse(claims.allows("ap2014", "GetSubscriberInfo"), "an operation that was not asked for");
        assertFalse(claims.allows("ap2009", "GetPhoneNumber"), "another AppID");
    }

    @Test
    void aTokenIssuedWithoutScopeAllowsNoTs43Operation() {
        String token = OperatorToken.issue(ISS, ISS, MSISDN, OperatorToken.EAP_AKA, 300, ecsSig,
                ecsEnc.toPublicJWK(), clock);
        OperatorToken.Claims claims = OperatorToken.verify(token, policy(), clock);
        assertNull(claims.appId());
        assertEquals(List.of(), claims.operationTargets());
        assertFalse(claims.scoped());
        assertFalse(claims.allows("ap2014", "GetPhoneNumber"));
    }

    @Test
    void aScopeNeedsAnAppIdAndAtLeastOneTarget() {
        assertThrows(IllegalArgumentException.class, () -> new OperatorToken.Scope(" ", List.of("GetPhoneNumber")));
        assertThrows(IllegalArgumentException.class, () -> new OperatorToken.Scope("ap2014", List.of()));
        assertThrows(IllegalArgumentException.class, () -> new OperatorToken.Scope("ap2014", List.of("")));
    }

    @Test
    void aMalformedScopeClaimIsRefusedNotIgnored() {
        // A token signed by the right key whose scope claim is not a list of strings: reading
        // it as "no scope" would turn a restricted token into an unrestricted one.
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(ISS).audience(ISS).subject("s")
                .claim(OperatorToken.CLAIM_PHONE_NUMBER, MSISDN)
                .claim(OperatorToken.CLAIM_EAP_METHOD, OperatorToken.EAP_AKA)
                .claim(OperatorToken.CLAIM_APP_ID, "ap2014")
                .claim(OperatorToken.CLAIM_OPERATION_TARGETS, "GetPhoneNumber")
                .issueTime(Date.from(clock.instant()))
                .expirationTime(Date.from(clock.instant().plusSeconds(300)))
                .jwtID("j1")
                .build();
        String jws = Es256Jws.sign(claims, ecsSig, OperatorToken.TYPE);
        OperatorToken.Policy bare = new OperatorToken.Policy(Map.of(ISS, List.of(ecsSig.toPublicJWK())),
                ISS, List.of(ecsEnc), false, 30);
        OperatorToken.RejectedException e = assertThrows(OperatorToken.RejectedException.class,
                () -> OperatorToken.verify(jws, bare, clock));
        assertTrue(e.getMessage().contains("scope"), e.getMessage());
    }

    @Test
    void aScopedEncryptedTokenStaysUnderFourKilobytes() {
        // Google carrier onboarding guide v2.0, "Technical Requirements": the temporary token
        // must be smaller than 4 kB. Longest realistic content: a 15-digit E.164 number and
        // every operation target this server can ever grant.
        String token = OperatorToken.issue("https://entitlement.long-operator-name.example.et:8443/ts43",
                "https://entitlement.long-operator-name.example.et:8443/ts43", "+251911111111111",
                OperatorToken.EAP_AKA, 300, ecsSig, ecsEnc.toPublicJWK(), clock,
                new OperatorToken.Scope("ap2014", List.of("GetPhoneNumber", "GetSubscriberInfo",
                        "VerifyPhoneNumber")));
        int octets = token.getBytes(StandardCharsets.US_ASCII).length;
        assertTrue(octets < 4096, "temporary token is " + octets + " octets");
    }
}
