/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;

import et.restlink.sas.token.Es256Keys;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The TS.43 temporary token (GSMA TS.43 v13.0 clauses 6.5.7 and 13.1.2): scoped to its
 * operation targets and AppID, spent once, and spent in the one ledger whichever way it
 * comes back — through the gateway's redeem call or through GetPhoneNumber.
 */
class TemporaryTokenRedemptionTest {

    private static final String ECS = "https://ecs.lab.restlink.et";
    private static final String MSISDN = "+251911111111";
    private static final String IMSI = "636010000000001";

    private final ECKey ecsSig = Es256Keys.generate(KeyUse.SIGNATURE);
    private final ECKey ecsEnc = Es256Keys.generate(KeyUse.ENCRYPTION);

    private EntitlementConfig config;
    private EntitlementTokenService tokens;
    private OperatorTokenRedemption redemption;

    @BeforeEach
    void setUp() throws Exception {
        config = new EntitlementConfig();
        set(config, "enabled", true);
        set(config, "tokenTtlSeconds", 300L);
        set(config, "requireSigned", true);
        set(config, "hmacSecret", Optional.empty());
        set(config, "tokenFormat", "operator-jwe");
        set(config, "ecsIssuer", Optional.of(ECS));
        set(config, "tokenAudience", Optional.empty());
        set(config, "redeemAtEcs", true);
        EcsTokenKeys keys = new EcsTokenKeys();
        keys.config = config;
        keys.use(ecsSig, null, ecsEnc);
        tokens = new EntitlementTokenService();
        tokens.config = config;
        tokens.ecsKeys = keys;
        redemption = new OperatorTokenRedemption();
        redemption.config = config;
        redemption.keys = keys;
        redemption.tokens = tokens;
        redemption.use(new InMemoryOperatorTokenLedger(), Clock.systemUTC());
    }

    @Test
    void theGatewayRedeemsATemporaryTokenForGetPhoneNumberOnce() {
        String token = tokens.issueTemporaryToken(MSISDN, IMSI, "ap2014", List.of("GetPhoneNumber"));
        assertEquals("251911111111", redemption.redeem(token, "req-1").orElseThrow().msisdn());
        assertTrue(redemption.redeem(token, "req-2").isEmpty(), "single use");
    }

    @Test
    void theGatewayCannotRedeemATokenGrantedForAnotherOperation() {
        // The gateway reads the phone number: that is GetPhoneNumber and nothing else
        // (TS.43 clause 6.5.7: a temporary token is only for its operation targets).
        String token = tokens.issueTemporaryToken(MSISDN, IMSI, "ap2014", List.of("GetSubscriberInfo"));
        assertTrue(redemption.redeem(token, "req-3").isEmpty());
    }

    @Test
    void getPhoneNumberSpendsTheSameLedgerEntryAsTheGateway() {
        String a = tokens.issueTemporaryToken(MSISDN, IMSI, "ap2014", List.of("GetPhoneNumber"));
        OperatorTokenRedemption.ScopedOutcome first =
                redemption.redeemScoped(a, "req-4", "ap2014", "GetPhoneNumber");
        assertEquals(OperatorTokenRedemption.ScopedStatus.REDEEMED, first.status());
        assertEquals("251911111111", first.redeemed().orElseThrow().msisdn());
        assertTrue(redemption.redeem(a, "req-5").isEmpty(), "already spent by GetPhoneNumber");

        String b = tokens.issueTemporaryToken(MSISDN, IMSI, "ap2014", List.of("GetPhoneNumber"));
        assertTrue(redemption.redeem(b, "req-6").isPresent());
        assertEquals(OperatorTokenRedemption.ScopedStatus.INVALID_TOKEN,
                redemption.redeemScoped(b, "req-7", "ap2014", "GetPhoneNumber").status(),
                "already spent by the gateway");
    }

    @Test
    void anOperationOutsideTheScopeIsRefusedWithoutSpendingTheToken() {
        String token = tokens.issueTemporaryToken(MSISDN, IMSI, "ap2014", List.of("GetPhoneNumber"));
        assertEquals(OperatorTokenRedemption.ScopedStatus.OPERATION_NOT_ALLOWED,
                redemption.redeemScoped(token, "req-8", "ap2014", "GetSubscriberInfo").status());
        assertEquals(OperatorTokenRedemption.ScopedStatus.OPERATION_NOT_ALLOWED,
                redemption.redeemScoped(token, "req-9", "ap2009", "GetPhoneNumber").status());
        assertEquals(OperatorTokenRedemption.ScopedStatus.REDEEMED,
                redemption.redeemScoped(token, "req-10", "ap2014", "GetPhoneNumber").status(),
                "a refused operation is not a burn");
    }

    @Test
    void aTokenWithoutScopeAuthenticatesNoTs43Operation() {
        String legacy = tokens.issueToken(MSISDN, IMSI, "EAP-AKA");
        assertEquals(OperatorTokenRedemption.ScopedStatus.OPERATION_NOT_ALLOWED,
                redemption.redeemScoped(legacy, "req-11", "ap2014", "GetPhoneNumber").status());
        assertTrue(redemption.redeem(legacy, "req-12").isPresent(),
                "the gateway path keeps accepting the token of the legacy shape");
    }

    @Test
    void garbageAndExpiredTokensAreInvalid() {
        assertEquals(OperatorTokenRedemption.ScopedStatus.INVALID_TOKEN,
                redemption.redeemScoped("not-a-token", "req-13", "ap2014", "GetPhoneNumber").status());
        String token = tokens.issueTemporaryToken(MSISDN, IMSI, "ap2014", List.of("GetPhoneNumber"));
        redemption.use(new InMemoryOperatorTokenLedger(), Clock.offset(Clock.systemUTC(), Duration.ofMinutes(10)));
        assertEquals(OperatorTokenRedemption.ScopedStatus.INVALID_TOKEN,
                redemption.redeemScoped(token, "req-14", "ap2014", "GetPhoneNumber").status());
    }

    @Test
    void aTemporaryTokenNeedsTheOperatorTokenFormat() throws Exception {
        set(config, "tokenFormat", "hmac");
        assertThrows(IllegalStateException.class,
                () -> tokens.issueTemporaryToken(MSISDN, IMSI, "ap2014", List.of("GetPhoneNumber")));
    }

    @Test
    void theTemporaryTokenIsSmallerThanFourKilobytes() {
        // Google carrier onboarding guide v2.0, "Technical Requirements".
        String token = tokens.issueTemporaryToken(MSISDN, IMSI, "ap2014", List.of("GetPhoneNumber"));
        assertTrue(token.getBytes(StandardCharsets.US_ASCII).length < 4096);
    }

    private static void set(Object obj, String name, Object value) throws Exception {
        var field = obj.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(obj, value);
    }
}
