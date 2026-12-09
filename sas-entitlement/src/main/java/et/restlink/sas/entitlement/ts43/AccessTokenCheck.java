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

import java.text.ParseException;
import java.time.Clock;
import java.util.Date;
import java.util.List;

/**
 * Offline validation of the {@code access_token} an application server presents with
 * GetPhoneNumber (GSMA TS.43 v13.0 clause 2.8.3 and clause 13.1.2, Figure 61 steps 5–6):
 * a JWT access token of RFC 9068 issued by the operator's authorization server — in this
 * product, sas-camara, which signs with ES256.
 *
 * <p>Checked, as RFC 9068 §4 asks of a resource server: the {@code typ} header is
 * {@code at+jwt} (§2.1), the signature verifies under a key of the configured issuer,
 * {@code iss} is that issuer, {@code aud} names this resource, and the token has not
 * expired. A caller may also be pinned to the {@code client_id} claim (§2.2) the token
 * was issued to.</p>
 *
 * <p>The keys are configured, not fetched: this class opens no connection (gate H24), so
 * a key rotation at the authorization server is a configuration change here.</p>
 */
public final class AccessTokenCheck {

    /** RFC 9068 §2.1. */
    private static final JOSEObjectType ACCESS_TOKEN_TYPE = new JOSEObjectType("at+jwt");

    /** Tolerated clock difference between the two servers. */
    private static final long CLOCK_SKEW_SECONDS = 60L;

    private final String issuer;
    private final String audience;
    private final List<ECKey> keys;
    private final Clock clock;

    private AccessTokenCheck(String issuer, String audience, List<ECKey> keys, Clock clock) {
        this.issuer = issuer;
        this.audience = audience;
        this.keys = keys;
        this.clock = clock;
    }

    /**
     * @return null when none of the three is configured (no caller can then be
     *         registered for access tokens)
     * @throws IllegalArgumentException when only some are, or the JWKS holds no usable key
     */
    public static AccessTokenCheck of(String issuer, String audience, String jwksJson) {
        boolean none = blank(issuer) && blank(audience) && blank(jwksJson);
        if (none) {
            return null;
        }
        if (blank(issuer) || blank(audience) || blank(jwksJson)) {
            throw new IllegalArgumentException(
                    "access-token.issuer, access-token.audience and access-token.jwks-json go together");
        }
        List<ECKey> keys = Es256Keys.parseSet(jwksJson, KeyUse.SIGNATURE);
        if (keys.isEmpty()) {
            throw new IllegalArgumentException("access-token.jwks-json holds no P-256 signing key");
        }
        return new AccessTokenCheck(issuer.trim(), audience.trim(), keys, Clock.systemUTC());
    }

    /**
     * True when {@code token} is a live access token of the configured issuer for this
     * resource — and, when {@code clientId} is given, issued to that client.
     */
    public boolean accepts(String token, String clientId) {
        JWTClaimsSet claims = Es256Jws.verify(token, keys, ACCESS_TOKEN_TYPE);
        if (claims == null) {
            return false;
        }
        long now = clock.millis() / 1000L;
        Date expiry = claims.getExpirationTime();
        Date issuedAt = claims.getIssueTime();
        if (expiry == null || expiry.getTime() / 1000L <= now) {
            return false;
        }
        if (issuedAt != null && issuedAt.getTime() / 1000L > now + CLOCK_SKEW_SECONDS) {
            return false;
        }
        if (!issuer.equals(claims.getIssuer())) {
            return false;
        }
        List<String> audiences = claims.getAudience();
        if (audiences == null || !audiences.contains(audience)) {
            return false;
        }
        if (clientId == null) {
            return true;
        }
        try {
            return clientId.equals(claims.getStringClaim("client_id"));
        } catch (ParseException e) {
            return false;
        }
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }
}
