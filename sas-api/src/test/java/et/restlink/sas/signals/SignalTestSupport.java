/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import et.restlink.sas.api.RecordingApiCdrRecorder;
import et.restlink.sas.camara.CamaraErrorInfo;
import et.restlink.sas.oauth.AccessTokenService;
import et.restlink.sas.security.ReplayGuard;
import et.restlink.sas.security.SasSecurityConfig;
import et.restlink.sas.security.TokenValidator;
import jakarta.ws.rs.core.Response;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/** Shared wiring for the fraud-signal resource tests: config, tokens, assertions. */
final class SignalTestSupport {

    static final String SECRET = "test-secret";
    static final ObjectMapper MAPPER = new ObjectMapper();
    private static final AtomicInteger JTI = new AtomicInteger();

    private SignalTestSupport() {
    }

    static SasSecurityConfig config(boolean validation) throws Exception {
        SasSecurityConfig c = new SasSecurityConfig();
        set(c, "tokenValidationEnabled", validation);
        set(c, "hmacSecret", SECRET);
        set(c, "expectedIssuer", "iss1");
        set(c, "expectedAudience", "aud1");
        set(c, "requiredScopesRaw", "");
        set(c, "clockSkewSeconds", 30L);
        set(c, "replayWindowSeconds", 300L);
        set(c, "reqIdTtlSeconds", 600L);
        return c;
    }

    static <R extends SignalResource> R wire(R r, NetworkSignalPort port, boolean validation) throws Exception {
        SasSecurityConfig c = config(validation);
        r.signals = port;
        r.securityConfig = c;
        r.tokenValidator = new TokenValidator();
        set(r.tokenValidator, "config", c);
        r.replayGuard = new ReplayGuard();
        set(r.replayGuard, "config", c);
        r.accessTokens = new AccessTokenService();
        r.cdr = new RecordingApiCdrRecorder();
        return r;
    }

    /** HS256 token: scope, optional bound number ({@code phone_number}), unique jti. */
    static String bearer(String scope, String boundNumber) {
        long now = System.currentTimeMillis() / 1000L;
        String header = b64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}");
        String payload = "{\"iss\":\"iss1\",\"aud\":\"aud1\",\"scope\":\"" + scope + "\""
                + (boundNumber == null ? "" : ",\"phone_number\":\"" + boundNumber + "\"")
                + ",\"jti\":\"j-" + JTI.incrementAndGet() + "\",\"iat\":" + now + ",\"exp\":" + (now + 300) + "}";
        String input = header + "." + b64(payload);
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return "Bearer " + input + "." + Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(mac.doFinal(input.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static JsonNode body(Response r, int status) throws Exception {
        assertEquals(status, r.getStatus(), () -> "status " + r.getStatus() + " body " + r.getEntity());
        return MAPPER.readTree(MAPPER.writeValueAsString(r.getEntity()));
    }

    static String json(Response r) throws Exception {
        return MAPPER.writeValueAsString(r.getEntity());
    }

    static void assertError(int status, String code, Response r) {
        assertEquals(status, r.getStatus(), () -> "body " + r.getEntity());
        CamaraErrorInfo e = (CamaraErrorInfo) r.getEntity();
        assertEquals(status, e.status());
        assertEquals(code, e.code());
        assertFalse(e.message().isBlank());
    }

    private static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    static void set(Object o, String name, Object value) throws Exception {
        Class<?> c = o.getClass();
        while (c != null) {
            try {
                var f = c.getDeclaredField(name);
                f.setAccessible(true);
                f.set(o, f.getType() == java.util.Optional.class ? java.util.Optional.ofNullable(value) : value);
                return;
            } catch (NoSuchFieldException e) {
                c = c.getSuperclass();
            }
        }
        throw new NoSuchFieldException(name);
    }
}
