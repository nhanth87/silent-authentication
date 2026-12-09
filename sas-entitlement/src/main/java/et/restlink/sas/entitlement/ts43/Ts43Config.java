/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;

import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.time.Clock;
import java.util.Optional;

/**
 * Configuration of the TS.43 entitlement resource ({@code sas.ecs.ts43.*}), and the
 * three stateful helpers built from it: the AuthToken store, the limiter in front of the
 * vector source and the table of application servers. A value outside its range refuses
 * the boot, naming the property.
 */
@ApplicationScoped
public class Ts43Config {

    /** The path the resource class is mapped at; {@link #path()} may move it. */
    public static final String INTERNAL_PATH = "/ts43";

    /**
     * Lifetime of an EAP-AKA session in seconds: the time a device has to answer a
     * Challenge, and the Max-Age of the session cookie (GSMA TS.43 v13.0 clause 2.8.1,
     * Figure 2). After it the vector is destroyed, never held open.
     */
    public static final long SESSION_TTL_SECONDS = 45L;

    public static final String PATH = "sas.ecs.ts43.path";
    public static final String LEGACY_SHAPE = "sas.ecs.ts43.legacy-shape-enabled";
    public static final String SERVER_CALLERS = "sas.ecs.ts43.server-callers-json";

    /**
     * Where the one entitlement resource is served (GSMA TS.43 v13.0 clause 2.1: the
     * address of the entitlement server is by agreement). One path for every phase:
     * the Google carrier onboarding guide v2.0 requires EAP-AKA and
     * AcquireTemporaryToken on the same endpoint.
     */
    @ConfigProperty(name = PATH, defaultValue = INTERNAL_PATH)
    String path;

    /**
     * The former {@code GET /ts43/challenge} + {@code POST /ts43/respond} shape. Off
     * unless a profile turns it on: the lab profile does, for the scripts not yet moved
     * to the TS.43 wire; production must not (preflight PRO-40).
     */
    @ConfigProperty(name = LEGACY_SHAPE, defaultValue = "false")
    boolean legacyShapeEnabled;

    /**
     * Lifetime of an AuthToken in seconds (clause 2.8.5: it shall have an expiration
     * time; the Google guide: "bounded by carrier defined TTL").
     */
    @ConfigProperty(name = "sas.ecs.ts43.auth-token-ttl-seconds", defaultValue = "3600")
    long authTokenTtlSeconds;

    /** {@code VERS.version} (clause 2.9.3). */
    @ConfigProperty(name = "sas.ecs.ts43.vers-version", defaultValue = "1")
    int versVersion;

    /** {@code VERS.validity} in seconds; unset = the AuthToken lifetime. */
    @ConfigProperty(name = "sas.ecs.ts43.vers-validity-seconds")
    Optional<Long> versValiditySeconds = Optional.empty();

    /** Home networks as {@code MCC-MNC[,MCC-MNC]}; unset = not checked (lab). */
    @ConfigProperty(name = "sas.ecs.ts43.home-plmns")
    Optional<String> homePlmns = Optional.empty();

    /** {@code Secure} on the session cookie. Off only where the lab serves plain HTTP. */
    @ConfigProperty(name = "sas.ecs.ts43.session-cookie-secure", defaultValue = "true")
    boolean sessionCookieSecure;

    /** {@code Retry-After} of a 503 caused by the vector source (clause 2.10, Table 13). */
    @ConfigProperty(name = "sas.ecs.ts43.retry-after-seconds", defaultValue = "30")
    long retryAfterSeconds;

    /** Vector fetches one subscriber identity may cause per window; 0 = not limited. */
    @ConfigProperty(name = "sas.ecs.ts43.limit.per-imsi", defaultValue = "5")
    int limitPerImsi;

    /** Vector fetches one source address may cause per window; 0 = not limited. */
    @ConfigProperty(name = "sas.ecs.ts43.limit.per-source", defaultValue = "30")
    int limitPerSource;

    @ConfigProperty(name = "sas.ecs.ts43.limit.window-seconds", defaultValue = "60")
    long limitWindowSeconds;

    /** The application servers allowed to call GetPhoneNumber; see {@link ServerCallers}. */
    @ConfigProperty(name = SERVER_CALLERS)
    Optional<String> serverCallersJson = Optional.empty();

    /** Issuer of the access tokens an application server presents (clause 2.8.3). */
    @ConfigProperty(name = "sas.ecs.ts43.access-token.issuer")
    Optional<String> accessTokenIssuer = Optional.empty();

    /** The audience those tokens must name: this resource. */
    @ConfigProperty(name = "sas.ecs.ts43.access-token.audience")
    Optional<String> accessTokenAudience = Optional.empty();

    /** The issuer's public signing keys, as a JWKS document. */
    @ConfigProperty(name = "sas.ecs.ts43.access-token.jwks-json")
    Optional<String> accessTokenJwksJson = Optional.empty();

    private volatile Ts43Settings settings;
    private volatile AuthTokens authTokens;
    private volatile Ts43RateLimiter limiter;
    private volatile ServerCallers serverCallers;

    @PostConstruct
    void init() {
        if (path == null || !path.matches("(/[A-Za-z0-9._~-]+)+")) {
            throw new IllegalStateException(PATH + "='" + path + "' is not a path like /ts43");
        }
        if (authTokenTtlSeconds <= 0) {
            throw new IllegalStateException("sas.ecs.ts43.auth-token-ttl-seconds must be positive: "
                    + "an AuthToken shall expire (TS.43 clause 2.8.5)");
        }
        long validity = versValiditySeconds == null ? authTokenTtlSeconds
                : versValiditySeconds.orElse(authTokenTtlSeconds);
        try {
            settings = new Ts43Settings(versVersion, validity,
                    EapIdentity.Plmn.parseList(text(homePlmns)), retryAfterSeconds);
            limiter = new Ts43RateLimiter(limitPerImsi, limitPerSource, limitWindowSeconds,
                    System::currentTimeMillis);
            serverCallers = ServerCallers.parse(text(serverCallersJson),
                    AccessTokenCheck.of(text(accessTokenIssuer), text(accessTokenAudience),
                            text(accessTokenJwksJson)));
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("sas.ecs.ts43.*: " + e.getMessage(), e);
        }
        authTokens = new AuthTokens(authTokenTtlSeconds, Clock.systemUTC());
    }

    private static String text(Optional<String> value) {
        return value == null ? null : value.map(String::trim).filter(v -> !v.isEmpty()).orElse(null);
    }

    /** The path requests arrive on, e.g. {@code /ts43}. */
    public String path() {
        return path;
    }

    public boolean legacyShapeEnabled() {
        return legacyShapeEnabled;
    }

    public boolean sessionCookieSecure() {
        return sessionCookieSecure;
    }

    public Ts43Settings settings() {
        return settings;
    }

    public AuthTokens authTokens() {
        return authTokens;
    }

    public Ts43RateLimiter limiter() {
        return limiter;
    }

    public ServerCallers serverCallers() {
        return serverCallers;
    }
}
