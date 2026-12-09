/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The AuthToken of GSMA TS.43 v13.0 clause 2.8.5 ("fast authentication"): the token the
 * entitlement server issues after a full authentication and accepts, until it expires,
 * in place of another one. It travels as {@code TOKEN.token} in the configuration
 * document (clauses 2.9.3 and 2.9.6) and comes back as the {@code token} request
 * parameter (clause 2.3).
 *
 * <p><strong>Opaque.</strong> 256 random bits; the subscriber it stands for exists only
 * in this store, keyed by the token's SHA-256, so neither a response nor a memory dump of
 * the index gives a usable token or an IMSI-bearing string.</p>
 *
 * <p><strong>Bound to its client.</strong> Clause 2.8.5 recommends {@code terminal_id},
 * {@code app} and {@code app_name} to tell the clients of one device apart, so that they
 * do not overwrite each other's token. Here the three are also what a presentation must
 * repeat: a token shown with another terminal, AppID or client name is not accepted.
 * {@code app_name} is compared without case (the Google carrier onboarding guide v2.0
 * spells one client both {@code google-ogi} and {@code Google-OGI}).</p>
 *
 * <p><strong>No timer.</strong> Expiry is evaluated on read and expired entries are
 * dropped when a token is issued, so this class starts no thread (gate H24).</p>
 *
 * <p>The store is in memory: a restart, or a request that reaches another instance,
 * finds no token and the device authenticates again with EAP-AKA — the answer clause
 * 2.10 (Table 13, 511) gives for an expired token.</p>
 */
public final class AuthTokens {

    private static final SecureRandom RANDOM = new SecureRandom();

    /** Octets of randomness in a token. */
    private static final int TOKEN_OCTETS = 32;

    /** Longest presented value that is looked up at all; a token is 43 characters. */
    private static final int MAX_PRESENTED_LENGTH = 128;

    /** The client a token belongs to (TS.43 clause 2.8.5) and the subscriber behind it. */
    public record Client(String imsi, String terminalId, String app, String appName) {

        public Client {
            Objects.requireNonNull(imsi, "imsi");
            Objects.requireNonNull(app, "app");
            terminalId = terminalId == null ? "" : terminalId;
            appName = appName == null ? "" : appName.toLowerCase(Locale.ROOT);
        }

        @Override
        public String toString() {
            // Reaches log statements: never the IMSI or the terminal identifier.
            return "Client[app=" + app + ", appName=" + appName + "]";
        }
    }

    /** A freshly issued token and its lifetime in seconds ({@code TOKEN.validity}). */
    public record Issued(String token, long validitySeconds) {

        @Override
        public String toString() {
            return "Issued[validity=" + validitySeconds + "s]";
        }
    }

    /** What a valid token proves: the subscriber, and how long the token still lives. */
    public record Valid(String imsi, long remainingSeconds) {

        @Override
        public String toString() {
            return "Valid[remaining=" + remainingSeconds + "s]";
        }
    }

    private record Entry(Client client, long expiresAtMs) {
    }

    private final long ttlSeconds;
    private final Clock clock;

    /** SHA-256(token) → entry. */
    private final Map<String, Entry> byToken = new ConcurrentHashMap<>();

    /** Client → SHA-256 of its current token: one live token per client. */
    private final Map<Client, String> byClient = new ConcurrentHashMap<>();

    /**
     * @param ttlSeconds lifetime of every token; clause 2.8.5 requires one
     */
    public AuthTokens(long ttlSeconds, Clock clock) {
        if (ttlSeconds <= 0) {
            throw new IllegalArgumentException("an AuthToken needs a lifetime (TS.43 clause 2.8.5)");
        }
        this.ttlSeconds = ttlSeconds;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public long ttlSeconds() {
        return ttlSeconds;
    }

    /**
     * Issue a token for an authenticated client. The client's previous token, if any,
     * stops being valid; tokens of other clients are untouched.
     */
    public Issued issue(Client client) {
        Objects.requireNonNull(client, "client");
        long now = clock.millis();
        sweep(now);
        byte[] raw = new byte[TOKEN_OCTETS];
        RANDOM.nextBytes(raw);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        String hash = sha256(token);
        byToken.put(hash, new Entry(client, now + ttlSeconds * 1000L));
        String previous = byClient.put(client, hash);
        if (previous != null) {
            byToken.remove(previous);
        }
        return new Issued(token, ttlSeconds);
    }

    /**
     * Check a presented token. Empty for an unknown or expired token and for one
     * presented by another client than it was issued to; a refused presentation changes
     * nothing in the store.
     */
    public Optional<Valid> validate(String token, String terminalId, String app, String appName) {
        if (token == null || token.isBlank() || token.length() > MAX_PRESENTED_LENGTH || app == null) {
            return Optional.empty();
        }
        Entry entry = byToken.get(sha256(token));
        if (entry == null) {
            return Optional.empty();
        }
        long now = clock.millis();
        if (now >= entry.expiresAtMs()) {
            drop(entry.client(), sha256(token));
            return Optional.empty();
        }
        Client presented = new Client(entry.client().imsi(), terminalId, app, appName);
        if (!presented.equals(entry.client())) {
            return Optional.empty();
        }
        // Whole seconds still left, rounded up: a token is never announced as dead while it lives.
        long remaining = (entry.expiresAtMs() - now + 999L) / 1000L;
        return Optional.of(new Valid(entry.client().imsi(), remaining));
    }

    /** Live and not yet swept tokens. */
    public int size() {
        return byToken.size();
    }

    private void sweep(long now) {
        for (Map.Entry<String, Entry> e : byToken.entrySet()) {
            if (now >= e.getValue().expiresAtMs()) {
                drop(e.getValue().client(), e.getKey());
            }
        }
    }

    private void drop(Client client, String hash) {
        byToken.remove(hash);
        byClient.remove(client, hash);
    }

    private static String sha256(String token) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(token.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
