/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * The application servers that may ask this entitlement server for a subscriber's number
 * with a temporary token (GSMA TS.43 v13.0 clause 13.1.2, Figure 61: the ECS "evaluates
 * if the requested operation is authorized", for instance by {@code requestor_id}).
 *
 * <p>A {@code requestor_id} is an identifier, not a secret — the Google carrier
 * onboarding guide v2.0 prints the two it uses — and a temporary token passes through
 * the handset and the application on its way to the server. So neither of them shows
 * that the caller is a server at all. In this product the number is never given to the
 * device (docs/design/design-invariants.md §4), which makes that distinction the whole point: every registered
 * caller must prove itself with a credential a device does not hold — an API key, an
 * access token of the operator's authorization server (clause 2.8.3), or both. A table
 * entry without a credential refuses the boot, and with no table nobody is allowed.</p>
 *
 * <p>Format of {@code sas.ecs.ts43.server-callers-json}, a JSON array of</p>
 * <pre>
 *   {"requestorId": "191fd7cc-…",        required, compared exactly
 *    "appNames": ["firebase"],           optional; the app_name the caller may send
 *    "apiKeySha256": "&lt;64 hex digits&gt;",  optional; SHA-256 of the X-Api-Key it sends
 *    "accessToken": true,                optional; an access_token is required
 *    "clientId": "firebase"}             optional; the client_id that token must carry
 * </pre>
 */
public final class ServerCallers {

    /** The outcome of {@link #authenticate}. */
    public enum Verdict {
        /** A registered caller that proved itself. */
        ALLOWED,
        /** No {@code requestor_id}, or one that is not registered. */
        UNKNOWN_REQUESTOR,
        /** A registered caller using an {@code app_name} it is not registered for. */
        NOT_ALLOWED,
        /** A registered caller without its credential. */
        NOT_AUTHENTICATED
    }

    private record Caller(Set<String> appNames, byte[] apiKeySha256, boolean accessToken, String clientId) {
    }

    private static final Set<String> FIELDS =
            Set.of("requestorId", "appNames", "apiKeySha256", "accessToken", "clientId");

    private static final ObjectMapper JSON =
            new ObjectMapper().enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);

    private final Map<String, Caller> callers;
    private final AccessTokenCheck accessTokens;

    private ServerCallers(Map<String, Caller> callers, AccessTokenCheck accessTokens) {
        this.callers = callers;
        this.accessTokens = accessTokens;
    }

    /**
     * @param json         the table; null or blank = no caller
     * @param accessTokens how access tokens are verified; null when not configured
     * @throws IllegalArgumentException for a table outside the format, a caller without a
     *                                  credential, or an access-token caller that could
     *                                  never be verified
     */
    public static ServerCallers parse(String json, AccessTokenCheck accessTokens) {
        Map<String, Caller> callers = new LinkedHashMap<>();
        if (json == null || json.isBlank()) {
            return new ServerCallers(callers, accessTokens);
        }
        JsonNode root;
        try {
            root = JSON.readTree(json);
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("server-callers-json is not JSON");
        }
        if (root == null || !root.isArray()) {
            throw new IllegalArgumentException("server-callers-json must be a JSON array");
        }
        for (int i = 0; i < root.size(); i++) {
            JsonNode row = root.get(i);
            String at = "server-callers-json row " + i + ": ";
            if (!row.isObject()) {
                throw new IllegalArgumentException(at + "must be an object");
            }
            for (var names = row.fieldNames(); names.hasNext(); ) {
                if (!FIELDS.contains(names.next())) {
                    throw new IllegalArgumentException(at + "unknown field (known: " + new TreeSet<>(FIELDS) + ")");
                }
            }
            String requestorId = row.path("requestorId").isTextual() ? row.get("requestorId").asText() : "";
            if (requestorId.isBlank()) {
                throw new IllegalArgumentException(at + "requestorId is required");
            }
            Set<String> appNames = new LinkedHashSet<>();
            if (row.has("appNames")) {
                if (!row.get("appNames").isArray()) {
                    throw new IllegalArgumentException(at + "appNames must be an array of strings");
                }
                for (JsonNode name : row.get("appNames")) {
                    if (!name.isTextual() || name.asText().isBlank()) {
                        throw new IllegalArgumentException(at + "appNames must be an array of strings");
                    }
                    appNames.add(name.asText().toLowerCase(Locale.ROOT));
                }
            }
            byte[] apiKeySha256 = null;
            if (row.has("apiKeySha256")) {
                String hex = row.get("apiKeySha256").isTextual() ? row.get("apiKeySha256").asText() : "";
                if (!hex.matches("[0-9a-fA-F]{64}")) {
                    throw new IllegalArgumentException(at + "apiKeySha256 must be 64 hex digits");
                }
                apiKeySha256 = HexFormat.of().parseHex(hex);
            }
            if (row.has("accessToken") && !row.get("accessToken").isBoolean()) {
                throw new IllegalArgumentException(at + "accessToken must be true or false");
            }
            boolean accessToken = row.path("accessToken").asBoolean(false);
            String clientId = null;
            if (row.has("clientId")) {
                clientId = row.get("clientId").isTextual() ? row.get("clientId").asText() : "";
                if (clientId.isBlank() || !accessToken) {
                    throw new IllegalArgumentException(at + "clientId needs accessToken=true and a value");
                }
            }
            if (apiKeySha256 == null && !accessToken) {
                throw new IllegalArgumentException(at + "a caller needs a credential (apiKeySha256, accessToken or both)");
            }
            if (accessToken && accessTokens == null) {
                throw new IllegalArgumentException(at + "accessToken=true needs sas.ecs.ts43.access-token.*");
            }
            if (callers.put(requestorId, new Caller(Set.copyOf(appNames), apiKeySha256, accessToken, clientId)) != null) {
                throw new IllegalArgumentException(at + "the same requestorId appears twice");
            }
        }
        return new ServerCallers(callers, accessTokens);
    }

    public boolean isEmpty() {
        return callers.isEmpty();
    }

    /**
     * Decide whether the sender of {@code request} is a registered application server
     * that proved itself. Nothing about the temporary token is looked at here.
     *
     * @param apiKey the {@code X-Api-Key} the request carried, or null
     */
    public Verdict authenticate(Ts43Request request, String apiKey) {
        Caller caller = request.requestorId() == null ? null : callers.get(request.requestorId());
        if (caller == null) {
            return Verdict.UNKNOWN_REQUESTOR;
        }
        if (!caller.appNames().isEmpty() && (request.appName() == null
                || !caller.appNames().contains(request.appName().toLowerCase(Locale.ROOT)))) {
            return Verdict.NOT_ALLOWED;
        }
        if (caller.apiKeySha256() != null
                && (apiKey == null || !MessageDigest.isEqual(caller.apiKeySha256(), sha256(apiKey)))) {
            return Verdict.NOT_AUTHENTICATED;
        }
        if (caller.accessToken() && (request.accessToken() == null || accessTokens == null
                || !accessTokens.accepts(request.accessToken(), caller.clientId()))) {
            return Verdict.NOT_AUTHENTICATED;
        }
        return Verdict.ALLOWED;
    }

    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
