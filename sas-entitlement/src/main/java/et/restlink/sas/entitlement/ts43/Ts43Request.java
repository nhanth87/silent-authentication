/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The parameters of one entitlement configuration request: GSMA TS.43 v13.0 clause 2.3
 * (those kept from RCC.14 — {@code IMSI}, {@code token}, {@code vers}, {@code app},
 * {@code GID1}, {@code GID2}, the three {@code terminal_*} — and Table 4), clause 2.8.1
 * ({@code EAP_ID}), clause 6.2 (Table 27: {@code operation}, {@code operation_targets})
 * and clause 6.4.7.2 ({@code access_token}).
 *
 * <p>Read from the query string of a GET (clause 2.3) or from the JSON object of a POST
 * (clause 2.4), where a multi-valued {@code app} is an array. Parameters this server has
 * no use for are ignored; the ones it reads are checked for shape, and a malformed one
 * refuses the request (clause 2.10, Table 13: 400) — it is never dropped, because a
 * dropped {@code token} or {@code IMSI} would change who the request is about.</p>
 *
 * <p>{@code EAP_ID} is also accepted as {@code eap_id}: the Google carrier onboarding
 * guide v2.0 (Annex A, "EAP-AKA Round 1") names the field one way and shows it the
 * other.</p>
 *
 * @param apps             the requested AppIDs, in request order
 * @param operationTargets the comma-separated {@code operation_targets}, split
 */
public record Ts43Request(String eapId, String terminalId, String requestorId, List<String> apps,
                          String appName, String appVersion, String entitlementVersion, String vers,
                          String imsi, String gid1, String gid2, String token, String temporaryToken,
                          String accessToken, String operation, List<String> operationTargets) {

    /** A request that is refused before anything is looked at: {@link #status()} is the HTTP answer. */
    public static final class Rejected extends RuntimeException {
        private static final long serialVersionUID = 1L;

        private final int status;

        public Rejected(int status, String reason) {
            super(reason, null, false, false);
            this.status = status;
        }

        public int status() {
            return status;
        }
    }

    private static final String P_EAP_ID = "EAP_ID";
    private static final String P_EAP_ID_LOWER = "eap_id";
    private static final String P_APP = "app";

    /** Every parameter this server reads; anything else is ignored. */
    private static final Set<String> READ = Set.of(P_EAP_ID, P_EAP_ID_LOWER, "terminal_id", "requestor_id",
            P_APP, "app_name", "app_version", "entitlement_version", "vers", "IMSI", "GID1", "GID2",
            "token", "temporary_token", "access_token", "operation", "operation_targets");

    /** Longest free-text value read. */
    private static final int MAX_TEXT = 256;

    /**
     * Longest token value read. The temporary token is below 4 kB (Google carrier
     * onboarding guide v2.0, "Technical Requirements"); nothing longer can be one of ours.
     */
    private static final int MAX_TOKEN = 4096;

    /** Largest POST body read (twelve parameters, three of them tokens). */
    private static final int MAX_BODY = 16 * 1024;

    /** Clause 2.3, Table 4: {@code 1*DIGIT "." 1*DIGIT}. */
    private static final Pattern VERSION = Pattern.compile("[0-9]+\\.[0-9]+");
    /** Clause 2.3: AppIDs of the range ap2001-ap5999. */
    private static final Pattern APP_ID = Pattern.compile("ap[0-9]{4}");
    /** An integer; RCC.14 defines its meaning and is not available here, so only the shape is checked. */
    private static final Pattern VERS = Pattern.compile("-?[0-9]{1,9}");
    /** RFC 4187 §4.1.1.1: not more than 15 digits; MCC and MNC alone are 5 or 6. */
    private static final Pattern IMSI = Pattern.compile("[0-9]{6,15}");
    /** Clause 6.2, Table 27: operation names are single words. */
    private static final Pattern OPERATION = Pattern.compile("[A-Za-z0-9]{1,64}");
    /** No white space, no control characters: what a token or an identifier may be made of. */
    private static final Pattern VISIBLE = Pattern.compile("[\\x21-\\x7E]+");

    /** Reads the POST body: one flat object, no duplicate names, nothing after it. */
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    public Ts43Request {
        apps = apps == null ? List.of() : List.copyOf(apps);
        operationTargets = operationTargets == null ? List.of() : List.copyOf(operationTargets);
    }

    // ---- reading -----------------------------------------------------------------------

    /**
     * From the decoded query parameters of a GET (clause 2.3).
     *
     * @throws Rejected 400 for a malformed or repeated parameter
     */
    public static Ts43Request ofQuery(Map<String, List<String>> query) {
        Map<String, List<String>> read = new LinkedHashMap<>();
        if (query != null) {
            query.forEach((name, values) -> {
                if (READ.contains(name) && values != null && !values.isEmpty()) {
                    read.put(name, values);
                }
            });
        }
        return of(read);
    }

    /**
     * From the JSON object of a POST (clause 2.4, Table 6): string values, and for a
     * multi-valued {@code app} an array of strings.
     *
     * @throws Rejected 400 for a body that is not such an object
     */
    public static Ts43Request ofJson(String body) {
        if (body == null || body.isBlank() || body.length() > MAX_BODY) {
            throw bad("the request body is not a JSON object");
        }
        JsonNode root;
        try {
            root = JSON.readTree(body);
        } catch (JsonProcessingException e) {
            throw bad("the request body is not a JSON object");
        }
        if (root == null || !root.isObject()) {
            throw bad("the request body is not a JSON object");
        }
        Map<String, List<String>> read = new LinkedHashMap<>();
        for (Map.Entry<String, JsonNode> field : root.properties()) {
            String name = field.getKey();
            if (!READ.contains(name)) {
                continue;
            }
            JsonNode value = field.getValue();
            if (P_APP.equals(name) && value.isArray()) {
                List<String> apps = new ArrayList<>();
                for (JsonNode app : value) {
                    if (!app.isTextual()) {
                        throw bad("app must be a string or an array of strings");
                    }
                    apps.add(app.asText());
                }
                if (apps.isEmpty()) {
                    throw bad("app must name an AppID");
                }
                read.put(name, apps);
            } else if (value.isTextual() || value.isIntegralNumber()) {
                read.put(name, List.of(value.asText()));
            } else {
                throw bad(name + " must be a string");
            }
        }
        return of(read);
    }

    private static Ts43Request of(Map<String, List<String>> read) {
        String upper = single(read, P_EAP_ID, MAX_TEXT + 64);
        String lower = single(read, P_EAP_ID_LOWER, MAX_TEXT + 64);
        if (upper != null && lower != null && !upper.equals(lower)) {
            throw bad("EAP_ID and eap_id differ");
        }
        List<String> apps = new ArrayList<>();
        for (String app : read.getOrDefault(P_APP, List.of())) {
            if (app == null || !APP_ID.matcher(app).matches()) {
                throw bad("app is not an AppID");
            }
            if (!apps.contains(app)) {
                apps.add(app);
            }
        }
        String operation = matching(read, "operation", OPERATION);
        List<String> targets = new ArrayList<>();
        String rawTargets = single(read, "operation_targets", MAX_TEXT);
        if (rawTargets != null) {
            // Clause 6.2, Table 27: a comma-separated list of operation names.
            for (String target : rawTargets.split(",", -1)) {
                String name = target.trim();
                if (!OPERATION.matcher(name).matches()) {
                    throw bad("operation_targets is not a list of operations");
                }
                if (!targets.contains(name)) {
                    targets.add(name);
                }
            }
        }
        return new Ts43Request(upper != null ? upper : lower,
                visible(read, "terminal_id", MAX_TEXT), visible(read, "requestor_id", MAX_TEXT), apps,
                text(read, "app_name"), text(read, "app_version"),
                matching(read, "entitlement_version", VERSION), matching(read, "vers", VERS),
                matching(read, "IMSI", IMSI), text(read, "GID1"), text(read, "GID2"),
                visible(read, "token", MAX_TOKEN), visible(read, "temporary_token", MAX_TOKEN),
                visible(read, "access_token", MAX_TOKEN), operation, targets);
    }

    // ---- checks that need more than the shape ------------------------------------------

    /**
     * What every request must carry before the server looks further: the protocol
     * version (Table 4: required), at least one AppID (clause 2.3: how a client asks for
     * an entitlement), and a {@code terminal_id} unless a {@code requestor_id} stands in
     * for it (Table 4). The three {@code terminal_*} descriptions are required of the
     * client by Table 4 but decide nothing here — Android fills them with arbitrary
     * values — so their absence refuses nothing.
     *
     * @throws Rejected 400 (clause 2.10, Table 13)
     */
    public void requireBasics() {
        if (entitlementVersion == null) {
            throw bad("entitlement_version is required");
        }
        if (apps.isEmpty()) {
            throw bad("app is required");
        }
        if (terminalId == null && requestorId == null) {
            throw bad("terminal_id is required");
        }
    }

    /**
     * Clause 2.5: a server that does not support the version of the request answers 406.
     *
     * @throws Rejected 406 with the reason "protocol not supported"
     */
    public void requireSupportedVersion(int minMajor, int maxMajor) {
        String major = entitlementVersion == null ? "" : entitlementVersion.substring(
                0, entitlementVersion.indexOf('.'));
        // Longer than four digits cannot be a version this server knows; it is not parsed.
        int value = major.isEmpty() || major.length() > 4 ? -1 : Integer.parseInt(major);
        if (value < minMajor || value > maxMajor) {
            throw new Rejected(406, "protocol not supported");
        }
    }

    public boolean requests(String appId) {
        return apps.contains(appId);
    }

    @Override
    public String toString() {
        // Reaches log statements: no token, no IMSI, no NAI, no terminal identifier.
        return "Ts43Request[apps=" + apps + ", version=" + entitlementVersion
                + ", operation=" + operation + ", targets=" + operationTargets
                + ", eapId=" + (eapId != null) + ", token=" + (token != null)
                + ", temporaryToken=" + (temporaryToken != null)
                + ", requestor=" + (requestorId != null) + "]";
    }

    // ---- helpers -----------------------------------------------------------------------

    private static Rejected bad(String reason) {
        return new Rejected(400, reason);
    }

    /** The one value of a single-valued parameter, or null when absent. */
    private static String single(Map<String, List<String>> read, String name, int maxLength) {
        List<String> values = read.get(name);
        if (values == null) {
            return null;
        }
        if (values.size() != 1) {
            throw bad(name + " is given more than once");
        }
        String value = values.get(0);
        if (value == null || value.isEmpty() || value.length() > maxLength) {
            throw bad(name + " is empty or too long");
        }
        return value;
    }

    private static String matching(Map<String, List<String>> read, String name, Pattern shape) {
        String value = single(read, name, MAX_TEXT);
        if (value != null && !shape.matcher(value).matches()) {
            throw bad(name + " has the wrong format");
        }
        return value;
    }

    private static String visible(Map<String, List<String>> read, String name, int maxLength) {
        String value = single(read, name, maxLength);
        if (value != null && !VISIBLE.matcher(value).matches()) {
            throw bad(name + " has the wrong format");
        }
        return value;
    }

    /** Free text (a name, a version, a group identifier): printable, bounded. */
    private static String text(Map<String, List<String>> read, String name) {
        String value = single(read, name, MAX_TEXT);
        if (value != null && value.chars().anyMatch(Character::isISOControl)) {
            throw bad(name + " has the wrong format");
        }
        return value;
    }
}
