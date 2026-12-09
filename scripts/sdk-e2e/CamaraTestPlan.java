/*
 * Silent Auth — Restlink (Ethiopia).
 * Runner for the official CAMARA test plans (Gherkin): Number Verification r4.2
 * (API v2.1.1) and SimSwap r4.3 (sim-swap v2.2.0), against the PACKAGED
 * sas-camara + sas-ecs. Run by scripts/camara-test-plan.sh inside a private
 * network namespace; shares the device/bank helpers of Nv2Conformance.java.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import et.restlink.nvbackend.AccessToken;
import et.restlink.nvbackend.Jose;
import et.restlink.nvbackend.NumberVerificationBackend;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The scenario list is not written here: it is read from the four feature files
 * of the official test plan. Every scenario tag (and every row of a Scenario
 * Outline) must have an implementation below, or the runner refuses to finish —
 * that is what makes "all scenarios" checkable.
 *
 * <pre>
 *   --list &lt;repo root&gt;                       parse the feature files, print the tags and which have an implementation
 *   --emit-clients &lt;dir&gt;                     client keys + the clients JSON the gateway is started with
 *   --emit-subscribers                        the lab subscriber table sas-ecs is started with (JSON, no spaces)
 *   --run &lt;repo root&gt; &lt;dir&gt; &lt;ttl&gt; &lt;phase&gt;    run the scenarios of one phase, write &lt;dir&gt;/results-&lt;phase&gt;.tsv
 *   --report &lt;repo root&gt; &lt;dir&gt;              one line per tag, totals, exit 0 only with no FAIL and no missing tag
 * </pre>
 *
 * Phases: {@code unlimited} — the gateway keeps SIM-change history without a limit (the default);
 * {@code limited} — the gateway is started with {@code sas.simswap.monitored-period-days}, for the
 * scenarios the test plan reserves to providers with a restricted monitored period.
 *
 * <p>NOT APPLICABLE is accepted only with a reason that is a line of the scenario in the feature file
 * (a condition the test plan itself states); anything else counts as a failure.</p>
 */
public class CamaraTestPlan {

    static final String CAM = Nv2Conformance.CAM;
    static final String API = CAM + "/camara";
    static final String PHASE_UNLIMITED = "unlimited";
    static final String PHASE_LIMITED = "limited";

    /** The four feature files, relative to the repository root, in report order. */
    static final List<String> FEATURES = List.of(
            "docs/research/camara/r4.2/number-verification-phoneNumberVerify.feature",
            "docs/research/camara/r4.2/number-verification-phoneNumberShare.feature",
            "docs/research/camara_sim_swap/r4.3/sim-swap-checkSimSwap.feature",
            "docs/research/camara_sim_swap/r4.3/sim-swap-retrieveSimSwapDate.feature");

    static final String NA_SEPARATOR = " || ";

    enum Verdict { PASS, FAIL, NA }

    record Outcome(Verdict verdict, String detail) {
        static Outcome pass(String detail) {
            return new Outcome(Verdict.PASS, detail);
        }

        static Outcome fail(String detail) {
            return new Outcome(Verdict.FAIL, detail);
        }

        /**
         * @param condition a fragment of a line of this scenario in the feature file: the condition the
         *                  test plan itself puts on the scenario
         * @param why       why that condition does not hold for this gateway
         */
        static Outcome notApplicable(String condition, String why) {
            return new Outcome(Verdict.NA, condition + NA_SEPARATOR + why);
        }
    }

    /** One scenario tag of a feature file. {@code examples} is empty unless it is a Scenario Outline. */
    record Scenario(String operation, String tag, String title, List<String> lines, List<String> examples) {
    }

    @FunctionalInterface
    interface Impl {
        /** @param example the Examples row value of an outline, {@code null} for a plain scenario */
        Outcome run(String example) throws Exception;
    }

    record Registered(String phase, Impl impl) {
    }

    static final Map<String, Registered> IMPLS = new LinkedHashMap<>();

    static void scenario(String tag, Impl impl) {
        scenario(tag, PHASE_UNLIMITED, impl);
    }

    static void scenario(String tag, String phase, Impl impl) {
        if (IMPLS.put(tag, new Registered(phase, impl)) != null) {
            throw new IllegalStateException("scenario registered twice: " + tag);
        }
    }

    // ================================================================== main

    public static void main(String[] args) throws Exception {
        switch (args.length == 0 ? "" : args[0]) {
            case "--emit-clients" -> Nv2Conformance.main(args);
            case "--emit-subscribers" -> System.out.println(labSubscribers());
            case "--emit-monitored-days" -> System.out.println(MONITORED_DAYS);
            case "--list" -> {
                register();
                list(parseAll(Path.of(args[1])));
            }
            case "--run" -> {
                register();
                Path dir = Path.of(args[2]);
                run(parseAll(Path.of(args[1])), dir, Long.parseLong(args[3]), args[4]);
            }
            case "--report" -> {
                register();
                System.exit(report(parseAll(Path.of(args[1])), Path.of(args[2])));
            }
            default -> {
                System.err.println("usage: --list <root> | --emit-clients <dir> | --run <root> <dir> <ttl> <phase> | --report <root> <dir>");
                System.exit(2);
            }
        }
    }

    // ================================================================== feature files

    static List<Scenario> parseAll(Path root) throws Exception {
        List<Scenario> all = new ArrayList<>();
        for (String f : FEATURES) {
            all.addAll(parse(Files.readAllLines(root.resolve(f))));
        }
        return all;
    }

    /**
     * Gherkin subset the CAMARA test plans use: one {@code @tag} line, then {@code Scenario:} or
     * {@code Scenario Outline:}, steps, and for an outline an {@code Examples:} table with one column.
     * The comment lines directly above the tag and inside the scenario are kept: they carry the
     * conditions under which the test plan says a scenario applies.
     */
    static List<Scenario> parse(List<String> text) {
        List<Scenario> out = new ArrayList<>();
        String operation = null;
        List<String> above = new ArrayList<>();
        String tag = null;
        String title = null;
        List<String> lines = null;
        List<String> examples = null;
        boolean inExamples = false;
        boolean inSteps = false;
        for (String raw : text) {
            String line = raw.trim();
            Matcher feature = Pattern.compile("^Feature:.*Operation\\s+(\\S+)\\s*$").matcher(line);
            if (feature.matches()) {
                operation = feature.group(1);
                continue;
            }
            if (line.startsWith("@")) {
                if (tag != null) {
                    out.add(new Scenario(operation, tag, title, lines, examples));
                }
                tag = line.substring(1).trim();
                if (tag.contains(" ")) {
                    throw new IllegalStateException("more than one tag on a line: " + line);
                }
                title = null;
                lines = new ArrayList<>(above);
                examples = new ArrayList<>();
                inExamples = false;
                inSteps = false;
                above = new ArrayList<>();
                continue;
            }
            if (tag == null || title == null) {
                // before the first scenario, or between a tag and its Scenario line
                Matcher sc = Pattern.compile("^Scenario(?: Outline)?:\\s*(.*)$").matcher(line);
                if (tag != null && sc.matches()) {
                    title = sc.group(1);
                    inSteps = true;
                } else if (line.startsWith("#")) {
                    above.add(line);
                } else if (line.isEmpty()) {
                    above = new ArrayList<>();
                }
                continue;
            }
            if (line.startsWith("Examples:")) {
                inExamples = true;
                inSteps = false;
                continue;
            }
            if (inExamples && line.startsWith("|")) {
                String cell = line.replace("|", " ").trim();
                if (!cell.matches("[A-Za-z_ ]+")) {         // skip the header row
                    examples.add(cell);
                }
                continue;
            }
            if (line.isEmpty()) {
                if (!inExamples) {
                    inSteps = false;
                }
                above = new ArrayList<>();
                continue;
            }
            if (inSteps) {
                lines.add(line);                            // steps and comments inside the scenario
            } else if (line.startsWith("#")) {
                above.add(line);                            // belongs to the next tag
            }
        }
        if (tag != null) {
            out.add(new Scenario(operation, tag, title, lines, examples));
        }
        for (Scenario s : out) {
            if (s.operation() == null || s.title() == null) {
                throw new IllegalStateException("cannot parse scenario " + s.tag());
            }
        }
        return out;
    }

    static void list(List<Scenario> scenarios) {
        int missing = 0;
        for (Scenario s : scenarios) {
            boolean has = IMPLS.containsKey(s.tag());
            missing += has ? 0 : 1;
            System.out.printf("%-13s %-21s @%s%s%n", has ? "implemented" : "UNIMPLEMENTED", s.operation(), s.tag(),
                    s.examples().isEmpty() ? "" : " " + s.examples());
        }
        System.out.println(scenarios.size() + " scenario tags, " + missing + " without an implementation");
        System.exit(missing == 0 ? 0 : 2);
    }

    // ================================================================== run one phase

    static void run(List<Scenario> scenarios, Path dir, long ttl, String phase) throws Exception {
        setUp(dir, ttl, phase);
        StringBuilder tsv = new StringBuilder();
        for (Scenario s : scenarios) {
            Registered r = IMPLS.get(s.tag());
            if (r == null || !r.phase().equals(phase)) {
                continue;
            }
            List<String> rows = s.examples().isEmpty() ? java.util.Collections.singletonList(null) : s.examples();
            for (String example : rows) {
                Outcome o;
                try {
                    o = r.impl().run(example);
                } catch (Exception | AssertionError e) {
                    o = Outcome.fail(e.getClass().getSimpleName() + ": " + e.getMessage());
                }
                String detail = o.detail() == null ? "" : o.detail().replace('\t', ' ').replace('\n', ' ');
                System.out.printf("  %-4s @%s%s — %s%n", o.verdict(), s.tag(), example == null ? "" : " [" + example + "]", detail);
                tsv.append(s.tag()).append('\t').append(example == null ? "" : example).append('\t')
                        .append(o.verdict()).append('\t').append(detail).append('\n');
            }
        }
        Files.writeString(dir.resolve("results-" + phase + ".tsv"), tsv.toString());
    }

    // ================================================================== report

    static int report(List<Scenario> scenarios, Path dir) throws Exception {
        Map<String, List<String[]>> results = new LinkedHashMap<>();
        try (var files = Files.list(dir)) {
            for (Path f : files.filter(p -> p.getFileName().toString().matches("results-.*\\.tsv")).sorted().toList()) {
                for (String row : Files.readAllLines(f)) {
                    String[] c = row.split("\t", -1);
                    results.computeIfAbsent(c[0], k -> new ArrayList<>()).add(c);
                }
            }
        }
        Map<String, int[]> perOperation = new LinkedHashMap<>();
        int[] total = new int[4];                                // PASS, FAIL, NA, missing
        for (Scenario s : scenarios) {
            int[] op = perOperation.computeIfAbsent(s.operation(), k -> new int[4]);
            List<String[]> rows = results.getOrDefault(s.tag(), List.of());
            int expected = Math.max(1, s.examples().size());
            String verdict;
            String detail;
            int slot;
            if (!IMPLS.containsKey(s.tag())) {
                verdict = "UNIMPLEMENTED";
                detail = "no implementation in the runner";
                slot = 3;
            } else if (rows.size() != expected) {
                verdict = "NOT RUN";
                detail = rows.size() + " of " + expected + " result(s) recorded";
                slot = 3;
            } else {
                Outcome o = merge(s, rows);
                verdict = switch (o.verdict()) {
                    case PASS -> "PASS";
                    case FAIL -> "FAIL";
                    case NA -> "NOT APPLICABLE";
                };
                detail = o.detail();
                slot = o.verdict().ordinal();
            }
            op[slot]++;
            total[slot]++;
            System.out.printf("%-14s %-21s @%s — %s%n", verdict, s.operation(), s.tag(), detail);
        }
        System.out.println();
        for (var e : perOperation.entrySet()) {
            System.out.printf("%-21s %s%n", e.getKey(), totals(e.getValue()));
        }
        System.out.printf("%-21s %s%n", "TOTAL", totals(total));
        List<String> stale = new ArrayList<>(IMPLS.keySet());
        stale.removeAll(scenarios.stream().map(Scenario::tag).toList());
        if (!stale.isEmpty()) {
            System.out.println("implementations for tags the feature files do not contain: " + stale);
        }
        boolean ok = total[1] == 0 && total[3] == 0 && stale.isEmpty();
        System.out.println(ok ? "RESULT: no failure, no scenario without an implementation"
                : "RESULT: NOT CLEAN — " + total[1] + " failed, " + total[3] + " unimplemented or not run");
        return ok ? 0 : 1;
    }

    /** An outline passes only when every row passes; a NOT APPLICABLE reason must be a line of the scenario. */
    static Outcome merge(Scenario s, List<String[]> rows) {
        List<String> details = new ArrayList<>();
        Verdict worst = Verdict.PASS;
        for (String[] c : rows) {
            Verdict v = Verdict.valueOf(c[2]);
            String detail = c[3];
            if (v == Verdict.NA) {
                int cut = c[3].indexOf(NA_SEPARATOR);
                String condition = cut < 0 ? c[3] : c[3].substring(0, cut);
                String why = cut < 0 ? "" : c[3].substring(cut + NA_SEPARATOR.length());
                String line = s.lines().stream().filter(l -> l.contains(condition)).findFirst().orElse(null);
                if (line == null || condition.isBlank() || why.isBlank()) {
                    v = Verdict.FAIL;
                    detail = "NOT APPLICABLE claimed with a condition the feature file does not state: " + c[3];
                } else {
                    detail = "feature file: \"" + line.replaceFirst("^#\\s*", "") + "\" — here: " + why;
                }
            }
            if (v == Verdict.FAIL || (v == Verdict.NA && worst == Verdict.PASS)) {
                worst = v;
            }
            details.add((c[1].isEmpty() ? "" : "[" + c[1] + "] ") + detail);
        }
        return new Outcome(worst, String.join("; ", details));
    }

    static String totals(int[] t) {
        return (t[0] + t[1] + t[2] + t[3]) + " tags: " + t[0] + " PASS, " + t[1] + " FAIL, " + t[2]
                + " NOT APPLICABLE, " + t[3] + " unimplemented or not run";
    }

    // ================================================================== fixtures

    static final String MSISDN = Nv2Conformance.MSISDN;          // the lab resolver binds 10.20.30.40:55555 to it
    static final String OTHER = Nv2Conformance.OTHER;
    static final String VERIFY = "/number-verification/v2/verify";
    static final String SHARE = "/number-verification/v2/device-phone-number";
    /** Tenant keys the gateway is started with (camara-test-plan.sh): unmetered, and capped at 2 calls. */
    static final String KEY_PLAN = "key-plan";
    static final String KEY_METERED = "key-metered";
    /** PhoneNumber schema of both APIs. */
    static final Pattern E164 = Pattern.compile("^\\+[1-9][0-9]{4,14}$");

    static NumberVerificationBackend nv;
    static Jose bankA;
    static long ttlSeconds;
    /** Tokens issued at set-up and left to expire, one per operation. */
    static final Map<String, AccessToken> expiring = new LinkedHashMap<>();
    static Instant expiringIssuedAt;

    static void setUp(Path dir, long ttl, String phase) throws Exception {
        bankA = Jose.fromPrivateJwk(Files.readString(dir.resolve("keys").resolve("bank-a.jwk")));
        nv = Nv2Conformance.backend("bank-a", bankA, null);
        ttlSeconds = ttl;
        if (PHASE_UNLIMITED.equals(phase)) {
            expiring.put(VERIFY, threeLegged(NumberVerificationBackend.SCOPE_VERIFY));
            expiring.put(SHARE, threeLegged(NumberVerificationBackend.SCOPE_DEVICE_PHONE_NUMBER));
            expiring.put(CHECK, threeLegged(SCOPE_CHECK));
            expiring.put(RETRIEVE, threeLegged(SCOPE_RETRIEVE));
            expiringIssuedAt = Instant.now();
        }
    }

    // ---- SIM Swap fixtures -----------------------------------------------------

    static final String CHECK = "/sim-swap/v2/check";
    static final String RETRIEVE = "/sim-swap/v2/retrieve-date";
    static final String SCOPE_CHECK = NumberVerificationBackend.SCOPE_SIM_SWAP_CHECK;
    static final String SCOPE_RETRIEVE = NumberVerificationBackend.SCOPE_SIM_SWAP_RETRIEVE_DATE;

    /** History window of the {@code limited} phase, in days: below the spec's maxAge limit of 2400 h. */
    static final int MONITORED_DAYS = 90;

    /**
     * Lab subscribers of the in-memory HLR, by what the test plan needs. "Swapped in the last
     * N hours" is a SIM changed N-1 hours ago: sas-ecs dates the rows when it boots, so a swap
     * seeded at exactly N hours would already be older than N when the scenario runs.
     */
    static final Map<String, String> SWAPPED_IN_LAST = Map.of(
            "12", "+251900000011", "24", "+251900000023", "120", "+251900000119", "260", "+251900000259");
    static final long NEVER_SWAPPED_ACTIVATED_HOURS_AGO = 300;
    static final String NEVER_SWAPPED = "+251900000300";
    static final String NEVER_HAD_A_SIM = "+251900000900";
    /** Swapped 200 days ago: outside the 90-day window of the {@code limited} phase. */
    static final String SWAPPED_BEFORE_THE_WINDOW = "+251900004800";
    /** E.164 and assigned to nobody: neither the lab HLR nor the table knows it. */
    static final String NOBODY = "+251999999999";

    /** The lab subscriber table sas-ecs is started with (sas.ecs.lab.subscribers-json); no spaces. */
    static String labSubscribers() {
        StringBuilder b = new StringBuilder("[");
        int imsi = 100;
        for (var e : new java.util.TreeMap<>(SWAPPED_IN_LAST).entrySet()) {
            b.append(simRow(e.getValue(), imsi++, Long.parseLong(e.getKey()) - 1, 5000)).append(',');
        }
        b.append(simRow(NEVER_SWAPPED, imsi++, null, NEVER_SWAPPED_ACTIVATED_HOURS_AGO)).append(',');
        b.append(simRow(SWAPPED_BEFORE_THE_WINDOW, imsi, 4800L, 9000)).append(',');
        b.append("{\"msisdn\":\"").append(NEVER_HAD_A_SIM).append("\",\"hasSim\":false}]");
        return b.toString();
    }

    static String simRow(String msisdn, int imsiSuffix, Long swappedHoursAgo, long activatedHoursAgo) {
        return "{\"msisdn\":\"" + msisdn + "\",\"imsi\":\"636010000000" + imsiSuffix + "\",\"hasSim\":true,\"simChange\":"
                + (swappedHoursAgo == null ? "null" : "{\"hoursAgo\":" + swappedHoursAgo + "}")
                + ",\"activation\":{\"hoursAgo\":" + activatedHoursAgo + "}}";
    }

    // ---- tokens --------------------------------------------------------------

    /** Authorization code flow: bank backend SDK + the Android SDK device step on the cell bearer (amr mno). */
    static AccessToken threeLegged(String... scopes) throws Exception {
        return Nv2Conformance.authCode(nv, MSISDN, true, scopes);
    }

    /** CIBA with a {@code tel:} hint: the number is asserted by the client, not authenticated by the network. */
    static AccessToken asserted(String msisdn, String scope) throws Exception {
        return nv.ciba("tel:" + msisdn, scope);
    }

    /** Client credentials through the bank backend SDK: a valid token that identifies no phone number. */
    static AccessToken twoLegged(String scope) throws Exception {
        AccessToken t = nv.clientCredentials(scope);
        if (t.value() == null) {
            throw new IllegalStateException("the authorization server issued no client_credentials token for " + scope);
        }
        return t;
    }

    static String bearer(AccessToken t) {
        return "Bearer " + t.value();
    }

    /** A token of the right shape whose payload was altered after signing (same claims, other bytes). */
    static String tampered(AccessToken t) {
        String[] p = t.value().split("\\.");
        String claims = Nv2Conformance.claimsJson(t.value());
        return "Bearer " + p[0] + "." + Nv2Conformance.b64(claims.substring(0, claims.lastIndexOf('}')) + " }")
                + "." + p[2];
    }

    /** Waits until the tokens issued at set-up are past their lifetime, then returns the one for {@code path}. */
    static String expired(String path) throws Exception {
        long waitMs = Duration.between(Instant.now(), expiringIssuedAt.plusSeconds(ttlSeconds + 2)).toMillis();
        if (waitMs > 0) {
            System.out.println("   … waiting " + (waitMs + 999) / 1000 + " s for the tokens issued at set-up to expire");
            Thread.sleep(waitMs);
        }
        return bearer(expiring.get(path));
    }

    // ---- HTTP ----------------------------------------------------------------

    record Resp(int status, String contentType, String correlator, String sent, String body, Object json) {

        @SuppressWarnings("unchecked")
        Map<String, Object> object() {
            return json instanceof Map<?, ?> m ? (Map<String, Object>) m : null;
        }

        String shortBody() {
            String b = body == null ? "" : body.replaceAll("\\s+", " ");
            return status + " " + (b.length() > 150 ? b.substring(0, 150) + "…" : b);
        }
    }

    static Resp send(String method, String path, String authorization, String body) throws Exception {
        return send(method, path, authorization, body, UUID.randomUUID().toString(), KEY_PLAN);
    }

    /** One API request. {@code authorization} and {@code body} may be null (header removed / no body). */
    static Resp send(String method, String path, String authorization, String body, String correlator, String apiKey)
            throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(API + path)).timeout(Duration.ofSeconds(20))
                .header("x-correlator", correlator).header("X-Api-Key", apiKey);
        if (authorization != null) {
            b.header("Authorization", authorization);
        }
        if ("POST".equals(method)) {
            b.header("Content-Type", "application/json");
        }
        b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        HttpResponse<String> r = Nv2Conformance.HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
        Object json;
        try {
            json = new Json(r.body()).parse();
        } catch (RuntimeException e) {
            json = null;
        }
        return new Resp(r.statusCode(), r.headers().firstValue("Content-Type").orElse(""),
                r.headers().firstValue("x-correlator").orElse(null), correlator, r.body(), json);
    }

    // ---- assertions ----------------------------------------------------------

    /** Returns null when everything holds, else the first thing that does not. */
    static String firstFailure(String... problems) {
        for (String p : problems) {
            if (p != null) {
                return p;
            }
        }
        return null;
    }

    static String status(Resp r, int expected) {
        return r.status() == expected ? null : "answered " + r.shortBody() + ", expected " + expected;
    }

    /** "the response header Content-Type is application/json" and "x-correlator has same value as the request". */
    static String jsonAndCorrelator(Resp r) {
        if (!r.contentType().toLowerCase().startsWith("application/json")) {
            return "Content-Type is '" + r.contentType() + "'";
        }
        return r.sent().equals(r.correlator()) ? null : "x-correlator '" + r.correlator() + "' is not the one sent";
    }

    /** {@code $.name == value} in a 200 body. */
    static String property(Resp r, String name, Object expected) {
        Map<String, Object> o = r.object();
        if (o == null || !o.containsKey(name)) {
            return "no property " + name + " in " + r.shortBody();
        }
        return java.util.Objects.equals(o.get(name), expected) ? null
                : "$." + name + " is " + o.get(name) + ", expected " + expected;
    }

    /**
     * An error answer of the test plan: the HTTP status, {@code $.status}, {@code $.code}, and a
     * {@code $.message} that is a non-empty text (ErrorInfo: all three required).
     */
    static Outcome error(Resp r, int status, String code) {
        Map<String, Object> o = r.object();
        String problem = firstFailure(status(r, status),
                o == null ? "body is not a JSON object: " + r.shortBody() : null,
                o != null && !Integer.valueOf(status).equals(o.get("status")) ? "$.status is " + o.get("status") : null,
                o != null && !code.equals(o.get("code")) ? "$.code is " + o.get("code") + ", expected " + code : null,
                o != null && !(o.get("message") instanceof String m && !m.isBlank()) ? "$.message is not a text" : null);
        return problem == null ? Outcome.pass(status + " " + code + " — \"" + o.get("message") + "\"")
                : Outcome.fail(problem);
    }

    static Outcome verdict(String problem, String passDetail) {
        return problem == null ? Outcome.pass(passDetail) : Outcome.fail(problem);
    }

    // ================================================================== scenarios

    /** One {@code scenario(tag, …)} per tag of the feature files. */
    static void register() {
        registerVerify();
        registerShare();
        registerCheck();
        registerRetrieveDate();
        registerSimSwapCommon("check_sim_swap", CHECK, SCOPE_CHECK);
        registerSimSwapCommon("retrieve_sim_swap_date", RETRIEVE, SCOPE_RETRIEVE);
    }

    static String verifyBody(String property, String value) {
        return "{\"" + property + "\":\"" + value + "\"}";
    }

    static Outcome verifyExpecting(String body, boolean expected) throws Exception {
        Resp r = send("POST", VERIFY, bearer(threeLegged(NumberVerificationBackend.SCOPE_VERIFY)), body);
        return verdict(firstFailure(status(r, 200), property(r, "devicePhoneNumberVerified", expected)), r.shortBody());
    }

    // ---- Number Verification v2.1.1: phoneNumberVerify ---------------------------

    static void registerVerify() {
        scenario("phone_number_verify_01_generic_success_scenario", ex -> {
            Resp r = send("POST", VERIFY, bearer(threeLegged(NumberVerificationBackend.SCOPE_VERIFY)),
                    verifyBody("phoneNumber", MSISDN));
            Map<String, Object> o = r.object();
            // NumberVerificationMatchResponse: devicePhoneNumberVerified required, boolean
            return verdict(firstFailure(status(r, 200), jsonAndCorrelator(r),
                    o != null && o.get("devicePhoneNumberVerified") instanceof Boolean ? null
                            : "body is not a NumberVerificationMatchResponse: " + r.shortBody()),
                    r.shortBody() + ", application/json, x-correlator echoed");
        });
        scenario("phone_number_verify.02_validate_phone_number_success_true",
                ex -> verifyExpecting(verifyBody("phoneNumber", MSISDN), true));
        scenario("phone_number_verify.03_validate_phone_number_success_false",
                ex -> verifyExpecting(verifyBody("phoneNumber", OTHER), false));
        scenario("phone_number_verify.04_validate_hashed_phone_number_success_true",
                ex -> verifyExpecting(verifyBody("hashedPhoneNumber", NumberVerificationBackend.hashPhoneNumber(MSISDN)), true));
        scenario("phone_number_verify.05_validate_hashed_phone_number_success_false",
                ex -> verifyExpecting(verifyBody("hashedPhoneNumber", NumberVerificationBackend.hashPhoneNumber(OTHER)), false));

        scenario("phone_number_verify_400.1_no_request_body", ex -> error(
                send("POST", VERIFY, bearer(threeLegged(NumberVerificationBackend.SCOPE_VERIFY)), null),
                400, "INVALID_ARGUMENT"));
        scenario("phone_number_verify_400.2_empty_request_body", ex -> error(
                send("POST", VERIFY, bearer(threeLegged(NumberVerificationBackend.SCOPE_VERIFY)), "{}"),
                400, "INVALID_ARGUMENT"));
        scenario("phone_number_verify_400.3_invalid_request_non_existing_property", ex -> error(
                send("POST", VERIFY, bearer(threeLegged(NumberVerificationBackend.SCOPE_VERIFY)),
                        verifyBody("additional_property", "foo_value")), 400, "INVALID_ARGUMENT"));
        scenario("phone_number_verify_400.4_both_phone_number_and_hashed_in_request", ex -> error(
                send("POST", VERIFY, bearer(threeLegged(NumberVerificationBackend.SCOPE_VERIFY)),
                        "{\"phoneNumber\":\"" + MSISDN + "\",\"hashedPhoneNumber\":\""
                                + NumberVerificationBackend.hashPhoneNumber(MSISDN) + "\"}"), 400, "INVALID_ARGUMENT"));

        scenario("phone_number_verify_401.1_no_authorization_header", ex -> error(
                send("POST", VERIFY, null, verifyBody("phoneNumber", MSISDN)), 401, "UNAUTHENTICATED"));
        scenario("phone_number_verify_401.2_expired_access_token", ex -> error(
                send("POST", VERIFY, expired(VERIFY), verifyBody("phoneNumber", MSISDN)), 401, "UNAUTHENTICATED"));
        scenario("phone_number_verify_401.3_invalid_access_token", ex -> error(
                send("POST", VERIFY, tampered(threeLegged(NumberVerificationBackend.SCOPE_VERIFY)),
                        verifyBody("phoneNumber", MSISDN)), 401, "UNAUTHENTICATED"));

        // a network-authenticated token whose only scope is the other operation's
        scenario("phoneNumberVerify_403.1_invalid_token_permissions", ex -> error(
                send("POST", VERIFY, bearer(threeLegged(NumberVerificationBackend.SCOPE_DEVICE_PHONE_NUMBER)),
                        verifyBody("phoneNumber", MSISDN)), 403, "PERMISSION_DENIED"));
        scenario("phoneNumberVerify_403.2_not_authenticated_using_network_or_sim_based_authentication", ex -> error(
                send("POST", VERIFY, bearer(asserted(MSISDN, NumberVerificationBackend.SCOPE_VERIFY)),
                        verifyBody("phoneNumber", MSISDN)),
                403, "NUMBER_VERIFICATION.USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK"));

        scenario("phone_number_verify_C02.01_phone_number_not_schema_compliant", ex -> error(
                send("POST", VERIFY, bearer(twoLegged(NumberVerificationBackend.SCOPE_VERIFY)),
                        verifyBody("phoneNumber", "0911111111")), 400, "INVALID_ARGUMENT"));
    }

    // ---- Number Verification v2.1.1: phoneNumberShare ----------------------------

    static void registerShare() {
        scenario("phone_number_share_01_generic_success_scenario", ex -> {
            Resp r = send("GET", SHARE, bearer(threeLegged(NumberVerificationBackend.SCOPE_DEVICE_PHONE_NUMBER)), null);
            Map<String, Object> o = r.object();
            // NumberVerificationShareResponse: devicePhoneNumber required, PhoneNumber pattern
            return verdict(firstFailure(status(r, 200), jsonAndCorrelator(r),
                    o != null && o.get("devicePhoneNumber") instanceof String n && E164.matcher(n).matches() ? null
                            : "body is not a NumberVerificationShareResponse: " + r.shortBody()),
                    "200 with a devicePhoneNumber in E.164, application/json, x-correlator echoed");
        });
        scenario("phone_number_share_02_success_scenario", ex -> {
            Resp r = send("GET", SHARE, bearer(threeLegged(NumberVerificationBackend.SCOPE_DEVICE_PHONE_NUMBER)), null);
            return verdict(firstFailure(status(r, 200), property(r, "devicePhoneNumber", MSISDN)),
                    "200, devicePhoneNumber is the number the network authenticated");
        });
        scenario("phone_number_share_400.1_invalid_x-correlator", ex -> error(
                send("GET", SHARE, bearer(threeLegged(NumberVerificationBackend.SCOPE_DEVICE_PHONE_NUMBER)), null,
                        "not a valid correlator !", KEY_PLAN), 400, "INVALID_ARGUMENT"));
        scenario("phone_number_share_401.1_no_authorization_header", ex -> error(
                send("GET", SHARE, null, null), 401, "UNAUTHENTICATED"));
        scenario("phone_number_share_401.2_expired_access_token", ex -> error(
                send("GET", SHARE, expired(SHARE), null), 401, "UNAUTHENTICATED"));
        scenario("phone_number_share_401.3_invalid_access_token", ex -> error(
                send("GET", SHARE, tampered(threeLegged(NumberVerificationBackend.SCOPE_DEVICE_PHONE_NUMBER)), null),
                401, "UNAUTHENTICATED"));
        scenario("phoneNumberShare_403.1_invalid_token_permissions", ex -> error(
                send("GET", SHARE, bearer(threeLegged(NumberVerificationBackend.SCOPE_VERIFY)), null),
                403, "PERMISSION_DENIED"));
        scenario("phoneNumberShare_403.2_not_authenticated_using_network_or_sim_based_authentication", ex -> error(
                send("GET", SHARE, bearer(asserted(MSISDN, NumberVerificationBackend.SCOPE_DEVICE_PHONE_NUMBER)), null),
                403, "NUMBER_VERIFICATION.USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK"));
    }

    // ---- SIM Swap v2.2.0: both operations ---------------------------------------

    /** {@code {"phoneNumber":…,"maxAge":…}} with either part left out when null; {@code maxAge} is raw JSON. */
    static String swapBody(String phoneNumber, String maxAgeJson) {
        List<String> parts = new ArrayList<>();
        if (phoneNumber != null) {
            parts.add("\"phoneNumber\":\"" + phoneNumber + "\"");
        }
        if (maxAgeJson != null) {
            parts.add("\"maxAge\":" + maxAgeJson);
        }
        return "{" + String.join(",", parts) + "}";
    }

    /** One call about a lab subscriber: a 2-legged token, the number in the body. */
    static Resp about(String path, String scope, String msisdn, String maxAgeJson) throws Exception {
        return send("POST", path, bearer(twoLegged(scope)), swapBody(msisdn, maxAgeJson));
    }

    static Outcome swapped(Resp r, boolean expected) {
        return verdict(firstFailure(status(r, 200), property(r, "swapped", expected)), r.shortBody());
    }

    /** The scenarios the two feature files share, tag for tag: 401, C02 (phone number), 429. */
    static void registerSimSwapCommon(String prefix, String path, String scope) {
        scenario(prefix + "_401.1_no_authorization_header", ex -> error(
                send("POST", path, null, swapBody(MSISDN, null)), 401, "UNAUTHENTICATED"));
        scenario(prefix + "_401.2_expired_access_token", ex -> error(
                send("POST", path, expired(path), "{}"), 401, "UNAUTHENTICATED"));
        scenario(prefix + "_401.3_invalid_access_token", ex -> error(
                send("POST", path, tampered(threeLegged(scope)), "{}"), 401, "UNAUTHENTICATED"));

        scenario(prefix + "_C02.01_phone_number_not_schema_compliant", ex -> error(
                about(path, scope, "0911111111", null), 400, "INVALID_ARGUMENT"));
        scenario(prefix + "_C02.02_phone_number_not_found", ex -> error(
                about(path, scope, NOBODY, null), 404, "IDENTIFIER_NOT_FOUND"));
        scenario(prefix + "_C02.03_unnecessary_phone_number", ex -> error(
                send("POST", path, bearer(threeLegged(scope)), swapBody(MSISDN, null)), 422, "UNNECESSARY_IDENTIFIER"));
        scenario(prefix + "_C02.04_missing_phone_number", ex -> error(
                about(path, scope, null, null), 422, "MISSING_IDENTIFIER"));
        scenario(prefix + "_C02.05_phone_number_not_supported", ex -> Outcome.notApplicable(
                "the service is not available for all phone numbers commercialized by the operator",
                "SIM Swap is offered for every number of the operator; the gateway never answers SERVICE_NOT_APPLICABLE"));

        // The gateway is started with a tenant capped at 2 calls (camara-test-plan.sh): the limit it enforces.
        scenario(prefix + "_429.1_too_many_requests", ex -> {
            Resp last = null;
            for (int call = 1; call <= 4; call++) {
                last = send("POST", path, bearer(twoLegged(scope)), swapBody(SWAPPED_IN_LAST.get("12"), null),
                        UUID.randomUUID().toString(), KEY_METERED);
                if (last.status() == 429) {
                    break;
                }
                if (last.status() != 200) {
                    return Outcome.fail("call " + call + " below the limit answered " + last.shortBody());
                }
            }
            Outcome limit = error(last, 429, "TOO_MANY_REQUESTS");
            String headers = jsonAndCorrelator(last);
            return limit.verdict() != Verdict.PASS || headers == null ? limit : Outcome.fail(headers);
        });
    }

    // ---- SIM Swap v2.2.0: checkSimSwap --------------------------------------------

    static void registerCheck() {
        scenario("check_sim_swap_1_generic_success_scenario", ex -> {
            Resp r = send("POST", CHECK, bearer(threeLegged(SCOPE_CHECK)), "{}");
            Map<String, Object> o = r.object();
            // CheckSimSwapInfo: swapped required, boolean
            return verdict(firstFailure(status(r, 200), jsonAndCorrelator(r),
                    o != null && o.get("swapped") instanceof Boolean ? null
                            : "body is not a CheckSimSwapInfo: " + r.shortBody()),
                    r.shortBody() + ", application/json, x-correlator echoed");
        });
        scenario("check_sim_swap_2_valid_sim_swap_no_max_age",
                ex -> swapped(about(CHECK, SCOPE_CHECK, SWAPPED_IN_LAST.get("120"), null), true));
        // swapped in the last <hours>, maxAge equal to <hours>
        scenario("check_sim_swap_3_valid_sim_swap_max_age",
                hours -> swapped(about(CHECK, SCOPE_CHECK, SWAPPED_IN_LAST.get(hours), hours), true));
        // swapped 259 hours ago, default maxAge (240)
        scenario("check_sim_swap_4_more_than_240_hours",
                ex -> swapped(about(CHECK, SCOPE_CHECK, SWAPPED_IN_LAST.get("260"), null), false));
        // swapped 119 hours ago, maxAge 118
        scenario("check_sim_swap_5_out_of_max_age",
                ex -> swapped(about(CHECK, SCOPE_CHECK, SWAPPED_IN_LAST.get("120"), "118"), false));
        scenario("check_sim_swap_6_no_sim_swap_no_max_age",
                ex -> swapped(about(CHECK, SCOPE_CHECK, NEVER_SWAPPED, null), false));
        // never swapped, activated 300 hours ago (more than every <hours>), maxAge below <hours>
        scenario("check_sim_swap_7_no_sim_swap_with_max_age", hours -> swapped(
                about(CHECK, SCOPE_CHECK, NEVER_SWAPPED, String.valueOf(Integer.parseInt(hours) - 1)), false));

        // not of the schema's type (integer)
        scenario("check_sim_swap_400.1_invalid_max_age", ex -> error(
                send("POST", CHECK, bearer(threeLegged(SCOPE_CHECK)), swapBody(null, "\"ten\"")),
                400, "INVALID_ARGUMENT"));
        scenario("check_sim_swap_400.2_invalid_max_age_value", ex -> error(
                send("POST", CHECK, bearer(threeLegged(SCOPE_CHECK)), swapBody(null, "100000")),
                400, "OUT_OF_RANGE"));
        // 2400 h: valid for the spec, above the 90-day (2160 h) window of this phase
        scenario("check_sim_swap_400.3_max_age_out_of_monitored_period", PHASE_LIMITED, ex -> error(
                send("POST", CHECK, bearer(threeLegged(SCOPE_CHECK)), swapBody(null, "2400")),
                400, "OUT_OF_RANGE"));
    }

    // ---- SIM Swap v2.2.0: retrieveSimSwapDate -------------------------------------

    /** SimSwapInfo: latestSimChange required, an RFC 3339 date-time or null; monitoredPeriod optional, int 1..999. */
    static String simSwapInfo(Resp r) {
        Map<String, Object> o = r.object();
        if (o == null || !o.containsKey("latestSimChange")) {
            return "latestSimChange is required: " + r.shortBody();
        }
        Object date = o.get("latestSimChange");
        if (date != null && (!(date instanceof String s) || timestamp(s) == null)) {
            return "latestSimChange is neither a date-time nor null: " + r.shortBody();
        }
        if (o.containsKey("monitoredPeriod")
                && !(o.get("monitoredPeriod") instanceof Integer days && days >= 1 && days <= 999)) {
            return "monitoredPeriod is not an integer in 1..999: " + r.shortBody();
        }
        return null;
    }

    static Instant timestamp(String rfc3339) {
        try {
            return OffsetDateTime.parse(rfc3339).toInstant();
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** {@code $.latestSimChange} is a timestamp about {@code hoursAgo} hours back (sas-ecs dated it at boot). */
    static String changedAbout(Resp r, long hoursAgo) {
        Map<String, Object> o = r.object();
        Instant at = o != null && o.get("latestSimChange") instanceof String s ? timestamp(s) : null;
        if (at == null) {
            return "latestSimChange is not a timestamp: " + r.shortBody();
        }
        Duration drift = Duration.between(at, Instant.now().minus(Duration.ofHours(hoursAgo))).abs();
        return drift.compareTo(Duration.ofMinutes(20)) <= 0 ? null
                : "latestSimChange " + at + " is not about " + hoursAgo + " hours ago";
    }

    static void registerRetrieveDate() {
        scenario("retrieve_sim_swap_date_1_generic_success_scenario", ex -> {
            Resp r = send("POST", RETRIEVE, bearer(threeLegged(SCOPE_RETRIEVE)), "{}");
            return verdict(firstFailure(status(r, 200), jsonAndCorrelator(r), simSwapInfo(r)),
                    r.shortBody() + ", application/json, x-correlator echoed");
        });
        scenario("retrieve_sim_swap_date_2_valid_sim_swap", ex -> {
            Resp r = about(RETRIEVE, SCOPE_RETRIEVE, SWAPPED_IN_LAST.get("24"), null);
            return verdict(firstFailure(status(r, 200), simSwapInfo(r), changedAbout(r, 23)),
                    r.shortBody() + " — the swap of 23 hours ago");
        });
        scenario("retrieve_sim_swap_date_3_no_sim_swap_returns_activation_date", ex -> {
            Resp r = about(RETRIEVE, SCOPE_RETRIEVE, NEVER_SWAPPED, null);
            return verdict(firstFailure(status(r, 200), simSwapInfo(r),
                    changedAbout(r, NEVER_SWAPPED_ACTIVATED_HOURS_AGO)),
                    r.shortBody() + " — the activation of " + NEVER_SWAPPED_ACTIVATED_HOURS_AGO + " hours ago");
        });
        scenario("retrieve_sim_swap_date_4_sim_never_associated", ex -> {
            Resp r = about(RETRIEVE, SCOPE_RETRIEVE, NEVER_HAD_A_SIM, null);
            return verdict(firstFailure(status(r, 200), simSwapInfo(r), property(r, "latestSimChange", null)),
                    r.shortBody());
        });
        scenario("retrieve_sim_swap_date_5_no_sim_swap_or_activation_date_due_to_legal_constrain", PHASE_LIMITED,
                ex -> {
                    Resp r = about(RETRIEVE, SCOPE_RETRIEVE, SWAPPED_BEFORE_THE_WINDOW, null);
                    Map<String, Object> o = r.object();
                    // "optionally contains monitoredPeriod": when it is there, it is this provider's window
                    return verdict(firstFailure(status(r, 200), simSwapInfo(r), property(r, "latestSimChange", null),
                            o != null && o.containsKey("monitoredPeriod")
                                    && !Integer.valueOf(MONITORED_DAYS).equals(o.get("monitoredPeriod"))
                                    ? "monitoredPeriod is " + o.get("monitoredPeriod") + ", the window is "
                                            + MONITORED_DAYS + " days" : null),
                            r.shortBody() + " — swapped 200 days ago, window " + MONITORED_DAYS + " days");
                });
    }

    // ================================================================== JSON

    /** Just enough JSON to check an answer: objects, arrays, strings, numbers, true/false/null. */
    static final class Json {
        private final String s;
        private int i;

        Json(String s) {
            this.s = s == null ? "" : s;
        }

        Object parse() {
            Object v = value();
            ws();
            if (i != s.length()) {
                throw new IllegalArgumentException("trailing text");
            }
            return v;
        }

        private void ws() {
            while (i < s.length() && Character.isWhitespace(s.charAt(i))) {
                i++;
            }
        }

        private Object value() {
            ws();
            if (i >= s.length()) {
                throw new IllegalArgumentException("empty");
            }
            char c = s.charAt(i);
            if (c == '{') {
                i++;
                Map<String, Object> m = new LinkedHashMap<>();
                ws();
                if (s.charAt(i) == '}') {
                    i++;
                    return m;
                }
                while (true) {
                    ws();
                    String k = string();
                    ws();
                    expect(':');
                    m.put(k, value());
                    ws();
                    if (s.charAt(i) == ',') {
                        i++;
                    } else {
                        expect('}');
                        return m;
                    }
                }
            }
            if (c == '[') {
                i++;
                List<Object> l = new ArrayList<>();
                ws();
                if (s.charAt(i) == ']') {
                    i++;
                    return l;
                }
                while (true) {
                    l.add(value());
                    ws();
                    if (s.charAt(i) == ',') {
                        i++;
                    } else {
                        expect(']');
                        return l;
                    }
                }
            }
            if (c == '"') {
                return string();
            }
            for (String word : List.of("true", "false", "null")) {
                if (s.startsWith(word, i)) {
                    i += word.length();
                    return "null".equals(word) ? null : Boolean.valueOf(word);
                }
            }
            Matcher m = Pattern.compile("-?[0-9]+(\\.[0-9]+)?([eE][-+]?[0-9]+)?").matcher(s).region(i, s.length());
            if (!m.lookingAt()) {
                throw new IllegalArgumentException("unexpected character at " + i);
            }
            i = m.end();
            String n = m.group();
            return n.matches("-?[0-9]+") && n.length() < 10 ? (Object) Integer.valueOf(n) : (Object) Double.valueOf(n);
        }

        private void expect(char c) {
            if (i >= s.length() || s.charAt(i) != c) {
                throw new IllegalArgumentException("expected " + c + " at " + i);
            }
            i++;
        }

        private String string() {
            expect('"');
            StringBuilder b = new StringBuilder();
            while (s.charAt(i) != '"') {
                char c = s.charAt(i++);
                if (c == '\\') {
                    char e = s.charAt(i++);
                    switch (e) {
                        case 'n' -> b.append('\n');
                        case 't' -> b.append('\t');
                        case 'r' -> b.append('\r');
                        case 'b' -> b.append('\b');
                        case 'f' -> b.append('\f');
                        case 'u' -> {
                            b.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                            i += 4;
                        }
                        default -> b.append(e);
                    }
                } else {
                    b.append(c);
                }
            }
            i++;
            return b.toString();
        }
    }
}
