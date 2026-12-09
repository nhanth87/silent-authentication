/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap.ref;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;

/**
 * A client that sends what the Google carrier onboarding guide v2.0 (Annex A, "Android
 * Telephony =&gt; Carrier Entitlement Server" and "Firebase PNV Server =&gt; Carrier
 * Server") says Android Telephony and an application server send to a GSMA TS.43
 * entitlement server — the same headers, parameters and rounds — and checks every answer
 * against GSMA TS.43 v13.0. It is the client of {@code scripts/ts43-conformance.sh}, run
 * against the packaged sas-ecs and sas-camara with the HLR simulator behind them.
 *
 * <p><strong>The SIM is the independent one.</strong> EAP-AKA is answered by
 * {@link ReferenceEapAkaPeer} over {@link ReferenceUsim} and its own Milenage — the
 * reference implementation in the test tree of sas-entitlement, which shares no code with
 * the server. Those classes are package-private, so this file declares their package; it
 * lives under {@code scripts/sdk-e2e} all the same, outside every runtime module (an HTTP
 * client there would cross gate H24), and the conformance script compiles it against
 * {@code sas-entitlement/target/test-classes} and runs both from one class path. It needs
 * no library beyond the JDK.</p>
 *
 * <p><strong>Not a handset.</strong> It proves the wire against the two documents it was
 * written from, not interoperability with a Play-certified device.</p>
 *
 * <pre>
 * prepare &lt;dir&gt;                                    keys and registrations for the two servers
 * run &lt;ecs-url&gt; &lt;camara-url&gt; &lt;hlr-control-url&gt; &lt;dir&gt; &lt;per-imsi-limit&gt;
 * </pre>
 *
 * <p>Output: one line per check, {@code OK} or {@code FAIL}, with the matrix rows of
 * {@code docs/design/ts43-conformance-matrix.md} it proves; exit status 0 only when
 * every check passed. The subscriber is the lab one of the simulator; its vectors are
 * simulator output, which is why RAND and AUTN of the first Challenge are printed for
 * the capture check.</p>
 */
public final class Ts43AndroidClient {

    // ---- media types and names: GSMA TS.43 v13.0 ------------------------------------------

    /** Clause 2.8.1, Figure 2. */
    private static final String RELAY = "application/vnd.gsma.eap-relay.v1.0+json";
    private static final String XML = "text/vnd.wap.connectivity-xml";
    private static final String JSON = "application/json";

    /** Clause 2.2.1 (Table 5 shows the form): the client names itself "PRD-TS43 …". */
    private static final String USER_AGENT = "PRD-TS43 RefVendor/RefModel Entitlement/1.0 OS-Android/14";

    // ---- the lab subscriber of the HLR simulator --------------------------------------------

    private static final String IMSI = "655010000000001";
    private static final String MSISDN = "+251911111111";
    /** RFC 4187 §4.1.1.6: "0" | IMSI, then the realm; the form Annex A shows for EAP_ID. */
    private static final String REALM = "nai.epc.mnc001.mcc655.3gppnetwork.org";
    private static final String TERMINAL_ID = "356938035643809";

    private static final HexFormat HEX = HexFormat.of();
    /** The lab card: K and OPc of 3GPP TS 35.208 test set 1, which the simulator provisions. */
    private static final byte[] K = HEX.parseHex(MilenageTest.TS_35_208_SETS[0][1]);
    private static final byte[] OPC = HEX.parseHex(MilenageTest.TS_35_208_SETS[0][6]);
    /** Another subscriber's card: test set 3. */
    private static final byte[] OTHER_K = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][1]);
    private static final byte[] OTHER_OPC = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][6]);

    // ---- the application server (Annex A, "Vanilla TS.43 Step 4") ---------------------------

    /** The requestor_id the guide gives for the Firebase PNV server. */
    private static final String REQUESTOR_ID = "191fd7cc-f7cd-4bb4-a5d2-455ae1fb9a19";
    private static final String AGGREGATOR_CLIENT = "google-pnv";
    private static final String AGGREGATOR_KID = "ts43-conformance-1";
    private static final String PURPOSE = "dpv:FraudPreventionAndDetection";
    private static final String SCOPE_READ = "number-verification:device-phone-number:read";
    private static final String SCOPE_VERIFY = "number-verification:verify";

    private static final Pattern RELAY_BODY =
            Pattern.compile("\\s*\\{\\s*\"eap-relay-packet\"\\s*:\\s*\"([A-Za-z0-9+/=]+)\"\\s*\\}\\s*");

    /** HTTP/1.1 and no redirects: no upgrade offer goes out with a request, and nothing is followed. */
    private static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
            .followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(5)).build();

    private final String ecs;
    private final String camara;
    private final String hlr;
    private final Path dir;
    private final int perImsiLimit;
    private final List<String> deviceBodies = new ArrayList<>();
    private int checks;
    private int failures;

    private Ts43AndroidClient(String ecs, String camara, String hlr, Path dir, int perImsiLimit) {
        this.ecs = ecs;
        this.camara = camara;
        this.hlr = hlr;
        this.dir = dir;
        this.perImsiLimit = perImsiLimit;
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 2 && "prepare".equals(args[0])) {
            prepare(Path.of(args[1]));
            return;
        }
        if (args.length == 6 && "run".equals(args[0])) {
            Ts43AndroidClient client = new Ts43AndroidClient(args[1], args[2], args[3], Path.of(args[4]),
                    Integer.parseInt(args[5]));
            client.run();
            System.out.println();
            System.out.println(client.failures == 0
                    ? "ALL " + client.checks + " CHECKS PASS"
                    : client.failures + " of " + client.checks + " CHECKS FAIL");
            System.exit(client.failures == 0 ? 0 : 1);
        }
        System.err.println("usage: prepare <dir> | run <ecs-url> <camara-url> <hlr-control-url> <dir> <per-imsi-limit>");
        System.exit(2);
    }

    // ======================================================================== preparation

    /**
     * Writes what the two servers must be started with: the aggregator's client
     * registration for sas-camara ({@code camara-clients.json}) and the application
     * server's registration for sas-ecs ({@code ecs-callers.json}); and keeps the private
     * halves for the run ({@code aggregator.pkcs8}, {@code server-api-key}).
     */
    private static void prepare(Path dir) throws Exception {
        Files.createDirectories(dir);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pair = generator.generateKeyPair();
        Files.write(dir.resolve("aggregator.pkcs8"), pair.getPrivate().getEncoded());
        ECPublicKey pub = (ECPublicKey) pair.getPublic();
        String jwk = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"use\":\"sig\",\"alg\":\"ES256\",\"kid\":\"" + AGGREGATOR_KID
                + "\",\"x\":\"" + b64url(coordinate(pub.getW().getAffineX()))
                + "\",\"y\":\"" + b64url(coordinate(pub.getW().getAffineY())) + "\"}";
        Files.writeString(dir.resolve("camara-clients.json"), "{\"clients\":[{\"client_id\":\"" + AGGREGATOR_CLIENT
                + "\",\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks\":{\"keys\":[" + jwk + "]},"
                + "\"grant_types\":[\"urn:ietf:params:oauth:grant-type:jwt-bearer\"],"
                + "\"redirect_uris\":[\"https://aggregator.example/cb\"],"
                + "\"scopes\":[\"" + SCOPE_VERIFY + "\",\"" + SCOPE_READ + "\"],\"purposes\":[\"" + PURPOSE + "\"]}]}");
        byte[] key = new byte[24];
        new SecureRandom().nextBytes(key);
        String apiKey = b64url(key);
        Files.writeString(dir.resolve("server-api-key"), apiKey);
        Files.writeString(dir.resolve("ecs-callers.json"), "[{\"requestorId\":\"" + REQUESTOR_ID
                + "\",\"appNames\":[\"firebase\"],\"apiKeySha256\":\"" + HEX.formatHex(
                MessageDigest.getInstance("SHA-256").digest(apiKey.getBytes(StandardCharsets.UTF_8))) + "\"}]");
    }

    private static byte[] coordinate(BigInteger value) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[32];
        int length = Math.min(raw.length, 32);
        System.arraycopy(raw, raw.length - length, out, 32 - length, length);
        return out;
    }

    // ================================================================================ run

    private void run() throws Exception {
        String nai = "0" + IMSI + "@" + REALM;
        String apiKey = Files.readString(dir.resolve("server-api-key")).trim();

        // ---------------------------------------------------------------- EAP-AKA, two rounds
        heading("EAP-AKA over the relay media type (TS.43 2.8.1, Figure 2; Annex A Step 1)");
        ReferenceEapAkaPeer card = new ReferenceEapAkaPeer(K, OPC, 0, nai);
        long vectorsBefore = issuedVectors();
        Reply challenge = get(ecs, round1(nai), "Accept", RELAY, "User-Agent", USER_AGENT,
                "Accept-Language", "en-US,en;q=0.5");
        check("R-01 R-02 R-04 R-05", "round 1 is a GET on the one entitlement URL, with the guide's parameters",
                challenge.status() == 200, "HTTP " + challenge.status());
        check("R-19", "the Challenge is 200 " + RELAY + " with the single field eap-relay-packet",
                RELAY.equals(challenge.contentType()) && RELAY_BODY.matcher(challenge.text()).matches(),
                challenge.contentType() + " " + shorten(challenge.text()));
        String cookie = cookieOf(challenge);
        String setCookie = String.valueOf(challenge.header("set-cookie"));
        check("R-21", "the Challenge sets an opaque session cookie (Set-Cookie, HttpOnly, short-lived)",
                cookie != null && cookie.length() > 40 && setCookie.contains("HttpOnly") && setCookie.contains("Max-Age="),
                redactCookie(setCookie));
        byte[] request = relayOf(challenge);
        RefEapPacket eapChallenge = RefEapPacket.parse(request);
        byte[] rand = RefEapPacket.sixteenOf(eapChallenge.all(RefEapPacket.AT_RAND).get(0));
        byte[] autn = RefEapPacket.sixteenOf(eapChallenge.all(RefEapPacket.AT_AUTN).get(0));
        check("R-29 E-09", "the packet is EAP-Request/AKA-Challenge with AT_RAND, AT_AUTN and AT_MAC (RFC 4187 §9.3)",
                eapChallenge.code() == RefEapPacket.CODE_REQUEST && eapChallenge.type() == RefEapPacket.TYPE_AKA
                        && eapChallenge.subtype() == RefEapPacket.SUBTYPE_CHALLENGE
                        && eapChallenge.all(RefEapPacket.AT_MAC).size() == 1, "subtype " + eapChallenge.subtype());
        // Simulator vectors of the lab subscriber: printed so the capture can be searched for them.
        System.out.println("EVIDENCE rand=" + HEX.formatHex(rand) + " autn=" + HEX.formatHex(autn));
        check("R-06 E-17", "one vector was fetched for the IMSI inside EAP_ID",
                issuedVectors() == vectorsBefore + 1, "issued " + vectorsBefore + " -> " + issuedVectors());

        byte[] response = card.respond(request);
        RefEapPacket eapResponse = response == null ? null : RefEapPacket.parse(response);
        check("R-29 E-10 E-18", "the independent USIM accepted AUTN and the independent peer verified AT_MAC: it answers AT_RES",
                eapResponse != null && eapResponse.subtype() == RefEapPacket.SUBTYPE_CHALLENGE
                        && eapResponse.all(RefEapPacket.AT_RES).size() == 1,
                eapResponse == null ? "no answer" : "subtype " + eapResponse.subtype());
        Reply authenticated = post(ecs, relayBody(response), "Cookie", cookie, "User-Agent", USER_AGENT,
                "Accept", RELAY + "," + XML, "Content-Type", RELAY);
        check("R-03 R-20", "round 2 is a POST of the relay body under the cookie",
                authenticated.status() == 200, "HTTP " + authenticated.status());
        check("R-22", "after authentication: 200 " + XML + ", a wap-provisioningdoc version 1.1",
                XML.equals(authenticated.contentType()) && authenticated.text().contains("<wap-provisioningdoc version=\"1.1\">"),
                authenticated.contentType());
        Map<String, Map<String, String>> document = characteristics(authenticated.text());
        String authToken = document.getOrDefault("TOKEN", Map.of()).get("token");
        check("R-25", "VERS carries version and validity", document.containsKey("VERS")
                && isNumber(document.get("VERS").get("version")) && isNumber(document.get("VERS").get("validity")),
                String.valueOf(document.get("VERS")));
        check("R-26 R-32", "TOKEN carries the AuthToken and its validity",
                authToken != null && authToken.length() >= 43 && isNumber(document.get("TOKEN").get("validity"))
                        && !authToken.contains(IMSI), "validity " + document.getOrDefault("TOKEN", Map.of()).get("validity"));
        check("R-27 R-08", "one APPLICATION characteristic, for the requested AppID ap2014",
                "ap2014".equals(document.getOrDefault("APPLICATION", Map.of()).get("AppID")),
                String.valueOf(document.get("APPLICATION")));
        check("E-13", "a replayed answer finds no session (511)",
                post(ecs, relayBody(response), "Cookie", cookie, "Accept", RELAY + "," + XML, "Content-Type", RELAY)
                        .status() == 511, "");

        // ---------------------------------------------------------------- fast authentication
        heading("Fast authentication (TS.43 2.8.5)");
        long vectorsAfterAuth = issuedVectors();
        Reply fast = get(ecs, tokenRequest(authToken, null, null), "Accept", XML, "User-Agent", USER_AGENT);
        check("R-14 R-32", "a request with the AuthToken is served without EAP-AKA",
                fast.status() == 200 && authToken.equals(tokenOf(fast)), "HTTP " + fast.status());
        Map<String, String> both = tokenRequest(authToken, null, null);
        both.put("EAP_ID", nai);
        Reply withBoth = get(ecs, both, "Accept", RELAY + "," + XML, "User-Agent", USER_AGENT);
        check("R-31", "EAP_ID together with a valid token is served from the token",
                withBoth.status() == 200 && XML.equals(withBoth.contentType()), withBoth.contentType());
        check("R-31 R-32", "neither request cost a vector",
                issuedVectors() == vectorsAfterAuth, "issued " + vectorsAfterAuth + " -> " + issuedVectors());
        Map<String, String> otherTerminal = tokenRequest(authToken, null, null);
        otherTerminal.put("terminal_id", "490154203237518");
        check("R-07 R-33", "the token of another terminal, and a token never issued, get 511",
                get(ecs, otherTerminal, "Accept", XML).status() == 511
                        && get(ecs, tokenRequest("never-issued-token", null, null), "Accept", XML).status() == 511, "");
        Reply jsonPost = post(ecs, "{\"terminal_id\":\"" + TERMINAL_ID + "\",\"token\":\"" + authToken
                        + "\",\"app\":\"ap2014\",\"app_name\":\"Google-OGI\",\"entitlement_version\":\"12.0\",\"vers\":\"1\"}",
                "Accept", JSON, "Content-Type", JSON, "User-Agent", USER_AGENT);
        check("R-03 R-23", "the same request by POST with a JSON body gets the JSON document (Vers, Token, ap2014)",
                jsonPost.status() == 200 && JSON.equals(jsonPost.contentType()) && jsonPost.text().contains("\"Vers\":{")
                        && jsonPost.text().contains("\"Token\":{") && jsonPost.text().contains("\"ap2014\":{"),
                jsonPost.contentType());
        Reply zipped = get(ecs, tokenRequest(authToken, null, null), "Accept", XML, "Accept-Encoding", "gzip");
        check("R-24", "with Accept-Encoding: gzip the document is content-encoded",
                "gzip".equalsIgnoreCase(zipped.header("content-encoding"))
                        && gunzip(zipped.body()).contains("<wap-provisioningdoc"), "Content-Encoding " + zipped.header("content-encoding"));

        // ------------------------------------------------------------- AcquireTemporaryToken
        heading("AcquireTemporaryToken (TS.43 6.4.6, 6.5.7; Annex A Step 2)");
        Reply acquired = get(ecs, tokenRequest(authToken, "AcquireTemporaryToken", "GetPhoneNumber"),
                "Accept", XML, "User-Agent", USER_AGENT);
        Map<String, String> app = characteristics(acquired.text()).getOrDefault("APPLICATION", Map.of());
        String temporary = app.get("TemporaryToken");
        check("R-13 R-17 R-38", "GET with IMSI, token, operation and operation_targets is answered 200 " + XML,
                acquired.status() == 200 && XML.equals(acquired.contentType()), "HTTP " + acquired.status());
        check("R-39 R-28", "APPLICATION has TemporaryToken, TemporaryTokenExpiry, OperationTargets=GetPhoneNumber, OperationResult=1; TOKEN is repeated",
                temporary != null && "GetPhoneNumber".equals(app.get("OperationTargets")) && "1".equals(app.get("OperationResult"))
                        && "ap2014".equals(app.get("AppID")) && authToken.equals(tokenOf(acquired)),
                app.keySet().toString());
        long lifetime = temporary == null ? -1
                : OffsetDateTime.parse(app.get("TemporaryTokenExpiry")).toEpochSecond() - Instant.now().getEpochSecond();
        check("R-41", "TemporaryTokenExpiry is ISO 8601 with a zone and within five minutes",
                lifetime > 0 && lifetime <= 300, app.get("TemporaryTokenExpiry") + " (" + lifetime + " s)");
        check("R-43 R-51", "the temporary token is smaller than 4 kB and the number is not readable in it",
                temporary != null && temporary.length() < 4096 && !temporary.contains(MSISDN.substring(1)),
                (temporary == null ? 0 : temporary.length()) + " octets");
        Map<String, String> wrongImsi = tokenRequest(authToken, "AcquireTemporaryToken", "GetPhoneNumber");
        wrongImsi.put("IMSI", "655010000000002");
        check("R-13 R-35", "IMSI of another subscriber with this token is 403",
                get(ecs, wrongImsi, "Accept", XML).status() == 403, "");

        // ----------------------------------------------------- the gateway's JWT bearer grant
        heading("CAMARA route: JWT bearer at sas-camara, sub=operatortoken:<TemporaryToken> (matrix §4; Annex A CAMARA Step 3–4)");
        Reply token = jwtBearer(temporary);
        String accessToken = jsonString(token.text(), "access_token");
        check("R-40 R-42", "the gateway redeems the temporary token at sas-ecs and issues an access token",
                token.status() == 200 && accessToken != null, "HTTP " + token.status() + " " + shorten(token.text()));
        Reply number = get(camara + "/camara/number-verification/v2/device-phone-number", Map.of(),
                "Authorization", "Bearer " + accessToken, "x-correlator", "ts43-conformance-1");
        check("R-49", "that access token reads /device-phone-number: the number of the authenticated SIM",
                number.status() == 200 && MSISDN.equals(jsonString(number.text(), "devicePhoneNumber")),
                "HTTP " + number.status());
        Reply reused = get(camara + "/camara/number-verification/v2/device-phone-number", Map.of(),
                "Authorization", "Bearer " + accessToken, "x-correlator", "ts43-conformance-2");
        check("R-47", "the gateway's access token is single use too (Annex A, \"Technical Requirements\"): a second call is 401",
                reused.status() == 401, "HTTP " + reused.status());
        // A second temporary token, a second access token: /verify for the same SIM.
        String forVerify = jsonString(jwtBearer(acquire(authToken)).text(), "access_token");
        Reply verified = post(camara + "/camara/number-verification/v2/verify", "{\"phoneNumber\":\"" + MSISDN + "\"}",
                "Authorization", "Bearer " + forVerify, "Content-Type", JSON, "x-correlator", "ts43-conformance-3");
        check("R-49", "and /verify answers true for that number with an access token of its own",
                verified.status() == 200 && verified.text().replace(" ", "").contains("\"devicePhoneNumberVerified\":true"),
                "HTTP " + verified.status() + " " + shorten(verified.text()));
        Reply replay = jwtBearer(temporary);
        check("R-42", "a second grant with the same temporary token is refused (single use)",
                replay.status() == 400 && replay.text().contains("invalid_grant"), "HTTP " + replay.status());

        // ------------------------------------------------- GetPhoneNumber, device and server
        heading("GetPhoneNumber (TS.43 13.1.1, 13.1.2, 2.8.6; Annex A Vanilla Step 4)");
        Reply deviceAsk = get(ecs, tokenRequest(authToken, "GetPhoneNumber", null), "Accept", XML, "User-Agent", USER_AGENT);
        check("R-44 R-36", "on the device channel GetPhoneNumber is 405: the number is never returned to the device",
                deviceAsk.status() == 405 && deviceAsk.body().length == 0, "HTTP " + deviceAsk.status());
        check("R-46", "the temporary token the gateway spent is 401 for an application server (one ledger)",
                serverGetPhoneNumber(temporary, apiKey, true).status() == 401, "");
        String second = acquire(authToken);
        Reply served = serverGetPhoneNumber(second, apiKey, true);
        check("R-45 R-15 R-16 R-23", "a registered application server gets {\"Vers\",\"ap2014\":{\"MSISDN\"}} by POST with a JSON body",
                served.status() == 200 && JSON.equals(served.contentType()) && served.text().contains("\"Vers\":{")
                        && MSISDN.equals(jsonString(served.text(), "MSISDN")) && !served.text().contains("\"Token\""),
                "HTTP " + served.status());
        check("R-42 R-46", "the same temporary token again is 401 (Table 8)",
                serverGetPhoneNumber(second, apiKey, true).status() == 401, "");
        String third = acquire(authToken);
        check("R-35 R-46", "a caller without the server credential — a device holding the token — is 403",
                serverGetPhoneNumber(third, null, true).status() == 403
                        && serverGetPhoneNumber(third, "guessed-key", true).status() == 403, "");
        Reply byGet = serverGetPhoneNumber(third, apiKey, false);
        Map<String, String> byGetApp = byGet.status() == 200
                ? characteristics(byGet.text()).getOrDefault("APPLICATION", Map.of()) : Map.of();
        check("R-45 R-46", "the refused attempts did not spend it: by GET the server gets the XML document with MSISDN",
                byGet.status() == 200 && MSISDN.equals(byGetApp.get("MSISDN")), "HTTP " + byGet.status());

        // ------------------------------------------------------------------------ resync
        heading("Synchronization failure answered in the same HTTP session (RFC 4187 §9.6; closes E-13)");
        ReferenceEapAkaPeer ahead = new ReferenceEapAkaPeer(K, OPC, 1L << 20, nai);
        Reply first = get(ecs, round1(nai), "Accept", RELAY, "User-Agent", USER_AGENT);
        String resyncCookie = cookieOf(first);
        byte[] firstRequest = relayOf(first);
        byte[] syncFailure = ahead.respond(firstRequest);
        check("E-14", "a card whose sequence number is ahead answers AKA-Synchronization-Failure",
                syncFailure != null && RefEapPacket.parse(syncFailure).subtype() == RefEapPacket.SUBTYPE_SYNC_FAILURE, "");
        Reply again = post(ecs, relayBody(syncFailure), "Cookie", resyncCookie, "Accept", RELAY + "," + XML,
                "Content-Type", RELAY);
        byte[] secondRequest = again.status() == 200 && RELAY.equals(again.contentType()) ? relayOf(again) : null;
        RefEapPacket secondChallenge = secondRequest == null ? null : RefEapPacket.parse(secondRequest);
        check("E-13 E-11 E-12", "the server answers 200 with a new Challenge under the same cookie, with a new Identifier and a new RAND",
                secondChallenge != null && secondChallenge.subtype() == RefEapPacket.SUBTYPE_CHALLENGE
                        && secondChallenge.identifier() != RefEapPacket.parse(firstRequest).identifier()
                        && !Arrays.equals(RefEapPacket.sixteenOf(secondChallenge.all(RefEapPacket.AT_RAND).get(0)),
                        RefEapPacket.sixteenOf(RefEapPacket.parse(firstRequest).all(RefEapPacket.AT_RAND).get(0)))
                        && again.header("set-cookie") == null,
                "HTTP " + again.status() + " " + again.contentType());
        byte[] resyncResponse = secondRequest == null ? null : ahead.respond(secondRequest);
        Reply resynced = resyncResponse == null ? again : post(ecs, relayBody(resyncResponse), "Cookie", resyncCookie,
                "Accept", RELAY + "," + XML, "Content-Type", RELAY);
        String newToken = tokenOf(resynced);
        check("E-13 E-16", "the card accepts the resynchronised AUTN and the exchange ends with the document and a token",
                resyncResponse != null && RefEapPacket.parse(resyncResponse).subtype() == RefEapPacket.SUBTYPE_CHALLENGE
                        && resynced.status() == 200 && newToken != null,
                "HTTP " + resynced.status() + " " + resynced.contentType());
        check("R-32", "the new AuthToken of this client replaces its earlier one (511 for the old, 200 for the new)",
                newToken != null && !newToken.equals(authToken)
                        && get(ecs, tokenRequest(authToken, null, null), "Accept", XML).status() == 511
                        && get(ecs, tokenRequest(newToken, null, null), "Accept", XML).status() == 200, "");
        if (newToken != null) {
            authToken = newToken;
        }

        // -------------------------------------------------------------------- failures
        heading("Authentication failures (RFC 4187 §6.3; TS.43 2.8.1, Table 7)");
        ReferenceEapAkaPeer stranger = new ReferenceEapAkaPeer(OTHER_K, OTHER_OPC, 0, nai);
        Reply forStranger = get(ecs, round1(nai), "Accept", RELAY, "User-Agent", USER_AGENT);
        byte[] reject = stranger.respond(relayOf(forStranger));
        Reply rejected = post(ecs, relayBody(reject), "Cookie", cookieOf(forStranger), "Accept", RELAY + "," + XML,
                "Content-Type", RELAY);
        check("R-30 E-21", "another subscriber's SIM rejects AUTN (AKA-Authentication-Reject) and gets 403, no document",
                RefEapPacket.parse(reject).subtype() == RefEapPacket.SUBTYPE_AUTH_REJECT && rejected.status() == 403
                        && rejected.body().length == 0, "HTTP " + rejected.status());

        ReferenceEapAkaPeer tampered = new ReferenceEapAkaPeer(K, OPC, 0, nai);
        Reply forTampered = get(ecs, round1(nai), "Accept", RELAY, "User-Agent", USER_AGENT);
        byte[] good = tampered.respond(relayOf(forTampered));
        byte[] bad = good.clone();
        bad[bad.length - 1] ^= 0x01;
        Reply notified = post(ecs, relayBody(bad), "Cookie", cookieOf(forTampered), "Accept", RELAY + "," + XML,
                "Content-Type", RELAY);
        RefEapPacket notification = notified.status() == 200 && RELAY.equals(notified.contentType())
                ? RefEapPacket.parse(relayOf(notified)) : null;
        check("R-30 E-20", "a response whose AT_MAC does not verify gets EAP-Request/AKA-Notification as one more relay round",
                notification != null && notification.subtype() == RefEapPacket.SUBTYPE_NOTIFICATION,
                "HTTP " + notified.status() + " " + notified.contentType());
        byte[] acknowledgement = notification == null ? null : tampered.respond(relayOf(notified));
        Reply failed = acknowledgement == null ? notified : post(ecs, relayBody(acknowledgement), "Cookie",
                cookieOf(forTampered), "Accept", RELAY + "," + XML, "Content-Type", RELAY);
        check("R-30 E-20", "and after its acknowledgement the authentication is rejected: 403",
                acknowledgement != null && failed.status() == 403, "HTTP " + failed.status());

        // ------------------------------------------------- no oracle, limits before the fetch
        heading("No subscriber oracle; limits before the vector fetch (RFC 4187 §12; TS.43 2.10)");
        String unknownNai = "0655010000009999@" + REALM;
        Reply known = get(ecs, round1(nai), "Accept", RELAY, "User-Agent", USER_AGENT);
        Map<String, String> unknownRound = round1(unknownNai);
        Reply unknown = get(ecs, unknownRound, "Accept", RELAY, "User-Agent", USER_AGENT);
        byte[] decoy = unknown.status() == 200 ? relayOf(unknown) : new byte[0];
        RefEapPacket decoyPacket = decoy.length == 0 ? null : RefEapPacket.parse(decoy);
        boolean sameShape = decoyPacket != null && unknown.status() == known.status()
                && String.valueOf(unknown.contentType()).equals(known.contentType())
                && unknown.body().length == known.body().length
                && cookieAttributes(unknown).equals(cookieAttributes(known))
                && decoyPacket.subtype() == RefEapPacket.SUBTYPE_CHALLENGE
                && decoyPacket.all(RefEapPacket.AT_MAC).size() == 1
                && Arrays.equals(Arrays.copyOfRange(RefEapPacket.sixteenOf(decoyPacket.all(RefEapPacket.AT_AUTN).get(0)), 6, 8),
                Arrays.copyOfRange(autn, 6, 8));
        check("R-30", "a subscriber the HLR does not know gets a Challenge of the same status, type, length, cookie form and AMF as a real one",
                sameShape, "HTTP " + unknown.status() + " " + unknown.contentType() + " " + unknown.body().length + " octets");
        byte[] decoyAnswer = decoyPacket == null ? null : new ReferenceEapAkaPeer(K, OPC, 0, unknownNai).respond(decoy);
        Reply decoyEnd = decoyAnswer == null ? unknown : post(ecs, relayBody(decoyAnswer), "Cookie", cookieOf(unknown),
                "Accept", RELAY + "," + XML, "Content-Type", RELAY);
        check("R-30 R-35", "and ends like a wrong SIM: the card rejects AUTN, the server answers 403",
                decoyAnswer != null && RefEapPacket.parse(decoyAnswer).subtype() == RefEapPacket.SUBTYPE_AUTH_REJECT
                        && decoyEnd.status() == 403, "HTTP " + decoyEnd.status());

        String limited = "0655019999900001@" + REALM;
        long before = issuedVectors();
        int served200 = 0;
        for (int i = 0; i < perImsiLimit; i++) {
            if (get(ecs, round1(limited), "Accept", RELAY).status() == 200) {
                served200++;
            }
        }
        Reply over = get(ecs, round1(limited), "Accept", RELAY);
        check("R-37", "one identity gets " + perImsiLimit + " Challenges per window, then 503 with Retry-After",
                served200 == perImsiLimit && over.status() == 503 && isNumber(over.header("retry-after")),
                served200 + " x 200, then HTTP " + over.status() + " Retry-After " + over.header("retry-after"));
        check("R-37", "the refused request reached no vector source (no further MAP dialog is in the capture for it)",
                over.status() == 503 && issuedVectors() == before, "issued " + before + " -> " + issuedVectors());

        // -------------------------------------------------------------------- status codes
        heading("Status codes (TS.43 2.5, 2.10 Table 13) and operation results (6.5.1 Table 38)");
        Map<String, String> malformed = round1(nai);
        malformed.put("entitlement_version", "twelve");
        Map<String, String> noVersion = round1(nai);
        noVersion.remove("entitlement_version");
        check("R-34", "a malformed or missing required parameter is 400",
                get(ecs, malformed, "Accept", RELAY).status() == 400 && get(ecs, noVersion, "Accept", RELAY).status() == 400, "");
        Map<String, String> oldVersion = round1(nai);
        oldVersion.put("entitlement_version", "2.0");
        check("R-09", "an entitlement_version the server does not implement is 406; 10.0, 12.0 and 13.0 are served",
                get(ecs, oldVersion, "Accept", RELAY).status() == 406 && servedWithVersion(authToken, "10.0")
                        && servedWithVersion(authToken, "13.0"), "");
        Map<String, String> otherApp = round1(nai);
        otherApp.put("app", "ap2004");
        check("R-08", "an AppID this server does not offer is refused with 400 before any authentication",
                get(ecs, otherApp, "Accept", RELAY).status() == 400, "");
        Map<String, String> nothing = round1(nai);
        nothing.remove("EAP_ID");
        check("R-33", "neither EAP_ID nor a token: 511",
                get(ecs, nothing, "Accept", XML).status() == 511, "");
        Map<String, String> foreign = round1("0636010000000001@nai.epc.mnc001.mcc636.3gppnetwork.org");
        check("R-06 R-35", "an EAP_ID of another network is 403", get(ecs, foreign, "Accept", RELAY).status() == 403, "");
        Map<String, String> lowerCase = round1(nai);
        lowerCase.put("eap_id", lowerCase.remove("EAP_ID"));
        check("R-06", "the spelling eap_id is accepted too (Annex A names the field both ways)",
                get(ecs, lowerCase, "Accept", RELAY).status() == 200, "");
        check("R-36", "an operation TS.43 knows and this server does not offer is 405",
                get(ecs, tokenRequest(authToken, "GetSubscriberInfo", null), "Accept", XML).status() == 405, "");
        Reply invalidOperation = get(ecs, tokenRequest(authToken, "NoSuchOperation", null), "Accept", XML);
        check("R-17 R-28", "an operation TS.43 does not know is a 200 document with OperationResult 101",
                invalidOperation.status() == 200 && "101".equals(characteristics(invalidOperation.text())
                        .getOrDefault("APPLICATION", Map.of()).get("OperationResult")), "HTTP " + invalidOperation.status());
        Reply noTarget = get(ecs, tokenRequest(authToken, "AcquireTemporaryToken", "ManageSubscription"), "Accept", XML);
        check("R-28 R-40", "AcquireTemporaryToken for a target that is not granted: OperationResult 102, no token",
                noTarget.status() == 200 && "102".equals(characteristics(noTarget.text())
                        .getOrDefault("APPLICATION", Map.of()).get("OperationResult"))
                        && !noTarget.text().contains("TemporaryToken"), "HTTP " + noTarget.status());
        check("R-20 R-34", "a relay POST without a session cookie is 400",
                post(ecs, relayBody(response), "Accept", RELAY, "Content-Type", RELAY).status() == 400, "");

        // -------------------------------------------------------------------- privacy
        heading("Privacy (TS.43 6.1; docs/design/design-invariants.md §4)");
        boolean leaked = deviceBodies.stream().anyMatch(b -> b.contains(MSISDN.substring(1)) || b.contains(IMSI));
        check("R-51", "no answer on the device channel carried the number or echoed the IMSI (" + deviceBodies.size() + " bodies)",
                !leaked, "");
    }

    // ============================================================== requests of the guide

    /** Annex A, "EAP-AKA Round 1": the query Android Telephony sends. */
    private static Map<String, String> round1(String nai) {
        Map<String, String> q = new LinkedHashMap<>();
        q.put("EAP_ID", nai);
        q.put("terminal_id", TERMINAL_ID);
        q.put("GID1", "FF");
        q.put("app_name", "Google-OGI");
        q.put("app", "ap2014");
        q.put("terminal_vendor", "RefVendor");
        q.put("terminal_model", "RefModel");
        q.put("terminal_sw_version", "1.0");
        q.put("vers", "1");
        q.put("entitlement_version", "12.0");
        return q;
    }

    /** Annex A, "Step 2 - AcquireTemporaryToken": like round 1, with IMSI and token instead of EAP_ID. */
    private static Map<String, String> tokenRequest(String token, String operation, String targets) {
        Map<String, String> q = new LinkedHashMap<>();
        q.put("IMSI", IMSI);
        q.put("token", token);
        q.put("terminal_id", TERMINAL_ID);
        q.put("GID1", "FF");
        q.put("app_name", "Google-OGI");
        q.put("app", "ap2014");
        q.put("terminal_vendor", "RefVendor");
        q.put("terminal_model", "RefModel");
        q.put("terminal_sw_version", "1.0");
        q.put("vers", "1");
        q.put("entitlement_version", "12.0");
        if (operation != null) {
            q.put("operation", operation);
        }
        if (targets != null) {
            q.put("operation_targets", targets);
        }
        return q;
    }

    private String acquire(String authToken) throws Exception {
        Reply reply = get(ecs, tokenRequest(authToken, "AcquireTemporaryToken", "GetPhoneNumber"), "Accept", XML);
        return characteristics(reply.text()).getOrDefault("APPLICATION", Map.of()).get("TemporaryToken");
    }

    private boolean servedWithVersion(String authToken, String version) throws Exception {
        Map<String, String> q = tokenRequest(authToken, null, null);
        q.put("entitlement_version", version);
        return get(ecs, q, "Accept", XML).status() == 200;
    }

    /** Annex A, "Vanilla TS.43 Step 4": GetPhoneNumber from the application server. */
    private Reply serverGetPhoneNumber(String temporaryToken, String apiKey, boolean byPost) throws Exception {
        List<String> headers = new ArrayList<>(List.of("User-Agent", "PRD-TS43 application-server"));
        if (apiKey != null) {
            headers.addAll(List.of("X-Api-Key", apiKey));
        }
        if (byPost) {
            headers.addAll(List.of("Accept", JSON, "Content-Type", JSON));
            return send(false, HttpRequest.newBuilder(URI.create(ecs)).POST(HttpRequest.BodyPublishers.ofString(
                    "{\"requestor_id\":\"" + REQUESTOR_ID + "\",\"temporary_token\":\"" + temporaryToken + "\","
                            + "\"terminal_id\":\"x\",\"terminal_vendor\":\"x\",\"terminal_model\":\"x\","
                            + "\"terminal_sw_version\":\"x\",\"entitlement_version\":\"12.0\",\"app\":\"ap2014\","
                            + "\"app_name\":\"firebase\",\"operation\":\"GetPhoneNumber\",\"vers\":\"1\"}")),
                    headers.toArray(String[]::new));
        }
        // TS.43 clause 6.4.7.2 shows the same request as a GET.
        Map<String, String> q = new LinkedHashMap<>();
        q.put("requestor_id", REQUESTOR_ID);
        q.put("temporary_token", temporaryToken);
        q.put("entitlement_version", "12.0");
        q.put("app", "ap2014");
        q.put("app_name", "firebase");
        q.put("operation", "GetPhoneNumber");
        q.put("vers", "1");
        headers.addAll(List.of("Accept", XML));
        return send(false, HttpRequest.newBuilder(URI.create(ecs + "?" + query(q))).GET(), headers.toArray(String[]::new));
    }

    /**
     * Annex A, "CAMARA Step 3": the JWT bearer grant (RFC 7523) with
     * {@code sub = operatortoken:<TemporaryToken>} and the scope inside the assertion.
     */
    private Reply jwtBearer(String temporaryToken) throws Exception {
        long now = Instant.now().getEpochSecond();
        String header = "{\"alg\":\"ES256\",\"typ\":\"JWT\",\"kid\":\"" + AGGREGATOR_KID + "\"}";
        String claims = "{\"iss\":\"" + AGGREGATOR_CLIENT + "\",\"sub\":\"operatortoken:" + temporaryToken
                + "\",\"aud\":\"" + camara + "/token\",\"scope\":\"" + PURPOSE + " " + SCOPE_READ + " " + SCOPE_VERIFY
                + "\",\"jti\":\"" + UUID.randomUUID() + "\",\"iat\":" + now + ",\"exp\":" + (now + 60) + "}";
        String input = b64url(header.getBytes(StandardCharsets.UTF_8)) + "." + b64url(claims.getBytes(StandardCharsets.UTF_8));
        PrivateKey key = KeyFactory.getInstance("EC").generatePrivate(
                new PKCS8EncodedKeySpec(Files.readAllBytes(dir.resolve("aggregator.pkcs8"))));
        // RFC 7518 §3.4: ES256 signatures are R || S, not DER.
        Signature signature = Signature.getInstance("SHA256withECDSAinP1363Format");
        signature.initSign(key);
        signature.update(input.getBytes(StandardCharsets.US_ASCII));
        String assertion = input + "." + b64url(signature.sign());
        String form = "grant_type=" + URLEncoder.encode("urn:ietf:params:oauth:grant-type:jwt-bearer", StandardCharsets.UTF_8)
                + "&assertion=" + URLEncoder.encode(assertion, StandardCharsets.UTF_8);
        return send(false, HttpRequest.newBuilder(URI.create(camara + "/token"))
                .POST(HttpRequest.BodyPublishers.ofString(form)), "Content-Type", "application/x-www-form-urlencoded");
    }

    // ==================================================================== HTTP and parsing

    private record Reply(int status, Map<String, List<String>> headers, byte[] body) {

        String header(String name) {
            List<String> values = headers.get(name);
            return values == null || values.isEmpty() ? null : values.get(0);
        }

        /** Content-Type without parameters. */
        String contentType() {
            String value = header("content-type");
            return value == null ? null : value.split(";")[0].trim();
        }

        String text() {
            return new String(body, StandardCharsets.UTF_8);
        }
    }

    private Reply get(String url, Map<String, String> query, String... headers) throws Exception {
        String target = query.isEmpty() ? url : url + "?" + query(query);
        return send(url.equals(ecs), HttpRequest.newBuilder(URI.create(target)).GET(), headers);
    }

    private Reply post(String url, String body, String... headers) throws Exception {
        return send(url.equals(ecs), HttpRequest.newBuilder(URI.create(url))
                .POST(HttpRequest.BodyPublishers.ofString(body)), headers);
    }

    /** @param deviceChannel true for a request a device makes: its answer is kept for the privacy check */
    private Reply send(boolean deviceChannel, HttpRequest.Builder builder, String... headers) throws Exception {
        for (int i = 0; i < headers.length; i += 2) {
            builder.header(headers[i], headers[i + 1]);
        }
        HttpResponse<byte[]> response = HTTP.send(builder.timeout(Duration.ofSeconds(15)).build(),
                HttpResponse.BodyHandlers.ofByteArray());
        Reply reply = new Reply(response.statusCode(), response.headers().map(), response.body());
        if (deviceChannel && !"gzip".equalsIgnoreCase(reply.header("content-encoding"))) {
            deviceBodies.add(reply.text());
        }
        return reply;
    }

    private static String query(Map<String, String> parameters) {
        StringBuilder out = new StringBuilder();
        parameters.forEach((name, value) -> out.append(out.length() == 0 ? "" : "&").append(name).append('=')
                .append(URLEncoder.encode(value, StandardCharsets.UTF_8)));
        return out.toString();
    }

    private static String relayBody(byte[] eapPacket) {
        return "{\"eap-relay-packet\":\"" + Base64.getEncoder().encodeToString(eapPacket) + "\"}";
    }

    private static byte[] relayOf(Reply reply) {
        Matcher m = RELAY_BODY.matcher(reply.text());
        if (!m.matches()) {
            throw new IllegalStateException("not a relay body: HTTP " + reply.status() + " " + reply.contentType());
        }
        return Base64.getDecoder().decode(m.group(1));
    }

    /** {@code name=value} of the session cookie, as a client returns it. */
    private static String cookieOf(Reply reply) {
        String value = reply.header("set-cookie");
        return value == null ? null : value.split(";")[0].trim();
    }

    /** The attributes of the session cookie without its value. */
    private static String cookieAttributes(Reply reply) {
        String value = reply.header("set-cookie");
        return value == null ? "" : value.substring(value.indexOf(';') + 1);
    }

    private static String redactCookie(String setCookie) {
        return setCookie.replaceAll("=[A-Za-z0-9_-]{20,}", "=<session>");
    }

    private static String tokenOf(Reply reply) throws Exception {
        if (reply.status() != 200 || !XML.equals(reply.contentType())) {
            return null;
        }
        return characteristics(reply.text()).getOrDefault("TOKEN", Map.of()).get("token");
    }

    /** characteristic type → its parms, parsed by the JDK with DTDs and entities off. */
    private static Map<String, Map<String, String>> characteristics(String xml) throws Exception {
        Map<String, Map<String, String>> out = new LinkedHashMap<>();
        if (xml == null || !xml.contains("<wap-provisioningdoc")) {
            return out;
        }
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        Document doc = factory.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        NodeList list = doc.getDocumentElement().getElementsByTagName("characteristic");
        for (int i = 0; i < list.getLength(); i++) {
            Element characteristic = (Element) list.item(i);
            Map<String, String> parms = new LinkedHashMap<>();
            NodeList children = characteristic.getElementsByTagName("parm");
            for (int j = 0; j < children.getLength(); j++) {
                Element parm = (Element) children.item(j);
                parms.put(parm.getAttribute("name"), parm.getAttribute("value"));
            }
            out.put(characteristic.getAttribute("type"), parms);
        }
        return out;
    }

    private static String jsonString(String json, String field) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(field) + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : null;
    }

    private static String gunzip(byte[] body) {
        try (GZIPInputStream in = new GZIPInputStream(new ByteArrayInputStream(body))) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (java.io.IOException e) {
            return "";
        }
    }

    /** Vectors the HLR simulator has issued so far (its lab control interface). */
    private long issuedVectors() throws Exception {
        Reply reply = send(false, HttpRequest.newBuilder(URI.create(hlr + "/subscribers")).GET());
        Matcher m = Pattern.compile("\"issuedVectors\":(\\d+)").matcher(reply.text());
        if (!m.find()) {
            throw new IllegalStateException("the HLR simulator did not report issuedVectors");
        }
        return Long.parseLong(m.group(1));
    }

    private static boolean isNumber(String value) {
        return value != null && value.matches("[0-9]+");
    }

    private static String b64url(byte[] value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    private static String shorten(String text) {
        String flat = text.replaceAll("\\s+", " ");
        // Never a whole body: it may hold a token.
        return flat.length() <= 48 ? flat : flat.substring(0, 48) + "…";
    }

    private void heading(String title) {
        System.out.println();
        System.out.println("== " + title);
    }

    private void check(String rows, String what, boolean ok, String detail) {
        checks++;
        if (!ok) {
            failures++;
        }
        System.out.println("   " + (ok ? "OK  " : "FAIL") + " [" + rows + "] " + what
                + (detail == null || detail.isEmpty() || ok ? "" : "  -> " + detail));
    }
}
