/*
 * Silent Auth — Restlink (Ethiopia).
 * E2E: the reference bank login backend of the SDK guides (scripts/sdk-e2e/login-backend,
 * embedded verbatim in sdk/bank-backend/README.md) against the packaged sas-camara + sas-ecs,
 * with the Android SDK as the device: silent login, wrong number, no mobile data, the HTTP
 * endpoints, SilentLogin v2 first and its fallback to v1, QR with the right and the wrong code.
 * Run through scripts/login-backend-e2e.sh (private user + network namespace).
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
import com.bank.login.LoginHttp;
import com.bank.login.LoginService;
import et.restlink.nvbackend.Jose;
import et.restlink.nvbackend.NumberVerificationBackend;
import et.restlink.uesdk.android.AccessTech;
import et.restlink.uesdk.android.AuthorizationException;
import et.restlink.uesdk.android.AuthorizationResult;
import et.restlink.uesdk.android.CellularBearer;
import et.restlink.uesdk.android.CellularRequirement;
import et.restlink.uesdk.android.QrSessionClient;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLConnection;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Runs the login flows of the SDK guides against the packaged dists: the reference bank
 * backend (LoginService) with the Android SDK as the device. Not a test of the servers.
 */
public class LoginBackendE2E {

    static final String CAM = Nv2Conformance.CAM;
    static final String MSISDN = Nv2Conformance.MSISDN;
    static int failures;

    public static void main(String[] args) throws Exception {
        if (args[0].equals("--emit-subscribers")) {
            System.out.println("[" + CamaraTestPlan.simRow(MSISDN, 100, null, 300) + "]");
            return;
        }
        if (args[0].equals("--serve")) {
            serve(Integer.parseInt(args[1]), Path.of(args[2]));
            return;
        }
        Jose bankA = Jose.fromPrivateJwk(Files.readString(Path.of(args[1], "keys", "bank-a.jwk")));
        NumberVerificationBackend nv = new NumberVerificationBackend(new NumberVerificationBackend.Config(
                CAM + "/authorize", CAM + "/token", CAM + "/bc-authorize", CAM + "/camara",
                "bank-a", "https://bank.example/cb", Nv2Conformance.PURPOSE, bankA, null, null, "key-plan"));
        LoginService login = new LoginService(nv, phone -> "bank-session-for-" + phone.substring(phone.length() - 4),
                CAM, "key-plan");

        // 1. Silent login over mobile data: start -> device authorize -> complete.
        LoginService.Start s = login.start(MSISDN);
        AuthorizationResult r = Nv2Conformance.device(s.authorizeUrl().replace(CAM, Nv2Conformance.CAM_FROM_CELL), true);
        LoginService.Outcome ok = login.complete(s.loginId(), r.code(), r.state());
        check("silent login over mobile data -> LOGIN_OK with a bank session",
                ok.result() == LoginService.Result.LOGIN_OK && ok.session() != null, ok.toString());
        System.out.println("    answer to the app: " + ok.toJson().toString().replaceAll("session=[^,}]+", "session=<bank session>"));
        check("the app gets loginSuccess=true and a session", Boolean.TRUE.equals(ok.toJson().get("loginSuccess"))
                && ok.toJson().get("session") != null, ok.toJson().toString());
        LoginService.Outcome replay = login.complete(s.loginId(), r.code(), r.state());
        check("the same code and loginId a second time -> FALLBACK", replay.result() == LoginService.Result.FALLBACK, replay.toString());

        // 2. Wrong number: the line is +251911111111, the user typed another one.
        LoginService.Start wrong = login.start(Nv2Conformance.OTHER);
        AuthorizationResult r2 = Nv2Conformance.device(wrong.authorizeUrl().replace(CAM, Nv2Conformance.CAM_FROM_CELL), true);
        LoginService.Outcome no = login.complete(wrong.loginId(), r2.code(), r2.state());
        System.out.println("    answer to the app: " + no.toJson());
        check("the app gets loginSuccess=false, next=OTP", Boolean.FALSE.equals(no.toJson().get("loginSuccess"))
                && "OTP".equals(no.toJson().get("next")), no.toJson().toString());
        check("another number than the line -> FALLBACK NUMBER_NOT_VERIFIED",
                no.result() == LoginService.Result.FALLBACK && "NUMBER_NOT_VERIFIED".equals(no.reason()), no.toString());

        // 3. Not on mobile data: the device SDK gets access_denied and the app reports it.
        LoginService.Start wifi = login.start(MSISDN);
        String error;
        try {
            Nv2Conformance.device(wifi.authorizeUrl(), false);
            error = "no error";
        } catch (AuthorizationException e) {
            error = e.error();
        }
        LoginService.Outcome fb = login.failed(wifi.loginId(), error);
        check("not on mobile data -> device error " + error + " -> FALLBACK",
                fb.result() == LoginService.Result.FALLBACK && "access_denied".equals(error), fb.toString());

        // 3b. The same login through the HTTP face, exactly as the app calls it.
        com.sun.net.httpserver.HttpServer web = new LoginHttp(login).start(18080);
        try {
            java.net.http.HttpClient hc = java.net.http.HttpClient.newHttpClient();
            com.fasterxml.jackson.databind.ObjectMapper om = new com.fasterxml.jackson.databind.ObjectMapper();
            java.util.function.BiFunction<String, String, com.fasterxml.jackson.databind.JsonNode> post = (path, body) -> {
                try {
                    return om.readTree(hc.send(java.net.http.HttpRequest.newBuilder(
                                    java.net.URI.create("http://127.0.0.1:18080" + path))
                            .header("Content-Type", "application/json")
                            .POST(java.net.http.HttpRequest.BodyPublishers.ofString(body)).build(),
                            java.net.http.HttpResponse.BodyHandlers.ofString()).body());
                } catch (Exception e) { throw new RuntimeException(e); }
            };
            var st = post.apply("/api/login/start", "{\"phone\":\"" + MSISDN + "\"}");
            AuthorizationResult hr = Nv2Conformance.device(
                    st.path("authorizeUrl").asText().replace(CAM, Nv2Conformance.CAM_FROM_CELL), true);
            var done = post.apply("/api/login/complete", om.writeValueAsString(java.util.Map.of(
                    "loginId", st.path("loginId").asText(), "code", hr.code(), "state", hr.state())));
            check("HTTP: POST /api/login/start + device + POST /api/login/complete -> {\"loginSuccess\":true,...}",
                    st.path("state").isTextual() && done.path("loginSuccess").isBoolean() && done.path("loginSuccess").booleanValue()
                            && done.path("session").isTextual(), done.toString());
        } finally {
            web.stop(0);
        }

        // 3c. SIM-based first (v2): the Android SDK's SilentLogin with a lab operator token, then an
        //     unusable token that falls back to the network-based login (v1) over the cell bearer.
        for (String token : new String[] {Nv2Conformance.operatorToken(), "not-a-real-token"}) {
            final LoginService.Start[] started = new LoginService.Start[1];
            et.restlink.uesdk.android.SilentLogin sl = et.restlink.uesdk.android.SilentLogin.builder(null)
                    .operatorTokens(() -> token)
                    .allowInsecureHttpForLab(true)
                    .bearerSource((need, t) -> CellularBearer.fromNetwork(new Nv2Conformance.CellRadio(), AccessTech.LTE))
                    .build();
            et.restlink.uesdk.android.SilentLogin.Result<LoginService.Outcome> res = sl.run(
                    new et.restlink.uesdk.android.SilentLogin.Backend<LoginService.Outcome>() {
                        public LoginService.Outcome withOperatorToken(String t) { return login.withOperatorToken(MSISDN, t); }
                        public String startNetworkLogin() {
                            started[0] = login.start(MSISDN);
                            return started[0].authorizeUrl().replace(CAM, Nv2Conformance.CAM_FROM_CELL);
                        }
                        public LoginService.Outcome completeNetworkLogin(String code, String state) {
                            return login.complete(started[0].loginId(), code, state);
                        }
                    });
            boolean real = !token.startsWith("not-");
            check(real ? "v2 first: lab operator token -> SIM_BASED, loginSuccess=true"
                       : "v2 unusable token -> falls back to v1 -> NETWORK, loginSuccess=true",
                    res.answer().loginSuccess() && res.path().name().equals(real ? "SIM_BASED" : "NETWORK")
                            && (real || "token_unusable".equals(res.simReason())),
                    res.path() + " " + res.simReason() + " " + res.answer());
        }

        // 4. QR: desktop asks, phone claims with the binding code, desktop polls.
        LoginService.QrStart qr = login.startQr(MSISDN, "Chrome on Windows", "Addis Ababa");
        check("QR start -> payload and a two-digit binding code",
                qr.qrPayload().endsWith(qr.qrId()) && qr.bindingCode() != null && qr.bindingCode().matches("[0-9]{2}"), qr.toString());
        check("QR status before the claim -> PENDING",
                login.qrStatus(qr.qrId()).result() == LoginService.Result.PENDING, "");
        QrSessionClient phone = new QrSessionClient(5000, 5000, true);           // lab: plain http
        String id = QrSessionClient.parsePayload(qr.qrPayload());
        QrSessionClient.Initiation seen = phone.initiation(CAM, id, "key-plan", CellOnLab.CONNECTOR);
        check("phone reads where the sign-in started",
                "Chrome on Windows".equals(seen.initiatorDevice) && "Addis Ababa".equals(seen.initiatorLocation)
                        && seen.bindingCodeRequired, seen.initiatorDevice + " / " + seen.initiatorLocation);
        QrSessionClient.ClaimResult claimed = phone.claim(CAM, id, CellOnLab.bearer(), CellularRequirement.CELLULAR,
                null, null, "key-plan", qr.bindingCode());
        check("phone claim with the right code -> approved", claimed.approved(), claimed.state + " " + claimed.fallbackReason);
        LoginService.Outcome desk = login.qrStatus(qr.qrId());
        check("desktop poll after the claim -> LOGIN_OK", desk.result() == LoginService.Result.LOGIN_OK, desk.toString());

        LoginService.QrStart qr2 = login.startQr(MSISDN, "Firefox on Linux", null);
        String wrongCode = qr2.bindingCode().equals("00") ? "01" : "00";
        QrSessionClient.ClaimResult bad = phone.claim(CAM, QrSessionClient.parsePayload(qr2.qrPayload()),
                CellOnLab.bearer(), CellularRequirement.CELLULAR, null, null, "key-plan", wrongCode);
        LoginService.Outcome desk2 = login.qrStatus(qr2.qrId());
        check("phone claim with a wrong code -> not approved, desktop FALLBACK BINDING_CODE_MISMATCH",
                !bad.approved() && desk2.result() == LoginService.Result.FALLBACK
                        && "BINDING_CODE_MISMATCH".equals(desk2.reason()), bad.fallbackReason + " / " + desk2);

        System.out.println(failures == 0 ? "LOGIN BACKEND E2E: ALL PASS" : "LOGIN BACKEND E2E: " + failures + " FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }

    /**
     * {@code --serve <port> <dir>}: the reference backend's HTTP face (LoginHttp) for a device SDK
     * outside this JVM (scripts/ios-appclip-e2e.sh), configured as {@code --run} configures it:
     * client bank-a with its key from {@code <dir>/keys}, the tenant key "key-plan", the packaged
     * gateway on {@link #CAM}. Runs until the process is killed.
     */
    static void serve(int port, Path dir) throws Exception {
        Jose bankA = Jose.fromPrivateJwk(Files.readString(dir.resolve("keys").resolve("bank-a.jwk")));
        NumberVerificationBackend nv = new NumberVerificationBackend(new NumberVerificationBackend.Config(
                CAM + "/authorize", CAM + "/token", CAM + "/bc-authorize", CAM + "/camara",
                "bank-a", "https://bank.example/cb", Nv2Conformance.PURPOSE, bankA, null, null, "key-plan"));
        LoginService login = new LoginService(nv, phone -> "bank-session-for-" + phone.substring(phone.length() - 4),
                CAM, "key-plan");
        new LoginHttp(login).start(new java.net.InetSocketAddress("127.0.0.1", port));
        System.out.println("LOGIN BACKEND SERVING on port " + port);
        Thread.currentThread().join();                   // the HTTP server's own thread does the work
    }

    /** The lab gateway trusts an edge proxy's tuple headers; this stands in for that proxy. */
    static final class CellOnLab extends android.net.Network {
        static final et.restlink.uesdk.android.Connector CONNECTOR = url -> url.openConnection();

        static CellularBearer bearer() throws IOException {
            return CellularBearer.fromNetwork(new CellOnLab(), AccessTech.LTE);
        }

        @Override
        public URLConnection openConnection(URL url) throws IOException {
            HttpURLConnection c = (HttpURLConnection) url.openConnection();
            c.setRequestProperty("X-Sas-Src-Ip", "10.20.30.40");
            c.setRequestProperty("X-Sas-Src-Port", "55555");
            return c;
        }
    }

    static void check(String what, boolean ok, String detail) {
        if (!ok) failures++;
        System.out.println((ok ? "  PASS " : "  FAIL ") + what + (ok ? "" : "   [" + detail + "]"));
    }
}
