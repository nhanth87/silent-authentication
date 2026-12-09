package com.bank.login;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * The HTTP face of {@link LoginService}. JDK HttpServer only, so it runs as is; in a real bank
 * the same six routes go into the existing Spring / Quarkus / Node service, behind TLS.
 */
public final class LoginHttp {

    private final LoginService login;
    private final ObjectMapper json = new ObjectMapper();

    public LoginHttp(LoginService login) {
        this.login = login;
    }

    /** On every interface; put it behind the bank's TLS front end. */
    public HttpServer start(int port) throws IOException {
        return start(new InetSocketAddress(port));
    }

    /** On one address, e.g. {@code new InetSocketAddress("127.0.0.1", 8080)} behind a local proxy. */
    public HttpServer start(InetSocketAddress address) throws IOException {
        HttpServer server = HttpServer.create(address, 0);
        server.createContext("/api/login/operator-token", ex -> handle(ex, body -> {
            LoginService.Outcome o = login.withOperatorToken(body.path("phone").asText(),
                    body.path("operatorToken").asText());
            return o == null ? Map.of("tokenUnusable", true) : o.toJson();
        }));
        server.createContext("/api/login/start", ex -> handle(ex, body -> {
            LoginService.Start s = login.start(body.path("phone").asText());
            return Map.of("loginId", s.loginId(), "authorizeUrl", s.authorizeUrl(), "state", s.state());
        }));
        server.createContext("/api/login/complete", ex -> handle(ex, body ->
                login.complete(body.path("loginId").asText(), body.path("code").asText(),
                        body.path("state").asText()).toJson()));
        server.createContext("/api/login/failed", ex -> handle(ex, body ->
                login.failed(body.path("loginId").asText(), body.path("error").asText(null)).toJson()));
        server.createContext("/api/login/qr/start", ex -> handle(ex, body -> {
            // What the bank itself sees of the computer: shown on the phone ("Chrome on Windows").
            LoginService.QrStart q = login.startQr(body.path("phone").asText(),
                    describe(ex.getRequestHeaders().getFirst("User-Agent")), null);
            return Map.of("qrId", q.qrId(), "qrPayload", q.qrPayload(),
                    "bindingCode", q.bindingCode() == null ? "" : q.bindingCode(),
                    "expiresInSeconds", q.expiresInSeconds());
        }));
        server.createContext("/api/login/qr/status", ex -> handle(ex, body ->
                login.qrStatus(body.path("qrId").asText()).toJson()));
        server.start();
        return server;
    }

    /** "Chrome on Windows" from a User-Agent; null when nothing is recognised (the phone omits it). */
    static String describe(String userAgent) {
        if (userAgent == null) return null;
        String browser = userAgent.contains("Edg/") ? "Edge" : userAgent.contains("Firefox/") ? "Firefox"
                : userAgent.contains("Chrome/") ? "Chrome" : userAgent.contains("Safari/") ? "Safari" : null;
        String os = userAgent.contains("Windows") ? "Windows" : userAgent.contains("Mac OS X") ? "macOS"
                : userAgent.contains("Linux") ? "Linux" : null;
        if (browser == null && os == null) return null;
        return browser == null ? os : os == null ? browser : browser + " on " + os;
    }

    private interface Route {
        Object answer(JsonNode body) throws Exception;
    }

    private void handle(HttpExchange ex, Route route) throws IOException {
        int status = 200;
        Object answer;
        try {
            if (!"POST".equals(ex.getRequestMethod())) {
                status = 405;
                answer = Map.of("error", "POST only");
            } else {
                answer = route.answer(json.readTree(ex.getRequestBody()));
            }
        } catch (Exception e) {
            status = 503;                       // never leak the cause to the client
            answer = Map.of("loginSuccess", false, "reason", "SERVICE_UNAVAILABLE", "next", "OTP");
        }
        byte[] bytes = json.writeValueAsString(answer).getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }
}
