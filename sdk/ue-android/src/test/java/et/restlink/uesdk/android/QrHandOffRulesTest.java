/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * Tests: QR hand-off relay mitigations (initiation read, binding code) and the
 * transport rules of the QR and tuple clients (https only, no redirects).
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.URL;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class QrHandOffRulesTest {

    private static final String ID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";
    private static final String OTHER = "9b2e1c7a-0d44-4c1b-8e55-6a7f1d2c3b4a";
    private static final String BASE = "https://sas.example.et";

    private final List<HttpServer> servers = new ArrayList<HttpServer>();

    @AfterEach
    void stopServers() {
        for (HttpServer server : servers) {
            server.stop(0);
        }
    }

    // ------------------------------------------------------------------ stubs

    /** A connection that records what was written and answers one prepared reply. */
    static final class Recording extends HttpURLConnection {
        final ByteArrayOutputStream written = new ByteArrayOutputStream();
        final List<String> headers = new ArrayList<String>();
        final int answer;
        final InputStream body;
        boolean followRedirects = true;

        Recording(int status, String body) {
            super(null);
            this.answer = status;
            this.body = new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8));
        }

        @Override
        public void connect() {
        }

        @Override
        public void disconnect() {
        }

        @Override
        public boolean usingProxy() {
            return false;
        }

        @Override
        public int getResponseCode() {
            return answer;
        }

        @Override
        public InputStream getInputStream() {
            return body;
        }

        @Override
        public InputStream getErrorStream() {
            return null;
        }

        @Override
        public OutputStream getOutputStream() {
            return written;
        }

        @Override
        public void setRequestProperty(String key, String value) {
            headers.add(key);
            super.setRequestProperty(key, value);
        }

        @Override
        public void setInstanceFollowRedirects(boolean follow) {
            followRedirects = follow;
            super.setInstanceFollowRedirects(follow);
        }

        String sent() {
            return new String(written.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    /** A connector that hands out one prepared connection and records every URL. */
    static final class One implements Connector {
        final List<URL> opened = new ArrayList<URL>();
        final Recording connection;

        One(int status, String body) {
            this.connection = new Recording(status, body);
        }

        @Override
        public URLConnection open(URL url) {
            opened.add(url);
            return connection;
        }
    }

    private static CellularBearer lteBearer(final One connector) throws IOException {
        return CellularBearer.fromNetwork(new android.net.Network() {
            @Override
            public URLConnection openConnection(URL url) {
                return connector.open(url);
            }
        }, AccessTech.LTE);
    }

    private static String initiation(String sessionId, String extra) {
        return "{\"sessionId\":\"" + sessionId + "\",\"createdAt\":\"2026-12-10T08:15:30Z\","
                + "\"expiresInSeconds\":87,\"bindingCodeRequired\":true" + extra + "}";
    }

    // ------------------------------------------------------- Q1: initiation read

    @Test
    void initiationReadsTheContextTheUserMustConfirm() throws Exception {
        One connector = new One(200, initiation(ID,
                ",\"initiator\":{\"device\":\"Chrome on Windows\",\"location\":\"Addis Ababa\"}"));
        QrSessionClient.Initiation read = new QrSessionClient().initiation(BASE, ID, connector);
        assertEquals(ID, read.sessionId);
        assertEquals("2026-12-10T08:15:30Z", read.createdAt);
        assertEquals(87L, read.expiresInSeconds);
        assertTrue(read.bindingCodeRequired);
        assertEquals("Chrome on Windows", read.initiatorDevice);
        assertEquals("Addis Ababa", read.initiatorLocation);
        assertEquals(BASE + "/qr-session/v1/" + ID + "/initiation", connector.opened.get(0).toString());
        assertEquals("GET", connector.connection.getRequestMethod());
        assertFalse(connector.connection.headers.contains("X-Api-Key"), "the phone holds only the id");
        assertFalse(connector.connection.headers.contains("Authorization"));
    }

    @Test
    void initiationSendsTheTenantKeyWhenTheAppHasOne() throws Exception {
        // The gateway gates the initiation read with the same X-Api-Key tenant gate as
        // the claim (camara-qr-handoff.md §10); an app that claims with a key reads with it.
        One connector = new One(200, initiation(ID, ""));
        new QrSessionClient().initiation(BASE, ID, "tenant-key", connector);
        assertTrue(connector.connection.headers.contains("X-Api-Key"));
        assertEquals("tenant-key", connector.connection.getRequestProperty("X-Api-Key"));
        assertFalse(connector.connection.headers.contains("Authorization"));
    }

    @Test
    void initiationWithoutAnInitiatorHasNoDeviceAndNoLocation() throws Exception {
        QrSessionClient.Initiation read = new QrSessionClient()
                .initiation(BASE, ID, new One(200, initiation(ID, "")));
        assertNull(read.initiatorDevice);
        assertNull(read.initiatorLocation);
        QrSessionClient.Initiation onlyDevice = new QrSessionClient()
                .initiation(BASE, ID, new One(200, initiation(ID, ",\"initiator\":{\"device\":\"Firefox\"}")));
        assertEquals("Firefox", onlyDevice.initiatorDevice);
        assertNull(onlyDevice.initiatorLocation);
    }

    @Test
    void initiationOfAnUnknownSessionIsADistinctOutcome() {
        One connector = new One(404, "{\"status\":404,\"code\":\"NOT_FOUND\"}");
        assertThrows(QrSessionClient.NoSuchSessionException.class,
                () -> new QrSessionClient().initiation(BASE, ID, connector));
    }

    @Test
    void initiationRefusesEveryOtherAnswerInsteadOfDefaulting() {
        String[] unusable = {
            initiation(OTHER, ""),                                               // another session
            initiation(ID, "").replace("\"sessionId\":\"" + ID + "\",", ""),     // no session id
            initiation(ID, ",\"bindingCodeRequired\":false"),                    // named twice
            initiation(ID, "").replace("true", "\"true\""),                      // not a boolean
            initiation(ID, "").replace(",\"bindingCodeRequired\":true", ""),     // absent
            initiation(ID, "").replace("87", "-1"),
            initiation(ID, "").replace("87", "8.5"),
            initiation(ID, "").replace("2026-12-10T08:15:30Z", "yesterday"),
            initiation(ID, "").replace("2026-12-10T08:15:30Z", "2026-13-10T08:15:30Z"),
            initiation(ID, ",\"initiator\":{\"device\":\"" + repeat('x', 65) + "\"}"),
            initiation(ID, ",\"initiator\":{\"device\":\"\"}"),
            initiation(ID, ",\"initiator\":{\"device\":\"Chrome\\u0007\"}"),
            initiation(ID, ",\"initiator\":{\"device\":\"line\\nbreak\"}"),
            initiation(ID, ",\"initiator\":{\"device\":\"<b>Chrome</b>\"}"),
            initiation(ID, ",\"initiator\":{\"device\":\"\\u202Eswodni\"}"),     // bidi override
            initiation(ID, ",\"initiator\":{\"device\":7}"),
            initiation(ID, ",\"initiator\":\"Chrome\""),
            initiation(ID, "") + " trailing",
            "",
        };
        for (String body : unusable) {
            assertThrows(IOException.class, () -> new QrSessionClient().initiation(BASE, ID, new One(200, body)),
                    "read a context out of: " + body);
        }
        for (int status : new int[] {201, 204, 400, 401, 409, 410, 429, 500, 503}) {
            IOException ex = assertThrows(IOException.class,
                    () -> new QrSessionClient().initiation(BASE, ID, new One(status, initiation(ID, ""))));
            assertFalse(ex instanceof QrSessionClient.NoSuchSessionException, "HTTP " + status);
        }
    }

    @Test
    void initiationRefusesAnIdThatIsNotAUuidBeforeAnyRequest() {
        One connector = new One(200, initiation(ID, ""));
        assertThrows(IOException.class,
                () -> new QrSessionClient().initiation(BASE, "../admin", connector));
        assertTrue(connector.opened.isEmpty());
    }

    // ------------------------------------------------------------ Q2: binding code

    @Test
    void theBindingCodeTravelsInTheClaimBody() throws Exception {
        One connector = new One(200, "{\"sessionId\":\"" + ID + "\",\"state\":\"PENDING\"}");
        new QrSessionClient().claim(BASE, ID, lteBearer(connector), null, null, null, null, "07");
        assertEquals("{\"accessTech\":\"LTE\",\"bindingCode\":\"07\"}", connector.connection.sent());
    }

    @Test
    void aBindingCodeThatIsNotTwoDigitsIsRefusedBeforeAnyRequest() {
        for (String code : new String[] {"", "7", "007", "ab", " 7", "7 ", "\u0661\u0662", "1\n"}) {
            One connector = new One(200, "{}");
            assertThrows(IOException.class, () -> new QrSessionClient()
                    .claim(BASE, ID, lteBearer(connector), null, null, null, null, code), "code " + code);
            assertTrue(connector.opened.isEmpty(), "nothing is sent for code [" + code + "]");
        }
    }

    @Test
    void aClaimWithoutABindingCodeSendsNone() throws Exception {
        One connector = new One(200, "{}");
        new QrSessionClient().claim(BASE, ID, lteBearer(connector), null, null, null, null, null);
        assertFalse(connector.connection.sent().contains("bindingCode"));
    }

    // -------------------------------------------------- Q4: https base URL only

    @Test
    void theQrClientRefusesAPlainHttpBaseUrlUnlessTheLabSwitchIsOn() throws Exception {
        One connector = new One(200, "{}");
        IOException ex = assertThrows(IOException.class,
                () -> new QrSessionClient().status("http://sas.example.et", ID, connector, "tenant-key"));
        assertTrue(ex.getMessage().contains("https"), ex.getMessage());
        assertThrows(IOException.class,
                () -> new QrSessionClient().initiation("http://sas.example.et", ID, connector));
        assertThrows(IOException.class, () -> new QrSessionClient()
                .claim("http://sas.example.et", ID, lteBearer(connector), null, null, null, "tenant-key"));
        assertTrue(connector.opened.isEmpty(), "the key and the number never leave over http");

        new QrSessionClient(3000, 5000, true).status("http://127.0.0.1:1", ID, connector, null);
        assertEquals(1, connector.opened.size(), "the lab switch lets http through");
    }

    @Test
    void aBaseUrlWithAQueryAFragmentOrUserinfoIsRefusedEvenInTheLab() {
        String[] refused = {
            "https://sas.example.et/?next=x", "https://sas.example.et#frag", "https://user:pw@sas.example.et",
            "https://sas.example.et?", "ftp://sas.example.et", "sas.example.et", "https:///nohost", "",
        };
        for (String base : refused) {
            One connector = new One(200, "{}");
            assertThrows(IOException.class,
                    () -> new QrSessionClient(3000, 5000, true).status(base, ID, connector, null), base);
            assertThrows(IOException.class, () -> new SessionTupleClient(3000, 3000, true)
                    .post(base, TupleSnapshot.now(null), null, connector), base);
            assertTrue(connector.opened.isEmpty(), base);
        }
        assertThrows(IOException.class, () -> new QrSessionClient().status(null, ID, new One(200, "{}"), null));
    }

    @Test
    void theTupleClientRefusesAPlainHttpBaseUrlUnlessTheLabSwitchIsOn() throws Exception {
        One connector = new One(204, "");
        assertThrows(IOException.class, () -> new SessionTupleClient()
                .post("http://sas.example.et", TupleSnapshot.now("+251911111111"), "tenant-key", connector));
        assertTrue(connector.opened.isEmpty());
        assertEquals(204, new SessionTupleClient(3000, 3000, true)
                .post("http://127.0.0.1:1", TupleSnapshot.now(null), null, connector));
    }

    // ------------------------------------------------------ Q5: no redirects

    /** A local server that answers every request with `status` and a Location to `target`. */
    private HttpServer redirecting(final int status, final String target, final AtomicInteger hits)
            throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            hits.incrementAndGet();
            drain(exchange.getRequestBody());
            if (target != null) {
                exchange.getResponseHeaders().set("Location", target);
            }
            byte[] body = ("{\"sessionId\":\"" + ID + "\",\"state\":\"RESOLVED\","
                    + "\"devicePhoneNumberVerified\":true}").getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        servers.add(server);
        return server;
    }

    private static String base(HttpServer server) {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @Test
    void theQrClientDoesNotFollowARedirectAndReadsNoVerdictFromIt() throws Exception {
        AtomicInteger targetHits = new AtomicInteger();
        HttpServer target = redirecting(200, null, targetHits);
        AtomicInteger hits = new AtomicInteger();
        HttpServer origin = redirecting(302, base(target) + "/qr-session/v1/" + ID, hits);
        QrSessionClient lab = new QrSessionClient(3000, 5000, true);
        assertThrows(IOException.class, () -> lab.status(base(origin), ID, Connector.DEFAULT, "tenant-key"));
        assertEquals(1, hits.get());
        assertEquals(0, targetHits.get(), "the tenant key went on to the Location");
        for (int status : new int[] {301, 303, 307, 308}) {
            HttpServer other = redirecting(status, base(target) + "/x", new AtomicInteger());
            assertThrows(IOException.class, () -> lab.status(base(other), ID, Connector.DEFAULT, null),
                    "HTTP " + status);
            assertThrows(IOException.class, () -> lab.initiation(base(other), ID, Connector.DEFAULT),
                    "HTTP " + status);
        }
        assertEquals(0, targetHits.get());
    }

    @Test
    void theClaimAsksTheConnectionNotToFollowRedirects() throws Exception {
        One connector = new One(307, "{}");
        assertThrows(IOException.class, () -> new QrSessionClient()
                .claim(BASE, ID, lteBearer(connector), null, null, null, "tenant-key"));
        assertFalse(connector.connection.followRedirects);
    }

    @Test
    void theTupleClientDoesNotFollowARedirect() throws Exception {
        AtomicInteger targetHits = new AtomicInteger();
        HttpServer target = redirecting(204, null, targetHits);
        HttpServer origin = redirecting(307, base(target) + "/session-tuple", new AtomicInteger());
        assertThrows(IOException.class, () -> new SessionTupleClient(3000, 3000, true)
                .post(base(origin), TupleSnapshot.now("+251911111111"), "tenant-key"));
        assertEquals(0, targetHits.get(), "the number and the key went on to the Location");
    }

    // ------------------------------------------------------------------ helpers

    private static void drain(InputStream in) throws IOException {
        byte[] chunk = new byte[1024];
        while (in.read(chunk) > 0) {
            // discard
        }
        in.close();
    }

    private static String repeat(char c, int n) {
        StringBuilder sb = new StringBuilder(n);
        for (int i = 0; i < n; i++) {
            sb.append(c);
        }
        return sb.toString();
    }
}
