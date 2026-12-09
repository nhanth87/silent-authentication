/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * Tests: QR payload parsing, claim body, verdict reading, fail-closed claim.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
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

class QrSessionClientTest {

    private static final String ID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";

    // ---- payload parsing: this string authorises the claim ----

    @Test
    void parsesTheCanonicalScheme() throws Exception {
        assertEquals(ID, QrSessionClient.parsePayload("silentauth://qr-session/" + ID));
        assertEquals(ID, QrSessionClient.parsePayload("SILENTAUTH://QR-SESSION/" + ID));
    }

    @Test
    void parsesABareSessionId() throws Exception {
        assertEquals(ID, QrSessionClient.parsePayload(ID));
        assertEquals(ID, QrSessionClient.parsePayload("  " + ID + "  "));
    }

    @Test
    void parsesAPayloadCarriedInAUrl() throws Exception {
        assertEquals(ID, QrSessionClient.parsePayload("https://bank.example/q?p=silentauth://qr-session/" + ID));
    }

    @Test
    void refusesAnythingThatIsNotAUuid() {
        assertThrows(IOException.class, () -> QrSessionClient.parsePayload(null));
        assertThrows(IOException.class, () -> QrSessionClient.parsePayload(""));
        assertThrows(IOException.class, () -> QrSessionClient.parsePayload("   "));
        assertThrows(IOException.class, () -> QrSessionClient.parsePayload("silentauth://qr-session/"));
        assertThrows(IOException.class, () -> QrSessionClient.parsePayload("not-a-session"));
        assertThrows(IOException.class,
                () -> QrSessionClient.parsePayload("silentauth://qr-session/../../etc/passwd"));
        assertThrows(IOException.class, () -> QrSessionClient.parsePayload(ID + "/extra"));
    }

    @Test
    void refusesAUuidShapedStringWithTheWrongSeparators() {
        // Right length, wrong dashes: a sloppy scan must not claim the session.
        assertThrows(IOException.class,
                () -> QrSessionClient.parsePayload("3f2504e04f8911d39a0c0305e82c33010"));
        assertFalse(QrSessionClient.isSessionId("3f2504e0_4f89-11d3-9a0c-0305e82c3301"));
    }

    // ---- claim body ----

    @Test
    void claimBodyOmitsAbsentFields() {
        assertEquals("{\"accessTech\":\"LTE\"}", QrSessionClient.claimBody(null, AccessTech.LTE, null));
        assertEquals("{}", QrSessionClient.claimBody(null, AccessTech.UNKNOWN, null));
        assertEquals("{\"msisdn\":\"+251911111111\",\"accessTech\":\"NR\"}",
                QrSessionClient.claimBody("+251911111111", AccessTech.NR, null));
    }

    @Test
    void claimBodyCarriesTheOperatorTokenForTheWifiVariant() {
        assertEquals("{\"accessTech\":\"WIFI\",\"operatorToken\":\"tk-123\"}",
                QrSessionClient.claimBody(null, AccessTech.WIFI, "tk-123"));
    }

    @Test
    void claimBodyEscapesTheToken() {
        String body = QrSessionClient.claimBody(null, AccessTech.WIFI, "a\"b");
        assertTrue(body.contains("\\\"b"), "a quote in the token must be escaped, not dropped");
    }

    // ---- verdict reading: silence is never consent ----

    @Test
    void approvedRequiresAnExplicitTrueAndResolved() {
        assertTrue(new QrSessionClient.ClaimResult(ID, QrSessionClient.QrState.RESOLVED,
                Boolean.TRUE, null).approved());
        assertFalse(new QrSessionClient.ClaimResult(ID, QrSessionClient.QrState.RESOLVED,
                Boolean.FALSE, "SIM_SWAP_SUSPECT").approved(), "an explicit false is not an approval");
        assertFalse(new QrSessionClient.ClaimResult(ID, QrSessionClient.QrState.PENDING,
                Boolean.TRUE, null).approved(), "a true that is not RESOLVED is not an approval");
        assertFalse(new QrSessionClient.ClaimResult(ID, QrSessionClient.QrState.PENDING,
                null, null).approved(), "pending carries no verdict at all");
        assertFalse(new QrSessionClient.ClaimResult(ID, QrSessionClient.QrState.UNKNOWN,
                Boolean.TRUE, null).approved(), "an unparseable state is not an approval");
    }

    // ---- the JSON reader refuses rather than guesses ----

    @Test
    void readerParsesTheFieldsTheSdkAsksFor() {
        QrSessionClient.Flat r = QrSessionClient.Flat.of("{\"sessionId\":\"" + ID + "\",\"state\":\"RESOLVED\","
                + "\"devicePhoneNumberVerified\":true,\"fallbackReason\":null}");
        assertEquals(ID, r.string("sessionId"));
        assertEquals("RESOLVED", r.string("state"));
        assertEquals(Boolean.TRUE, r.bool("devicePhoneNumberVerified"));
        assertNull(r.string("fallbackReason"));
    }

    @Test
    void readerSeparatesAbsentFromFalse() {
        assertNull(QrSessionClient.Flat.of("{\"state\":\"PENDING\"}").bool("devicePhoneNumberVerified"),
                "an absent verdict must not be read as false, or as true");
        assertEquals(Boolean.FALSE,
                QrSessionClient.Flat.of("{\"devicePhoneNumberVerified\":false}").bool("devicePhoneNumberVerified"));
    }

    @Test
    void readerRefusesMalformedBodiesInsteadOfGuessing() {
        assertNull(QrSessionClient.Flat.of(null).string("state"));
        assertNull(QrSessionClient.Flat.of("").string("state"));
        assertNull(QrSessionClient.Flat.of("not json at all").string("state"));
        assertNull(QrSessionClient.Flat.of("{\"state\":").string("state"));
        assertNull(QrSessionClient.Flat.of("{\"nested\":{\"state\":\"RESOLVED\"}}").string("state"),
                "a nested object is out of scope; the reader must not reach into it");
        assertNull(QrSessionClient.Flat.of("[1,2,3]").string("state"));
    }

    @Test
    void readerUnescapesStrings() {
        assertEquals("a\"b\\c\nd",
                QrSessionClient.Flat.of("{\"fallbackReason\":\"a\\\"b\\\\c\\nd\"}").string("fallbackReason"));
    }

    @Test
    void readerReadsNumbersAndDefaultsOnGarbage() {
        assertEquals(120L, QrSessionClient.Flat.of("{\"expiresInSeconds\":120}").number("expiresInSeconds"));
        assertEquals(-1L, QrSessionClient.Flat.of("{\"expiresInSeconds\":\"soon\"}").number("expiresInSeconds"));
        assertEquals(-1L, QrSessionClient.Flat.of("{}").number("expiresInSeconds"));
    }

    // ---- fail-closed on the device ----

    @Test
    void noBearerCannotClaimWithoutAnOperatorToken() {
        QrSessionClient client = new QrSessionClient(3000, 5000, true);
        assertThrows(CellularUnavailableException.class, () -> client.claim(
                "http://127.0.0.1:8085", ID, null, CellularRequirement.CELLULAR, null, null, null));
    }

    @Test
    void unboundBearerCannotClaimWithoutAnOperatorToken() {
        // Off-device the radio reads UNKNOWN: an unpinned route must never claim.
        QrSessionClient client = new QrSessionClient(3000, 5000, true);
        assertThrows(CellularUnavailableException.class, () -> client.claim(
                "http://127.0.0.1:8085", ID, CellularBearer.unbound(null), null, null, null, null));
    }

    // ---- audit 2026-12: messages, the id in the path, the connection, the body ----

    /** An HTTP connection that never touches the network and records its release. */
    static final class StubConnection extends HttpURLConnection {
        final AtomicInteger disconnects = new AtomicInteger();
        IOException failure;
        int status = 200;
        InputStream body = new ByteArrayInputStream(new byte[0]);
        InputStream errorBody;

        StubConnection(URL url) {
            super(url);
        }

        @Override
        public void connect() {
        }

        @Override
        public void disconnect() {
            disconnects.incrementAndGet();
        }

        @Override
        public boolean usingProxy() {
            return false;
        }

        @Override
        public OutputStream getOutputStream() {
            return new ByteArrayOutputStream();
        }

        @Override
        public int getResponseCode() throws IOException {
            if (failure != null) {
                throw failure;
            }
            return status;
        }

        @Override
        public InputStream getInputStream() {
            return body;
        }

        @Override
        public InputStream getErrorStream() {
            return errorBody;
        }
    }

    /** Hands out one prepared connection and remembers every URL it was asked for. */
    static final class StubConnector implements Connector {
        final List<URL> opened = new ArrayList<URL>();
        StubConnection next;
        boolean answerNull;

        @Override
        public URLConnection open(URL url) {
            opened.add(url);
            if (answerNull) {
                return null;
            }
            if (next == null) {
                next = new StubConnection(url);
            }
            return next;
        }
    }

    @Test
    void aRefusedPayloadIsNeverEchoedInTheMessage() {
        // Whatever the camera read: another app's deep link, a Wi-Fi password, a payment URL.
        IOException ex = assertThrows(IOException.class,
                () -> QrSessionClient.parsePayload("WIFI:S:home;T:WPA;P:hunter2-wpa-key;;"));
        assertFalse(ex.getMessage().contains("hunter2"), "the scanned text stays out of logs");
    }

    @Test
    void statusRefusesAnIdThatIsNotAUuidBeforeAnyRequest() {
        StubConnector connector = new StubConnector();
        assertThrows(IOException.class, () -> new QrSessionClient()
                .status("https://sas.example.et", "../../session-tuple?x=", connector, "key"));
        assertTrue(connector.opened.isEmpty(), "the id is a path segment: nothing else may be requested");
    }

    @Test
    void claimRefusesAnIdThatIsNotAUuidBeforeAnyRequest() throws Exception {
        final List<URL> opened = new ArrayList<URL>();
        CellularBearer bearer = CellularBearer.fromNetwork(new android.net.Network() {
            @Override
            public URLConnection openConnection(URL url) throws IOException {
                opened.add(url);
                throw new IOException("not reached");
            }
        }, AccessTech.LTE);
        IOException ex = assertThrows(IOException.class, () -> new QrSessionClient()
                .claim("https://sas.example.et", ID + "/../../admin", bearer, null, null, null, "key"));
        assertTrue(opened.isEmpty(), "the id is a path segment: nothing else may be requested");
        assertFalse(ex.getMessage().contains("admin"));
    }

    @Test
    void theConnectionIsReleasedWhenTheExchangeFails() {
        StubConnector connector = new StubConnector();
        connector.next = new StubConnection(null);
        connector.next.failure = new IOException("connection reset");
        assertThrows(IOException.class,
                () -> new QrSessionClient().status("https://sas.example.et", ID, connector, null));
        assertEquals(1, connector.next.disconnects.get(), "a failed exchange must not leave a socket behind");
    }

    @Test
    void aConnectorThatReturnsNothingIsATransportFailure() {
        StubConnector connector = new StubConnector();
        connector.answerNull = true;
        IOException ex = assertThrows(IOException.class,
                () -> new QrSessionClient().status("https://sas.example.et", ID, connector, null));
        assertFalse(ex.getMessage().contains(ID));
    }

    @Test
    void anOversizedAnswerIsNotReadToTheEndAndIsNoVerdict() throws Exception {
        final AtomicInteger served = new AtomicInteger();
        final byte[] head = "{\"devicePhoneNumberVerified\":true,\"state\":\"RESOLVED\",\"pad\":\""
                .getBytes(StandardCharsets.UTF_8);
        StubConnector connector = new StubConnector();
        connector.next = new StubConnection(null);
        connector.next.body = new InputStream() {          // 4 MiB of padding, never a closing brace
            @Override
            public int read() {
                int at = served.getAndIncrement();
                if (at >= 4 * 1024 * 1024) {
                    return -1;
                }
                return at < head.length ? head[at] : 'x';
            }
        };
        QrSessionClient.StatusResult result =
                new QrSessionClient().status("https://sas.example.et", ID, connector, null);
        assertTrue(served.get() <= 128 * 1024, "read " + served.get() + " bytes of a 4 MiB answer");
        assertFalse(result.approved(), "a cut-off answer is not a verdict");
        assertNull(result.verified);
    }

    @Test
    void aTruncatedObjectIsNoVerdict() {
        QrSessionClient.Flat cut = QrSessionClient.Flat.of(
                "{\"devicePhoneNumberVerified\":true,\"state\":\"RESOLVED\"");
        assertNull(cut.bool("devicePhoneNumberVerified"), "no closing brace: refuse, do not half-parse");
        assertNull(cut.string("state"));
        assertEquals(Boolean.TRUE, QrSessionClient.Flat.of(
                "{\"devicePhoneNumberVerified\":true,\"state\":\"RESOLVED\"}").bool("devicePhoneNumberVerified"));
    }

    // ---- parity with the Web audit (W9, W10, W11): what may be read as a verdict ----

    private static final String OTHER = "9b2e1c7a-0d44-4c1b-8e55-6a7f1d2c3b4a";

    private static InputStream utf8(String text) {
        return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));
    }

    /** A connector whose one answer has this status and this body, on both streams. */
    private static StubConnector answering(int status, String body) {
        StubConnector connector = new StubConnector();
        connector.next = new StubConnection(null);
        connector.next.status = status;
        connector.next.body = utf8(body);
        connector.next.errorBody = utf8(body);
        return connector;
    }

    private static QrSessionClient.StatusResult statusOf(int status, String body) throws IOException {
        return new QrSessionClient().status("https://sas.example.et", ID, answering(status, body), null);
    }

    /** A claim over a pinned LTE bearer whose one answer has this status and this body. */
    private static QrSessionClient.ClaimResult claimOf(final int status, final String body) throws IOException {
        CellularBearer bearer = CellularBearer.fromNetwork(new android.net.Network() {
            @Override
            public URLConnection openConnection(URL url) {
                return answering(status, body).next;
            }
        }, AccessTech.LTE);
        return new QrSessionClient().claim("https://sas.example.et", ID, bearer, null, null, null, null);
    }

    private static String verdict(String sessionId, String verified) {
        return "{\"sessionId\":\"" + sessionId + "\",\"state\":\"RESOLVED\","
                + "\"devicePhoneNumberVerified\":" + verified + ","
                + "\"fallbackReason\":\"SIM_SWAP_SUSPECT\",\"decision\":\"APPROVED\","
                + "\"expiresInSeconds\":90}";
    }

    @Test
    void anApprovalInA2xxAnswerForThisSessionIsRead() throws Exception {
        // Guards unchanged behaviour: the well-formed answer still approves.
        QrSessionClient.StatusResult polled = statusOf(200, verdict(ID, "true"));
        assertTrue(polled.approved());
        assertEquals(ID, polled.sessionId);
        assertEquals("APPROVED", polled.decision);
        assertEquals(90L, polled.expiresInSeconds);
        assertTrue(claimOf(200, verdict(ID, "true")).approved());
        assertTrue(statusOf(201, verdict(ID.toUpperCase(java.util.Locale.ROOT), "true")).approved(),
                "a UUID is the same session in either letter case");
    }

    @Test
    void anAnswerThatIsNot2xxIsNoVerdict() throws Exception {
        // A 3xx is not in this list: it is a transport error, never a verdict
        // (QrHandOffRulesTest, redirects).
        for (final int http : new int[] {301, 302, 307}) {
            assertThrows(IOException.class, () -> statusOf(http, verdict(ID, "true")), "HTTP " + http);
            assertThrows(IOException.class, () -> claimOf(http, verdict(ID, "true")), "HTTP " + http);
        }
        int[] refused = {199, 400, 401, 403, 404, 429, 500, 502, 503};
        for (int http : refused) {
            QrSessionClient.StatusResult polled = statusOf(http, verdict(ID, "true"));
            assertFalse(polled.approved(), "HTTP " + http + " approved a login");
            assertNull(polled.verified, "HTTP " + http + " carried a verdict");
            assertEquals(QrSessionClient.QrState.UNKNOWN, polled.state, "HTTP " + http + " carried a state");
            assertNull(polled.fallbackReason, "HTTP " + http + ": a reason is read from a 2xx body only");
            assertNull(polled.decision, "HTTP " + http + ": a decision is read from a 2xx body only");
            assertEquals(-1L, polled.expiresInSeconds);

            QrSessionClient.ClaimResult claimed = claimOf(http, verdict(ID, "true"));
            assertFalse(claimed.approved(), "HTTP " + http + " approved a claim");
            assertNull(claimed.verified, "HTTP " + http + " carried a claim verdict");
            assertEquals(QrSessionClient.QrState.UNKNOWN, claimed.state);
            assertNull(claimed.fallbackReason);
        }
    }

    @Test
    void theBodyOfAnAnswerThatIsNot2xxIsNotRead() throws Exception {
        final AtomicInteger served = new AtomicInteger();
        StubConnector connector = answering(500, "");
        InputStream counted = new InputStream() {
            @Override
            public int read() {
                served.incrementAndGet();
                return 'x';
            }
        };
        connector.next.body = counted;
        connector.next.errorBody = counted;
        assertFalse(new QrSessionClient().status("https://sas.example.et", ID, connector, null).approved());
        assertEquals(0, served.get(), "an error page is not an answer: none of it is buffered");
        assertEquals(1, connector.next.disconnects.get());
    }

    @Test
    void onlyTheJsonLiteralTrueApproves() throws Exception {
        String[] notTrue = {"\"true\"", "\"TRUE\"", "\"True\"", "1", "\"1\"", "\"yes\"", "null"};
        for (String value : notTrue) {
            QrSessionClient.StatusResult polled = statusOf(200, verdict(ID, value));
            assertFalse(polled.approved(), "devicePhoneNumberVerified:" + value + " approved a login");
            assertNull(polled.verified, "devicePhoneNumberVerified:" + value + " was read as a boolean");
            assertFalse(claimOf(200, verdict(ID, value)).approved(),
                    "devicePhoneNumberVerified:" + value + " approved a claim");
        }
        // Not JSON at all: the whole answer is unreadable, not only this member.
        assertEquals(QrSessionClient.QrState.UNKNOWN, statusOf(200, verdict(ID, "TRUE")).state);
        assertEquals(QrSessionClient.QrState.UNKNOWN, statusOf(200, verdict(ID, "True")).state);
        assertNull(QrSessionClient.Flat.of("{\"devicePhoneNumberVerified\":\"true\"}")
                .bool("devicePhoneNumberVerified"));
        assertNull(QrSessionClient.Flat.of("{\"devicePhoneNumberVerified\":\"false\"}")
                .bool("devicePhoneNumberVerified"), "a quoted false is not a verdict either");
        assertNull(QrSessionClient.Flat.of("{\"state\":true}").string("state"),
                "a member of another type is not a string");
        assertEquals(-1L, QrSessionClient.Flat.of("{\"expiresInSeconds\":\"120\"}").number("expiresInSeconds"));
    }

    @Test
    void aMemberNamedTwiceIsNoVerdict() throws Exception {
        String lastWins = "{\"sessionId\":\"" + ID + "\",\"state\":\"RESOLVED\","
                + "\"devicePhoneNumberVerified\":false,\"devicePhoneNumberVerified\":true}";
        QrSessionClient.StatusResult polled = statusOf(200, lastWins);
        assertFalse(polled.approved(), "the last of two members of one name approved a login");
        assertNull(polled.verified, "two readers can read this answer differently: it is not an answer");
        assertEquals(QrSessionClient.QrState.UNKNOWN, polled.state);
        assertFalse(claimOf(200, lastWins).approved(), "the last of two members of one name approved a claim");

        QrSessionClient.Flat twoStates = QrSessionClient.Flat.of(
                "{\"state\":\"PENDING\",\"devicePhoneNumberVerified\":true,\"state\":\"RESOLVED\"}");
        assertNull(twoStates.string("state"));
        assertNull(twoStates.bool("devicePhoneNumberVerified"));
    }

    @Test
    void textAroundTheObjectIsNoVerdict() {
        // The earlier reader stopped at the first closing brace and skipped stray commas.
        assertNull(QrSessionClient.Flat.of("{\"devicePhoneNumberVerified\":true}{\"x\":1}")
                .bool("devicePhoneNumberVerified"), "text after the object");
        assertNull(QrSessionClient.Flat.of("{,\"devicePhoneNumberVerified\":true,,}")
                .bool("devicePhoneNumberVerified"), "stray commas");
        assertNull(QrSessionClient.Flat.of("{\"devicePhoneNumberVerified\":true \"state\":\"RESOLVED\"}")
                .bool("devicePhoneNumberVerified"), "members without a comma");
    }

    @Test
    void theVerdictOfAnotherSessionIsNoVerdict() throws Exception {
        QrSessionClient.StatusResult polled = statusOf(200, verdict(OTHER, "true"));
        assertFalse(polled.approved(), "the verdict of another session approved this one");
        assertNull(polled.verified);
        assertNull(polled.sessionId, "the other session's id is not handed on as this one's");
        assertEquals(QrSessionClient.QrState.UNKNOWN, polled.state);
        assertNull(polled.fallbackReason);
        assertNull(polled.decision);

        QrSessionClient.ClaimResult claimed = claimOf(200, verdict(OTHER, "true"));
        assertFalse(claimed.approved(), "the verdict of another session approved this claim");
        assertNull(claimed.verified);
        assertNull(claimed.sessionId);

        String notAString = "{\"sessionId\":7,\"state\":\"RESOLVED\",\"devicePhoneNumberVerified\":true}";
        assertFalse(statusOf(200, notAString).approved(), "a session id that is not a string names no session");
        assertFalse(claimOf(200, notAString).approved());
    }

    @Test
    void anAnswerThatNamesNoSessionIsReadAsBefore() throws Exception {
        // Guards unchanged behaviour: an absent or null id is accepted, as in the Web SDK.
        String absent = "{\"state\":\"RESOLVED\",\"devicePhoneNumberVerified\":true}";
        assertTrue(statusOf(200, absent).approved());
        assertNull(statusOf(200, absent).sessionId);
        assertTrue(claimOf(200, "{\"sessionId\":null,\"state\":\"RESOLVED\","
                + "\"devicePhoneNumberVerified\":true}").approved());
    }
}
