/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The configuration document of GSMA TS.43 v13.0 clause 2.9: the XML form (2.9.3, Table 10)
 * and the JSON form (2.9.4, Table 11), with the AcquireTemporaryToken parameters of clause
 * 6.5.7 (Table 48; example 6.6.6, Table 68) and the GetPhoneNumber one of clause 6.5.8
 * (Table 49; example 6.6.7, Table 69).
 */
class Ts43DocumentTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    /** characteristic type → its parms, in document order; parsed by the JDK, not by our writer. */
    private static List<Map.Entry<String, Map<String, String>>> characteristics(String xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        Document doc = factory.newDocumentBuilder()
                .parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        Element root = doc.getDocumentElement();
        assertEquals("wap-provisioningdoc", root.getTagName());
        // Table 10 and the examples of clause 6.6: version="1.1".
        assertEquals("1.1", root.getAttribute("version"));
        List<Map.Entry<String, Map<String, String>>> out = new ArrayList<>();
        NodeList list = root.getElementsByTagName("characteristic");
        for (int i = 0; i < list.getLength(); i++) {
            Element characteristic = (Element) list.item(i);
            Map<String, String> parms = new LinkedHashMap<>();
            NodeList children = characteristic.getElementsByTagName("parm");
            for (int j = 0; j < children.getLength(); j++) {
                Element parm = (Element) children.item(j);
                parms.put(parm.getAttribute("name"), parm.getAttribute("value"));
            }
            out.add(Map.entry(characteristic.getAttribute("type"), parms));
        }
        return out;
    }

    @Test
    void theDocumentAfterAuthenticationCarriesVersTokenAndTheRequestedApplication() throws Exception {
        Ts43Document document = Ts43Document.of(1, 3600)
                .withToken("AbC-_9", 3600)
                .withApplication("ap2014", Map.of());
        String xml = document.toXml();
        assertTrue(xml.startsWith("<?xml version=\"1.0\"?>"), xml);
        List<Map.Entry<String, Map<String, String>>> parsed = characteristics(xml);
        assertEquals(List.of("VERS", "TOKEN", "APPLICATION"), parsed.stream().map(Map.Entry::getKey).toList());
        assertEquals(Map.of("version", "1", "validity", "3600"), parsed.get(0).getValue());
        assertEquals(Map.of("token", "AbC-_9", "validity", "3600"), parsed.get(1).getValue());
        assertEquals(Map.of("AppID", "ap2014"), parsed.get(2).getValue());
    }

    @Test
    void theAcquireTemporaryTokenDocumentHasTheParametersOfTable48() throws Exception {
        Instant expiry = Instant.parse("2026-12-09T10:05:00Z");
        Map<String, String> parms = Ts43Document.temporaryToken("tmp.tok", expiry, List.of("GetPhoneNumber"));
        Ts43Document document = Ts43Document.of(1, 3600).withToken("auth", 3000)
                .withApplication("ap2014", parms);
        Map<String, String> app = characteristics(document.toXml()).get(2).getValue();
        assertEquals(List.of("AppID", "TemporaryToken", "TemporaryTokenExpiry", "OperationTargets",
                "OperationResult"), List.copyOf(app.keySet()));
        assertEquals("tmp.tok", app.get("TemporaryToken"));
        assertEquals("GetPhoneNumber", app.get("OperationTargets"));
        // Clause 6.5.1, Table 38: 1 is SUCCESS.
        assertEquals("1", app.get("OperationResult"));
        // Table 48: ISO 8601, YYYY-MM-DDThh:mm:ssTZD — it must read back as the same instant.
        assertTrue(app.get("TemporaryTokenExpiry").matches("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(Z|[+-]\\d{2}:\\d{2})"),
                app.get("TemporaryTokenExpiry"));
        assertEquals(expiry, OffsetDateTime.parse(app.get("TemporaryTokenExpiry")).toInstant());
    }

    @Test
    void anOperationErrorIsADocumentWithItsResultCode() throws Exception {
        // Clause 2.10, Table 13: an operation error is a 200 with OperationResult in the data.
        Ts43Document document = Ts43Document.of(1, 3600).withToken("auth", 3000)
                .withApplication("ap2014", Ts43Document.operationResult(Ts43Names.RESULT_INVALID_OPERATION));
        assertEquals(Map.of("AppID", "ap2014", "OperationResult", "101"),
                characteristics(document.toXml()).get(2).getValue());
    }

    @Test
    void attributeValuesAreEscaped() throws Exception {
        String hostile = "a\"b<c>&d'e\u0001\n";
        Ts43Document document = Ts43Document.of(1, 60).withToken(hostile, 60).withApplication("ap2014", Map.of());
        String xml = document.toXml();
        assertFalse(xml.contains("<c>"), xml);
        // What a parser gives back is the value, minus the control character XML cannot carry.
        assertEquals("a\"b<c>&d'e\n", characteristics(xml).get(1).getValue().get("token"));
    }

    @Test
    void theJsonFormMapsEachCharacteristicToAnObject() throws Exception {
        // Table 11: "Vers", "Token" and one object named after the AppID; values are strings.
        Ts43Document document = Ts43Document.of(1, 3600).withToken("auth", 3000)
                .withApplication("ap2014", Ts43Document.temporaryToken("tmp", Instant.parse("2026-12-09T10:05:00Z"),
                        List.of("GetPhoneNumber")));
        JsonNode json = JSON.readTree(document.toJson());
        assertEquals("1", json.get("Vers").get("version").asText());
        assertTrue(json.get("Vers").get("validity").isTextual());
        assertEquals("auth", json.get("Token").get("token").asText());
        assertEquals("3000", json.get("Token").get("validity").asText());
        assertEquals("tmp", json.get("ap2014").get("TemporaryToken").asText());
        assertEquals("1", json.get("ap2014").get("OperationResult").asText());
        assertFalse(json.get("ap2014").has("AppID"), "the object's name is the AppID");
        assertEquals(List.of("Vers", "Token", "ap2014"), iterable(json.fieldNames()));
    }

    @Test
    void theGetPhoneNumberAnswerIsWhatTheFirebaseServerReads() throws Exception {
        // Annex A, "Vanilla TS.43 Step 4": {"Vers":{…},"ap2014":{"MSISDN":…}} — no Token.
        Ts43Document document = Ts43Document.of(1, 3600)
                .withApplication("ap2014", Ts43Document.phoneNumber("+251911111111"));
        JsonNode json = JSON.readTree(document.toJson());
        assertEquals("+251911111111", json.get("ap2014").get("MSISDN").asText());
        assertFalse(json.has("Token"));
        assertEquals(Map.of("AppID", "ap2014", "MSISDN", "+251911111111"),
                characteristics(document.toXml()).get(1).getValue());
    }

    @Test
    void nothingSecretIsPrinted() {
        Ts43Document document = Ts43Document.of(1, 3600).withToken("auth-secret", 3000)
                .withApplication("ap2014", Ts43Document.phoneNumber("+251911111111"));
        assertFalse(document.toString().contains("auth-secret"));
        assertFalse(document.toString().contains("251911111111"));
    }

    private static List<String> iterable(java.util.Iterator<String> names) {
        List<String> out = new ArrayList<>();
        names.forEachRemaining(out::add);
        return out;
    }
}
