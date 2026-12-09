/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The configuration document of GSMA TS.43 v13.0 clause 2.9, in both of its forms:
 *
 * <ul>
 *   <li>XML, {@value Ts43Names#MEDIA_XML} (clause 2.9.3, Table 10): a
 *       {@code wap-provisioningdoc version="1.1"} with the characteristics {@code VERS},
 *       {@code TOKEN} (optional) and one {@code APPLICATION} per requested AppID
 *       (clause 2.9.2);</li>
 *   <li>JSON (clause 2.9.4, Table 11): {@code "Vers"}, {@code "Token"} and one object
 *       named after the AppID, every value a string.</li>
 * </ul>
 *
 * <p>This server offers one application, so a document has at most one. The writers
 * are hand-made on purpose: the XML is a fixed three-level shape whose only variable
 * parts are attribute values, which are escaped here, and no XML parser — hence no
 * entity or DTD processing — is involved on the way out.</p>
 */
public final class Ts43Document {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final int version;
    private final long validitySeconds;
    private final String token;
    private final Long tokenValiditySeconds;
    private final String appId;
    private final Map<String, String> parms;

    private Ts43Document(int version, long validitySeconds, String token, Long tokenValiditySeconds,
                         String appId, Map<String, String> parms) {
        this.version = version;
        this.validitySeconds = validitySeconds;
        this.token = token;
        this.tokenValiditySeconds = tokenValiditySeconds;
        this.appId = appId;
        this.parms = parms;
    }

    /**
     * A document with its {@code VERS} characteristic (clause 2.9.3, Table 10).
     *
     * @param version         {@code VERS.version}
     * @param validitySeconds {@code VERS.validity}, the seconds the document stays valid
     */
    public static Ts43Document of(int version, long validitySeconds) {
        return new Ts43Document(version, validitySeconds, null, null, null, Map.of());
    }

    /**
     * Adds {@code TOKEN} (clauses 2.9.3 and 2.9.6): the AuthToken and, as the clause
     * allows, its remaining lifetime in seconds.
     */
    public Ts43Document withToken(String token, long validitySeconds) {
        return new Ts43Document(version, this.validitySeconds, Objects.requireNonNull(token, "token"),
                validitySeconds, appId, parms);
    }

    /**
     * Adds the {@code APPLICATION} characteristic of the requested AppID (clause 2.9.2).
     *
     * @param parms its parameters after {@code AppID}, in document order
     */
    public Ts43Document withApplication(String appId, Map<String, String> parms) {
        return new Ts43Document(version, validitySeconds, token, tokenValiditySeconds,
                Objects.requireNonNull(appId, "appId"), new LinkedHashMap<>(parms));
    }

    // ---- the parameters of the operations this server answers --------------------------

    /**
     * The result of AcquireTemporaryToken (clause 6.5.7, Table 48; example in clause
     * 6.6.6, Table 68): the token, when it expires, what it is for, and the mandatory
     * {@code OperationResult} of clause 6.5.1.
     *
     * @param expiry written as ISO 8601 {@code YYYY-MM-DDThh:mm:ssTZD} in UTC (Table 48
     *               calls it a UTC value), to the second
     */
    public static Map<String, String> temporaryToken(String token, Instant expiry, List<String> targets) {
        Map<String, String> parms = new LinkedHashMap<>();
        parms.put(Ts43Names.PARM_TEMPORARY_TOKEN, token);
        parms.put(Ts43Names.PARM_TEMPORARY_TOKEN_EXPIRY,
                DateTimeFormatter.ISO_INSTANT.format(expiry.truncatedTo(ChronoUnit.SECONDS)));
        parms.put(Ts43Names.PARM_OPERATION_TARGETS, String.join(",", targets));
        parms.put(Ts43Names.PARM_OPERATION_RESULT, Integer.toString(Ts43Names.RESULT_SUCCESS));
        return parms;
    }

    /** An operation that ended with a result code and nothing else (clause 6.5.1, Table 38). */
    public static Map<String, String> operationResult(int code) {
        Map<String, String> parms = new LinkedHashMap<>();
        parms.put(Ts43Names.PARM_OPERATION_RESULT, Integer.toString(code));
        return parms;
    }

    /**
     * The result of GetPhoneNumber (clause 6.5.8, Table 49; example in clause 6.6.7,
     * Table 69): the number in E.164 form.
     */
    public static Map<String, String> phoneNumber(String e164) {
        Map<String, String> parms = new LinkedHashMap<>();
        parms.put(Ts43Names.PARM_MSISDN, e164);
        return parms;
    }

    // ---- XML (clause 2.9.3) ------------------------------------------------------------

    public String toXml() {
        StringBuilder xml = new StringBuilder(512);
        xml.append("<?xml version=\"1.0\"?>\n<wap-provisioningdoc version=\"1.1\">\n");
        xml.append("  <characteristic type=\"VERS\">\n");
        parm(xml, "version", Integer.toString(version));
        parm(xml, "validity", Long.toString(validitySeconds));
        xml.append("  </characteristic>\n");
        if (token != null) {
            xml.append("  <characteristic type=\"TOKEN\">\n");
            parm(xml, "token", token);
            if (tokenValiditySeconds != null) {
                parm(xml, "validity", Long.toString(tokenValiditySeconds));
            }
            xml.append("  </characteristic>\n");
        }
        if (appId != null) {
            xml.append("  <characteristic type=\"APPLICATION\">\n");
            parm(xml, Ts43Names.PARM_APP_ID, appId);
            parms.forEach((name, value) -> parm(xml, name, value));
            xml.append("  </characteristic>\n");
        }
        return xml.append("</wap-provisioningdoc>\n").toString();
    }

    private static void parm(StringBuilder xml, String name, String value) {
        xml.append("    <parm name=\"");
        escape(xml, name);
        xml.append("\" value=\"");
        escape(xml, value);
        xml.append("\"/>\n");
    }

    /**
     * Writes an attribute value. The five markup characters become entity references;
     * tab, line feed and carriage return become character references, so that a parser
     * does not normalise them to spaces; any other control character cannot appear in an
     * XML 1.0 document at all and is left out.
     */
    private static void escape(StringBuilder xml, String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '&' -> xml.append("&amp;");
                case '<' -> xml.append("&lt;");
                case '>' -> xml.append("&gt;");
                case '"' -> xml.append("&quot;");
                case '\'' -> xml.append("&apos;");
                case '\t', '\n', '\r' -> xml.append("&#").append((int) c).append(';');
                default -> {
                    if (c >= 0x20 && c != 0xFFFE && c != 0xFFFF) {
                        xml.append(c);
                    }
                }
            }
        }
    }

    // ---- JSON (clause 2.9.4) -----------------------------------------------------------

    public String toJson() {
        ObjectNode root = JSON.createObjectNode();
        ObjectNode vers = root.putObject("Vers");
        vers.put("version", Integer.toString(version));
        vers.put("validity", Long.toString(validitySeconds));
        if (token != null) {
            ObjectNode tokenNode = root.putObject("Token");
            tokenNode.put("token", token);
            if (tokenValiditySeconds != null) {
                tokenNode.put("validity", Long.toString(tokenValiditySeconds));
            }
        }
        if (appId != null) {
            // Table 11: the object is named after the AppID and does not repeat it.
            ObjectNode app = root.putObject(appId);
            parms.forEach(app::put);
        }
        return root.toString();
    }

    @Override
    public String toString() {
        // Reaches log statements: parameter names only, never a token or a number.
        return "Ts43Document[app=" + appId + ", parms=" + parms.keySet() + ", token=" + (token != null) + "]";
    }
}
