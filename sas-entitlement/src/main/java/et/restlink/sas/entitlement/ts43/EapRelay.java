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

import java.util.Base64;

/**
 * The body of the EAP relay exchange, media type
 * {@value Ts43Names#MEDIA_EAP_RELAY}: {@code {"eap-relay-packet": "<EAP packet in base64>"}}
 * (GSMA TS.43 v13.0 clause 2.8.1, Figure 2, steps 3 and 4).
 *
 * <p>The figure shows one field and nothing else, and that is what is read: a body with
 * another field, a second copy of the field or anything after the object is not a relay
 * body. The EAP packet itself is validated by the EAP layer, not here.</p>
 */
public final class EapRelay {

    /**
     * Largest body read. An EAP-AKA message of this exchange is a few attributes of at
     * most 20 octets each (RFC 4187 §10.6–§10.9, §10.15); 8 kB is far above any of them
     * and far below what would be worth parsing for an unauthenticated sender.
     */
    private static final int MAX_BODY = 8 * 1024;

    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private EapRelay() {
    }

    /** The body is not a relay body. The message is safe to log: it never quotes the body. */
    public static final class MalformedException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        MalformedException(String reason) {
            super(reason, null, false, false);
        }
    }

    /** The relay body for one EAP packet. */
    public static String encode(byte[] eapPacket) {
        // Base64 output needs no JSON escaping.
        return "{\"" + Ts43Names.RELAY_FIELD + "\":\"" + Base64.getEncoder().encodeToString(eapPacket) + "\"}";
    }

    /**
     * The EAP packet of a relay body.
     *
     * @throws MalformedException when the body is not exactly the one-field object
     */
    public static byte[] decode(String body) {
        if (body == null || body.isBlank() || body.length() > MAX_BODY) {
            throw new MalformedException("relay body is empty or too large");
        }
        JsonNode root;
        try {
            root = JSON.readTree(body);
        } catch (JsonProcessingException e) {
            throw new MalformedException("relay body is not JSON");
        }
        if (root == null || !root.isObject() || root.size() != 1) {
            throw new MalformedException("relay body is not the one-field object");
        }
        JsonNode packet = root.get(Ts43Names.RELAY_FIELD);
        if (packet == null || !packet.isTextual() || packet.asText().isEmpty()) {
            throw new MalformedException("relay body has no " + Ts43Names.RELAY_FIELD);
        }
        try {
            return Base64.getDecoder().decode(packet.asText());
        } catch (IllegalArgumentException e) {
            throw new MalformedException(Ts43Names.RELAY_FIELD + " is not base64");
        }
    }
}
