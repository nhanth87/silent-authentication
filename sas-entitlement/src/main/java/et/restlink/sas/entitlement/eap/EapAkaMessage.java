/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap;

import et.restlink.sas.entitlement.eap.EapAkaAttributes.Attribute;

import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * One EAP-AKA message: the EAP header, the EAP-AKA header and the attributes
 * (RFC 4187 §8.1). Pure, no I/O.
 *
 * <pre>
 *  0                   1                   2                   3
 *  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |     Code      |  Identifier   |            Length             |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |     Type      |    Subtype    |           Reserved            |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |  attributes ...
 * </pre>
 *
 * <p>{@link EapPacket} stops at the Type octet; this class decodes what follows for
 * method type 23. A decoded message keeps the octets it was decoded from, because the
 * AT_MAC of RFC 4187 §10.15 is computed over the packet as it was sent — reserved
 * octets and padding included — and not over a re-encoding of it.</p>
 */
public final class EapAkaMessage {

    /** EAP method type of EAP-AKA (RFC 4187 §8.1, §11). */
    public static final int METHOD_AKA = 23;

    /** EAP method type of EAP-AKA' (RFC 5448 §6.1). Not offered by this implementation. */
    public static final int METHOD_AKA_PRIME = 50;

    // ---- Subtypes: RFC 4187 §11 ----
    public static final int SUBTYPE_CHALLENGE = 1;
    public static final int SUBTYPE_AUTHENTICATION_REJECT = 2;
    public static final int SUBTYPE_SYNCHRONIZATION_FAILURE = 4;
    public static final int SUBTYPE_IDENTITY = 5;
    public static final int SUBTYPE_NOTIFICATION = 12;
    public static final int SUBTYPE_REAUTHENTICATION = 13;
    public static final int SUBTYPE_CLIENT_ERROR = 14;

    /** Code, Identifier, Length, Type, Subtype, Reserved: the octets before the first attribute. */
    public static final int HEADER_LEN = EapPacket.HEADER_LEN + 1 + EapAkaAttributes.EAP_AKA_HEADER_LEN;

    private final EapPacket.Code code;
    private final int identifier;
    private final int subtype;
    private final List<Attribute> attributes;
    /** The whole packet, exactly as decoded or as it will be sent. */
    private final byte[] encoded;

    private EapAkaMessage(EapPacket.Code code, int identifier, int subtype,
                          List<Attribute> attributes, byte[] encoded) {
        this.code = code;
        this.identifier = identifier;
        this.subtype = subtype;
        this.attributes = List.copyOf(attributes);
        this.encoded = encoded;
    }

    /**
     * Build a message to send. Reserved octets are zero (RFC 4187 §8.1, §10).
     *
     * @throws IllegalArgumentException when the packet would exceed the EAP Length field
     */
    public static EapAkaMessage of(EapPacket.Code code, int identifier, int subtype,
                                   List<Attribute> attributes) {
        Objects.requireNonNull(code, "code");
        Objects.requireNonNull(attributes, "attributes");
        if (code != EapPacket.Code.REQUEST && code != EapPacket.Code.RESPONSE) {
            throw new IllegalArgumentException("an EAP-AKA message is a Request or a Response");
        }
        if (subtype < 0 || subtype > 0xFF) {
            throw new IllegalArgumentException("Subtype must fit in one octet");
        }
        byte[] body = EapAkaAttributes.serialize(attributes);
        byte[] typeData = new byte[EapAkaAttributes.EAP_AKA_HEADER_LEN + body.length];
        typeData[0] = (byte) subtype;
        // typeData[1..2]: reserved, zero.
        System.arraycopy(body, 0, typeData, EapAkaAttributes.EAP_AKA_HEADER_LEN, body.length);
        byte[] encoded = EapPacket.of(code, identifier, METHOD_AKA, typeData).encode();
        // Decode what was just encoded, so that attributes() reports exactly what is on
        // the wire (padding included) and offsets are computed one way only.
        return new EapAkaMessage(code, identifier, subtype,
                EapAkaAttributes.parseAttributes(encoded, HEADER_LEN), encoded);
    }

    /**
     * Decode an EAP-AKA message from a decoded EAP packet.
     *
     * @throws EapPacket.MalformedPacketException when the packet is not an EAP-AKA
     *         Request or Response, the EAP-AKA header is truncated, or an attribute is
     *         malformed (RFC 4187 §8.1)
     */
    public static EapAkaMessage parse(EapPacket packet) {
        Objects.requireNonNull(packet, "packet");
        if (packet.code() != EapPacket.Code.REQUEST && packet.code() != EapPacket.Code.RESPONSE) {
            throw new EapPacket.MalformedPacketException(
                    "an EAP-AKA message is a Request or a Response, not " + packet.code());
        }
        if (packet.type() != METHOD_AKA) {
            throw new EapPacket.MalformedPacketException(
                    "EAP method type " + packet.type() + " is not EAP-AKA");
        }
        // EapPacket keeps the Type-Data verbatim, so this is the packet as received,
        // cut at the EAP Length (octets beyond it are not part of the packet).
        byte[] encoded = packet.encode();
        if (encoded.length < HEADER_LEN) {
            throw new EapPacket.MalformedPacketException(
                    "truncated EAP-AKA header: packet of " + encoded.length + " octets");
        }
        int subtype = encoded[EapPacket.HEADER_LEN + 1] & 0xFF;
        return new EapAkaMessage(packet.code(), packet.identifier(), subtype,
                EapAkaAttributes.parseAttributes(encoded, HEADER_LEN), encoded);
    }

    /** Decode an EAP-AKA message from its octets. */
    public static EapAkaMessage parse(byte[] buffer) {
        return parse(EapPacket.parse(buffer, 0));
    }

    public EapPacket.Code code() {
        return code;
    }

    public int identifier() {
        return identifier;
    }

    public int subtype() {
        return subtype;
    }

    /** The attributes in wire order. */
    public List<Attribute> attributes() {
        return attributes;
    }

    /** The first attribute of the given type, or {@code null}. */
    public Attribute attribute(int type) {
        return EapAkaAttributes.first(attributes, type);
    }

    /** The whole packet: as received for a decoded message, as it is to be sent otherwise. */
    public byte[] encode() {
        return encoded.clone();
    }

    public EapPacket toPacket() {
        return EapPacket.parse(encoded, 0);
    }

    // ---- AT_MAC (RFC 4187 §10.15) ----------------------------------------------

    /**
     * The same message with its AT_MAC filled in: HMAC-SHA1-128 with {@code K_aut} over
     * the whole EAP packet — EAP header, EAP-AKA header and all attributes — with the
     * Value field of AT_MAC set to zero, followed by the message-specific data if the
     * message has any (RFC 4187 §10.15; §9 names that data per message, and it is empty
     * for the Challenge round and for notifications).
     *
     * @param kAut  the 16-octet authentication key of RFC 4187 §7
     * @param extra message-specific data, or an empty array
     * @throws IllegalStateException when the message has no AT_MAC, or more than one
     */
    public EapAkaMessage withMac(byte[] kAut, byte[] extra) {
        int valueAt = macValueOffset();
        if (valueAt < 0) {
            throw new IllegalStateException("the message carries no AT_MAC to fill in");
        }
        if (attribute(EapAkaAttributes.AT_MAC).encodedLength() != 20) {
            // RFC 4187 §10.15: Length 5. Anything else has no room for the MAC.
            throw new IllegalStateException("AT_MAC must have Length 5 to be filled in");
        }
        byte[] mac = computeMac(kAut, extra, valueAt);
        byte[] signed = encoded.clone();
        // Two reserved octets stay zero; the MAC follows them.
        System.arraycopy(mac, 0, signed, valueAt + 2, mac.length);
        EapAkaKeys.wipe(mac);
        return new EapAkaMessage(code, identifier, subtype,
                EapAkaAttributes.parseAttributes(signed, HEADER_LEN), signed);
    }

    /**
     * Verify the AT_MAC of this message as RFC 4187 §10.15 defines it, in constant time.
     * False when there is no AT_MAC, when there are two, when it is not 16 octets, or
     * when it does not match.
     *
     * @param kAut  the 16-octet authentication key of RFC 4187 §7
     * @param extra message-specific data, or an empty array
     */
    public boolean verifyMac(byte[] kAut, byte[] extra) {
        int valueAt = macValueOffset();
        if (valueAt < 0) {
            return false;
        }
        byte[] presented;
        try {
            presented = EapAkaAttributes.macOf(attribute(EapAkaAttributes.AT_MAC));
        } catch (EapPacket.MalformedPacketException e) {
            return false;
        }
        byte[] expected = computeMac(kAut, extra, valueAt);
        try {
            return EapAkaKeys.constantTimeEquals(expected, presented);
        } finally {
            EapAkaKeys.wipe(expected);
        }
    }

    /** The packet with the Value field of AT_MAC zeroed, then the extra data, under HMAC-SHA1-128. */
    private byte[] computeMac(byte[] kAut, byte[] extra, int valueAt) {
        Objects.requireNonNull(extra, "extra");
        Attribute mac = attribute(EapAkaAttributes.AT_MAC);
        int valueLength = mac.encodedLength() - EapAkaAttributes.ATTRIBUTE_HEADER_LEN;
        byte[] input = Arrays.copyOf(encoded, encoded.length + extra.length);
        Arrays.fill(input, valueAt, valueAt + valueLength, (byte) 0);
        System.arraycopy(extra, 0, input, encoded.length, extra.length);
        return EapAkaKeys.macAka(kAut, input);
    }

    /** Offset of the Value field of the only AT_MAC in the packet, or -1 if none or several. */
    private int macValueOffset() {
        int at = HEADER_LEN;
        int found = -1;
        for (Attribute attribute : attributes) {
            if (attribute.type() == EapAkaAttributes.AT_MAC) {
                if (found >= 0) {
                    return -1;
                }
                found = at + EapAkaAttributes.ATTRIBUTE_HEADER_LEN;
            }
            at += attribute.encodedLength();
        }
        return found;
    }

    /** Subtype name for diagnostics (RFC 4187 §11). */
    public static String subtypeName(int subtype) {
        return switch (subtype) {
            case SUBTYPE_CHALLENGE -> "AKA-Challenge";
            case SUBTYPE_AUTHENTICATION_REJECT -> "AKA-Authentication-Reject";
            case SUBTYPE_SYNCHRONIZATION_FAILURE -> "AKA-Synchronization-Failure";
            case SUBTYPE_IDENTITY -> "AKA-Identity";
            case SUBTYPE_NOTIFICATION -> "AKA-Notification";
            case SUBTYPE_REAUTHENTICATION -> "AKA-Reauthentication";
            case SUBTYPE_CLIENT_ERROR -> "AKA-Client-Error";
            default -> "Subtype " + subtype;
        };
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof EapAkaMessage other && Arrays.equals(encoded, other.encoded);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(encoded);
    }

    /** Attribute values are redacted: several of them are key-grade material. */
    @Override
    public String toString() {
        return "EapAkaMessage[" + code + " " + subtypeName(subtype) + ", id=" + identifier
                + ", attributes=" + attributes + "]";
    }
}
