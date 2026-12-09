/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap.ref;

import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Reference EAP / EAP-AKA packet codec, written from RFC 3748 section 4 and RFC 4187
 * sections 8.1, 10 and 11. It shares nothing with the product codec in
 * {@code et.restlink.sas.entitlement.eap}: the point of this package is a second,
 * independent reading of the specification.
 *
 * <pre>
 *   Code(1) Identifier(1) Length(2)                                   RFC 3748 section 4
 *   Type(1)  [ Subtype(1) Reserved(2)  attribute* ]   for Type 23     RFC 4187 section 8.1
 *   attribute = Type(1) Length(1, in units of 4 octets) Value(4*Length - 2)
 * </pre>
 */
final class RefEapPacket {

    // RFC 3748 section 4: packet codes
    static final int CODE_REQUEST = 1;
    static final int CODE_RESPONSE = 2;
    static final int CODE_SUCCESS = 3;
    static final int CODE_FAILURE = 4;

    // RFC 3748 sections 5.1, 5.2, 5.3.1; RFC 4187 section 8.1 (EAP-AKA is Type 23)
    static final int TYPE_IDENTITY = 1;
    static final int TYPE_NOTIFICATION = 2;
    static final int TYPE_NAK = 3;
    static final int TYPE_AKA = 23;

    // RFC 4187 section 11: Subtypes
    static final int SUBTYPE_CHALLENGE = 1;
    static final int SUBTYPE_AUTH_REJECT = 2;
    static final int SUBTYPE_SYNC_FAILURE = 4;
    static final int SUBTYPE_IDENTITY = 5;
    static final int SUBTYPE_NOTIFICATION = 12;
    static final int SUBTYPE_REAUTHENTICATION = 13;
    static final int SUBTYPE_CLIENT_ERROR = 14;

    // RFC 4187 section 11: attribute types (0..127 non-skippable, 128..255 skippable)
    static final int AT_RAND = 1;
    static final int AT_AUTN = 2;
    static final int AT_RES = 3;
    static final int AT_AUTS = 4;
    static final int AT_PADDING = 6;
    static final int AT_PERMANENT_ID_REQ = 10;
    static final int AT_MAC = 11;
    static final int AT_NOTIFICATION = 12;
    static final int AT_ANY_ID_REQ = 13;
    static final int AT_IDENTITY = 14;
    static final int AT_FULLAUTH_ID_REQ = 17;
    static final int AT_COUNTER = 19;
    static final int AT_COUNTER_TOO_SMALL = 20;
    static final int AT_NONCE_S = 21;
    static final int AT_CLIENT_ERROR_CODE = 22;
    static final int AT_IV = 129;
    static final int AT_ENCR_DATA = 130;
    static final int AT_NEXT_PSEUDONYM = 132;
    static final int AT_NEXT_REAUTH_ID = 133;
    static final int AT_CHECKCODE = 134;
    static final int AT_RESULT_IND = 135;

    /** RFC 4187 section 8.1: an attribute is at most 1024 octets, so Length is at most 255 anyway. */
    private static final int MAX_ATTRIBUTE_VALUE = 4 * 255 - 2;

    /**
     * One attribute. {@code value} is everything after the Type and Length octets, so its
     * length is {@code 4 * Length - 2}. {@code offset} is where the attribute starts in the
     * packet it was parsed from, or -1 for an attribute built locally.
     */
    record Attribute(int type, byte[] value, int offset) {

        Attribute {
            if (type < 0 || type > 255) {
                throw new IllegalArgumentException("attribute type out of range");
            }
            if (value == null || value.length < 2 || (value.length + 2) % 4 != 0
                    || value.length > MAX_ATTRIBUTE_VALUE) {
                throw new IllegalArgumentException("attribute value must make a multiple of 4 octets");
            }
        }

        /** RFC 4187 section 8.1: 0..127 must be understood, 128..255 may be skipped. */
        boolean skippable() {
            return type >= 128;
        }
    }

    private final int code;
    private final int identifier;
    private final int type;          // -1 for Success / Failure
    private final int subtype;       // -1 unless type is EAP-AKA
    private final byte[] typeData;   // for non-AKA types
    private final List<Attribute> attributes;

    private RefEapPacket(int code, int identifier, int type, int subtype, byte[] typeData,
            List<Attribute> attributes) {
        this.code = code;
        this.identifier = identifier;
        this.type = type;
        this.subtype = subtype;
        this.typeData = typeData;
        this.attributes = List.copyOf(attributes);
    }

    // ---- builders ------------------------------------------------------------------------

    static RefEapPacket aka(int code, int identifier, int subtype, List<Attribute> attributes) {
        return new RefEapPacket(code, identifier & 0xff, TYPE_AKA, subtype, new byte[0], attributes);
    }

    /** A Request or Response of a base EAP type (Identity, Notification, Nak). */
    static RefEapPacket plain(int code, int identifier, int type, byte[] typeData) {
        return new RefEapPacket(code, identifier & 0xff, type, -1, typeData.clone(), List.of());
    }

    /** EAP-Success or EAP-Failure: four octets, no data (RFC 3748 section 4.2). */
    static RefEapPacket result(int code, int identifier) {
        return new RefEapPacket(code, identifier & 0xff, -1, -1, new byte[0], List.of());
    }

    // ---- accessors -----------------------------------------------------------------------

    int code() {
        return code;
    }

    int identifier() {
        return identifier;
    }

    int type() {
        return type;
    }

    int subtype() {
        return subtype;
    }

    byte[] typeData() {
        return typeData.clone();
    }

    List<Attribute> attributes() {
        return attributes;
    }

    /** Every attribute of that type, in wire order. */
    List<Attribute> all(int attributeType) {
        List<Attribute> found = new ArrayList<>();
        for (Attribute a : attributes) {
            if (a.type() == attributeType) {
                found.add(a);
            }
        }
        return found;
    }

    // ---- parse ---------------------------------------------------------------------------

    /**
     * Parses one EAP packet.
     *
     * @throws RefEapFormatException not answerable when the octets are not an EAP packet
     *         (too short, Length beyond the data, unknown Code — RFC 3748 section 4 says
     *         discard); answerable when an EAP-AKA body is malformed
     */
    static RefEapPacket parse(byte[] wire) throws RefEapFormatException {
        if (wire == null || wire.length < 4) {
            throw new RefEapFormatException("shorter than an EAP header");
        }
        int code = wire[0] & 0xff;
        int identifier = wire[1] & 0xff;
        int length = ((wire[2] & 0xff) << 8) | (wire[3] & 0xff);
        if (code < CODE_REQUEST || code > CODE_FAILURE) {
            throw new RefEapFormatException("unknown EAP Code");
        }
        if (length < 4 || length > wire.length) {
            throw new RefEapFormatException("EAP Length outside the received octets");
        }
        // Octets beyond Length are link padding and are ignored (RFC 3748 section 4).
        if (code == CODE_SUCCESS || code == CODE_FAILURE) {
            return result(code, identifier);
        }
        if (length < 5) {
            throw new RefEapFormatException("Request/Response without a Type");
        }
        int type = wire[4] & 0xff;
        if (type != TYPE_AKA) {
            return plain(code, identifier, type, Arrays.copyOfRange(wire, 5, length));
        }
        if (length < 8) {
            throw new RefEapFormatException("EAP-AKA header cut short", identifier);
        }
        int subtype = wire[5] & 0xff;
        // wire[6..7] is the Reserved field of the EAP-AKA header: ignored on reception.
        List<Attribute> attributes = new ArrayList<>();
        int at = 8;
        while (at < length) {
            if (length - at < 4) {
                throw new RefEapFormatException("fragment after the last attribute", identifier);
            }
            int attributeType = wire[at] & 0xff;
            int octets = 4 * (wire[at + 1] & 0xff);
            if (octets == 0) {
                throw new RefEapFormatException("attribute Length 0", identifier);
            }
            if (octets > length - at) {
                throw new RefEapFormatException("attribute runs past the packet", identifier);
            }
            attributes.add(new Attribute(attributeType, Arrays.copyOfRange(wire, at + 2, at + octets), at));
            at += octets;
        }
        return new RefEapPacket(code, identifier, TYPE_AKA, subtype, new byte[0], attributes);
    }

    // ---- encode --------------------------------------------------------------------------

    byte[] encode() {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        if (type >= 0) {
            body.write(type);
            if (type == TYPE_AKA) {
                body.write(subtype);
                body.write(0); // Reserved, two octets, zero on sending
                body.write(0);
                for (Attribute a : attributes) {
                    body.write(a.type());
                    body.write((a.value().length + 2) / 4);
                    body.writeBytes(a.value());
                }
            } else {
                body.writeBytes(typeData);
            }
        }
        byte[] data = body.toByteArray();
        int length = 4 + data.length;
        byte[] wire = new byte[length];
        wire[0] = (byte) code;
        wire[1] = (byte) identifier;
        wire[2] = (byte) (length >>> 8);
        wire[3] = (byte) length;
        System.arraycopy(data, 0, wire, 4, data.length);
        return wire;
    }

    /**
     * Encodes with AT_MAC filled in. The packet must already contain exactly one AT_MAC
     * (its 16 MAC octets are overwritten).
     */
    byte[] encodeWithMac(byte[] kAut) {
        byte[] wire = encode();
        int valueAt = macValueOffset(wire);
        if (valueAt < 0) {
            throw new IllegalStateException("packet has no single AT_MAC to fill in");
        }
        Arrays.fill(wire, valueAt, valueAt + 16, (byte) 0);
        byte[] mac = hmacSha1_128(kAut, wire);
        System.arraycopy(mac, 0, wire, valueAt, 16);
        return wire;
    }

    /**
     * RFC 4187 section 10.15: HMAC-SHA1-128 over the whole EAP packet as received, with the
     * 16 MAC octets taken as zero. A packet without exactly one well-formed AT_MAC is not
     * valid. Works on the received octets, never on a re-encoding.
     */
    static boolean macValid(byte[] kAut, byte[] wire) {
        int valueAt = macValueOffset(wire);
        if (valueAt < 0) {
            return false;
        }
        int length = ((wire[2] & 0xff) << 8) | (wire[3] & 0xff);
        byte[] zeroed = Arrays.copyOf(wire, length);
        byte[] received = Arrays.copyOfRange(wire, valueAt, valueAt + 16);
        Arrays.fill(zeroed, valueAt, valueAt + 16, (byte) 0);
        return MessageDigest.isEqual(hmacSha1_128(kAut, zeroed), received);
    }

    /** Offset of the 16 MAC octets of the only AT_MAC, or -1. */
    private static int macValueOffset(byte[] wire) {
        RefEapPacket parsed;
        try {
            parsed = parse(wire);
        } catch (RefEapFormatException e) {
            return -1;
        }
        List<Attribute> macs = parsed.all(AT_MAC);
        if (macs.size() != 1 || macs.get(0).value().length != 18) {
            return -1;
        }
        return macs.get(0).offset() + 4; // Type, Length, two Reserved octets
    }

    /** HMAC-SHA1 truncated to its first 16 octets (RFC 4187 section 10.15). */
    private static byte[] hmacSha1_128(byte[] key, byte[] data) {
        try {
            Mac hmac = Mac.getInstance("HmacSHA1");
            hmac.init(new SecretKeySpec(key, "HmacSHA1"));
            return Arrays.copyOf(hmac.doFinal(data), 16);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA1 unavailable", e);
        }
    }

    // ---- attribute builders ----------------------------------------------------------------

    /** Two reserved octets only: AT_PERMANENT_ID_REQ, AT_ANY_ID_REQ, AT_FULLAUTH_ID_REQ (10.2 to 10.4). */
    static Attribute reservedOnly(int attributeType) {
        return new Attribute(attributeType, new byte[2], -1);
    }

    /** Two reserved octets then 16 octets: AT_RAND, AT_AUTN, AT_MAC (10.6, 10.7, 10.15). */
    static Attribute reservedPlus16(int attributeType, byte[] sixteen) {
        if (sixteen == null || sixteen.length != 16) {
            throw new IllegalArgumentException("16 octets expected");
        }
        byte[] value = new byte[18];
        System.arraycopy(sixteen, 0, value, 2, 16);
        return new Attribute(attributeType, value, -1);
    }

    /** AT_IDENTITY (10.5): actual length in octets, the identity, zero padding. */
    static Attribute identity(byte[] identity) {
        return lengthPrefixed(AT_IDENTITY, identity.length, identity);
    }

    /** AT_RES (10.8): RES length in <em>bits</em>, RES, zero padding. */
    static Attribute res(byte[] res) {
        return lengthPrefixed(AT_RES, res.length * 8, res);
    }

    private static Attribute lengthPrefixed(int attributeType, int lengthField, byte[] data) {
        int total = 4 + data.length;
        int padded = (total + 3) / 4 * 4;
        byte[] value = new byte[padded - 2];
        value[0] = (byte) (lengthField >>> 8);
        value[1] = (byte) lengthField;
        System.arraycopy(data, 0, value, 2, data.length);
        return new Attribute(attributeType, value, -1);
    }

    /** AT_AUTS (10.9): the 14 octets of AUTS directly after Type and Length. */
    static Attribute auts(byte[] auts) {
        if (auts == null || auts.length != 14) {
            throw new IllegalArgumentException("AUTS is 14 octets");
        }
        return new Attribute(AT_AUTS, auts.clone(), -1);
    }

    /** AT_NOTIFICATION, AT_CLIENT_ERROR_CODE (10.19, 10.20): one 16-bit code. */
    static Attribute code16(int attributeType, int code) {
        return new Attribute(attributeType, new byte[] {(byte) (code >>> 8), (byte) code}, -1);
    }

    /** AT_CHECKCODE (10.13): two reserved octets, then nothing or a 20-octet checkcode. */
    static Attribute checkcode(byte[] checkcodeOrEmpty) {
        byte[] value = new byte[2 + checkcodeOrEmpty.length];
        System.arraycopy(checkcodeOrEmpty, 0, value, 2, checkcodeOrEmpty.length);
        return new Attribute(AT_CHECKCODE, value, -1);
    }

    // ---- attribute readers (strict: a wrong size is malformed) ---------------------------------

    /** The 16 octets of AT_RAND, AT_AUTN or AT_MAC; the two reserved octets are ignored. */
    static byte[] sixteenOf(Attribute a) throws RefEapFormatException {
        if (a.value().length != 18) {
            throw new RefEapFormatException("attribute " + a.type() + " must have Length 5", 0);
        }
        return Arrays.copyOfRange(a.value(), 2, 18);
    }

    static byte[] identityOf(Attribute a) throws RefEapFormatException {
        int actual = ((a.value()[0] & 0xff) << 8) | (a.value()[1] & 0xff);
        if (actual > a.value().length - 2) {
            throw new RefEapFormatException("AT_IDENTITY actual length exceeds the attribute", 0);
        }
        return Arrays.copyOfRange(a.value(), 2, 2 + actual);
    }

    /** RES of AT_RES. Its length field counts bits and must describe whole octets that are present. */
    static byte[] resOf(Attribute a) throws RefEapFormatException {
        int bits = ((a.value()[0] & 0xff) << 8) | (a.value()[1] & 0xff);
        if (bits == 0 || bits % 8 != 0 || bits / 8 > a.value().length - 2) {
            throw new RefEapFormatException("AT_RES length field unusable", 0);
        }
        return Arrays.copyOfRange(a.value(), 2, 2 + bits / 8);
    }

    static byte[] autsOf(Attribute a) throws RefEapFormatException {
        if (a.value().length != 14) {
            throw new RefEapFormatException("AT_AUTS must have Length 4", 0);
        }
        return a.value().clone();
    }

    static int code16Of(Attribute a) throws RefEapFormatException {
        if (a.value().length != 2) {
            throw new RefEapFormatException("attribute " + a.type() + " must have Length 1", 0);
        }
        return ((a.value()[0] & 0xff) << 8) | (a.value()[1] & 0xff);
    }

    /** The checkcode of AT_CHECKCODE: empty or 20 octets. */
    static byte[] checkcodeOf(Attribute a) throws RefEapFormatException {
        int n = a.value().length - 2;
        if (n != 0 && n != 20) {
            throw new RefEapFormatException("AT_CHECKCODE carries 0 or 20 octets", 0);
        }
        return Arrays.copyOfRange(a.value(), 2, 2 + n);
    }
}
