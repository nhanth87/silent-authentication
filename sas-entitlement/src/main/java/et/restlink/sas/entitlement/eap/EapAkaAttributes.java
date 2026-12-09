/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * EAP-AKA attribute codec (RFC 4187 §8.1, §10, §11). Pure, no I/O, no crypto.
 *
 * <p>The generic attribute of RFC 4187 §8.1:</p>
 * <pre>
 *  0                   1                   2                   3
 *  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |Attribute Type |    Length     | Value...
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * </pre>
 *
 * <p><strong>Length</strong> is the size of the whole attribute — Type and Length
 * octets included — counted in units of 4 octets. The Value is therefore
 * {@code 4 * Length - 2} octets and never shorter than two (RFC 4187 §8.1). What those
 * octets mean differs per attribute type (two reserved octets, a bit length, an actual
 * length, a code …): §10 has one layout per type, and this class has one encoder and
 * one decoder per layout. {@link Attribute#value()} is always the raw Value field.</p>
 *
 * <p><strong>Skippable and non-skippable.</strong> Types 0–127 are non-skippable: one
 * that the receiver does not recognise is an error. Types 128–255 are skippable: one
 * that the receiver does not recognise is ignored and the rest of the message is still
 * processed (RFC 4187 §8.1). {@link #isSkippable} and {@link #isEapAka} give the two
 * facts; the decision belongs to the message handler ({@link EapAkaServer}).</p>
 *
 * <p>Attributes sit behind the EAP-AKA header (Subtype and two reserved octets, RFC 4187
 * §8.1), which {@link EapAkaMessage} models.</p>
 */
public final class EapAkaAttributes {

    // ---- Attribute types: RFC 4187 §11 (registry shared with EAP-SIM) ----
    public static final int AT_RAND = 1;
    public static final int AT_AUTN = 2;
    public static final int AT_RES = 3;
    public static final int AT_AUTS = 4;
    public static final int AT_PADDING = 6;
    /** EAP-SIM only; listed in RFC 4187 §11 because the registry is shared. */
    public static final int AT_NONCE_MT = 7;
    public static final int AT_PERMANENT_ID_REQ = 10;
    public static final int AT_MAC = 11;
    public static final int AT_NOTIFICATION = 12;
    public static final int AT_ANY_ID_REQ = 13;
    public static final int AT_IDENTITY = 14;
    /** EAP-SIM only; listed in RFC 4187 §11 because the registry is shared. */
    public static final int AT_VERSION_LIST = 15;
    /** EAP-SIM only; listed in RFC 4187 §11 because the registry is shared. */
    public static final int AT_SELECTED_VERSION = 16;
    public static final int AT_FULLAUTH_ID_REQ = 17;
    public static final int AT_COUNTER = 19;
    public static final int AT_COUNTER_TOO_SMALL = 20;
    public static final int AT_NONCE_S = 21;
    public static final int AT_CLIENT_ERROR_CODE = 22;
    public static final int AT_IV = 129;
    public static final int AT_ENCR_DATA = 130;
    public static final int AT_NEXT_PSEUDONYM = 132;
    public static final int AT_NEXT_REAUTH_ID = 133;
    public static final int AT_CHECKCODE = 134;
    public static final int AT_RESULT_IND = 135;

    // ---- EAP-AKA' additions: RFC 5448 §6.2. Not EAP-AKA attributes. ----
    public static final int AT_KDF_INPUT = 23;
    public static final int AT_KDF = 24;
    public static final int AT_BIDDING = 136;

    // ---- AT_NOTIFICATION codes: RFC 4187 §10.19 / §11 ----
    /** General failure after authentication. Implies failure. */
    public static final int NOTIFICATION_GENERAL_FAILURE_AFTER_AUTH = 0;
    /** General failure, used before authentication. Implies failure. */
    public static final int NOTIFICATION_GENERAL_FAILURE = 16384;
    /** User has been temporarily denied access. Implies failure, after authentication. */
    public static final int NOTIFICATION_TEMPORARILY_DENIED = 1026;
    /** User has not subscribed to the requested service. Implies failure, after authentication. */
    public static final int NOTIFICATION_NOT_SUBSCRIBED = 1031;
    /** Success; only with result indications (RFC 4187 §6.2), which this server never offers. */
    public static final int NOTIFICATION_SUCCESS = 32768;

    /** RFC 4187 §10.20: the one client error code the RFC defines, "unable to process packet". */
    public static final int CLIENT_ERROR_UNABLE_TO_PROCESS = 0;

    /** Subtype octet plus two reserved octets in front of the attributes (RFC 4187 §8.1). */
    public static final int EAP_AKA_HEADER_LEN = 3;

    /** Type + Length octets in front of every attribute Value (RFC 4187 §8.1). */
    public static final int ATTRIBUTE_HEADER_LEN = 2;

    /** Length is one octet counting 4-octet units, so an attribute is at most 255 units. */
    public static final int MAX_ATTRIBUTE_LEN = 255 * 4;

    /** RAND, AUTN and the MAC are 16 octets each (RFC 4187 §10.6, §10.7, §10.15). */
    private static final int SIXTEEN = 16;

    /** AUTS is 112 bits (RFC 4187 §10.9). */
    public static final int AUTS_LEN = 14;

    /** RES is 32 to 128 bits (RFC 4187 §10.8). */
    public static final int RES_MIN_BITS = 32;
    public static final int RES_MAX_BITS = 128;

    /** The checkcode is absent or a SHA-1 value (RFC 4187 §10.13). */
    private static final int CHECKCODE_LEN = 20;

    private EapAkaAttributes() {
    }

    /**
     * One attribute: its type and its raw Value field ({@code 4 * Length - 2} octets,
     * reserved octets and padding included). The Value is copied on the way in and out.
     */
    public record Attribute(int type, byte[] value) {

        public Attribute {
            if (type < 0 || type > 0xFF) {
                throw new IllegalArgumentException("attribute type must fit in one octet");
            }
            Objects.requireNonNull(value, "value");
            value = value.clone();
        }

        @Override
        public byte[] value() {
            return value.clone();
        }

        /**
         * Encoded size in octets: Type, Length and the Value. For a Value that does not
         * end on a 4-octet boundary this is the next boundary — a size
         * {@link EapAkaAttributes#serialize} refuses to produce.
         */
        public int encodedLength() {
            return (ATTRIBUTE_HEADER_LEN + value.length + 3) / 4 * 4;
        }

        /** True when Type, Length and Value fill whole 4-octet units (RFC 4187 §8.1). */
        public boolean wellFramed() {
            return (ATTRIBUTE_HEADER_LEN + value.length) % 4 == 0;
        }

        /** Values are sensitive in several attribute types; never print them. */
        @Override
        public String toString() {
            return "Attribute[" + name(type) + ", value=<" + value.length + " octets>]";
        }

        // A record with an array component gets identity equality for that component,
        // which would make a parse/serialize round-trip compare unequal. Override it.
        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            return o instanceof Attribute other
                    && type == other.type
                    && Arrays.equals(value, other.value);
        }

        @Override
        public int hashCode() {
            return 31 * type + Arrays.hashCode(value);
        }
    }

    // ---- framing ---------------------------------------------------------------

    /**
     * Decode the attributes of an EAP-AKA Type-Data — what {@link EapPacket#data()}
     * returns for method type 23: the EAP-AKA header (Subtype, two reserved octets)
     * followed by the attributes (RFC 4187 §8.1). The header is skipped here;
     * {@link EapAkaMessage} is the decoder that also keeps the Subtype.
     *
     * @throws EapPacket.MalformedPacketException when the header or an attribute is
     *         truncated, or an attribute has Length 0 or runs past the end
     */
    public static List<Attribute> parse(byte[] typeData) {
        Objects.requireNonNull(typeData, "typeData");
        if (typeData.length < EAP_AKA_HEADER_LEN) {
            throw new EapPacket.MalformedPacketException(
                    "truncated EAP-AKA header: " + typeData.length + " octets of Type-Data");
        }
        return parseAttributes(typeData, EAP_AKA_HEADER_LEN);
    }

    /**
     * Decode a bare attribute sequence starting at {@code offset} and running to the end
     * of the buffer (RFC 4187 §8.1).
     *
     * @throws EapPacket.MalformedPacketException on a truncated attribute header, on
     *         Length 0 (the Value is at least two octets, so the smallest Length is 1),
     *         or on a Length that runs past the end of the buffer
     */
    public static List<Attribute> parseAttributes(byte[] buffer, int offset) {
        Objects.requireNonNull(buffer, "buffer");
        if (offset < 0 || offset > buffer.length) {
            throw new EapPacket.MalformedPacketException("offset outside the buffer");
        }
        List<Attribute> out = new ArrayList<>();
        int at = offset;
        while (at < buffer.length) {
            int remaining = buffer.length - at;
            if (remaining < ATTRIBUTE_HEADER_LEN) {
                throw new EapPacket.MalformedPacketException(
                        "truncated attribute header at offset " + at);
            }
            int type = buffer[at] & 0xFF;
            int units = buffer[at + 1] & 0xFF;
            if (units == 0) {
                throw new EapPacket.MalformedPacketException(
                        "attribute type " + type + " has Length 0");
            }
            int size = 4 * units;
            if (size > remaining) {
                throw new EapPacket.MalformedPacketException(
                        "attribute type " + type + " has Length " + units + " (" + size
                                + " octets) but only " + remaining + " octets remain");
            }
            out.add(new Attribute(type,
                    Arrays.copyOfRange(buffer, at + ATTRIBUTE_HEADER_LEN, at + size)));
            at += size;
        }
        return List.copyOf(out);
    }

    /**
     * Encode a bare attribute sequence (no EAP-AKA header). Length is written in 4-octet
     * units, Type and Length included (RFC 4187 §8.1).
     *
     * <p>Nothing is padded here. The length of an attribute is a multiple of 4 octets
     * (§8.1), and where padding goes is part of each attribute's own layout — after the
     * identity of AT_IDENTITY (§10.5), after the RES of AT_RES (§10.8) — next to a length
     * field that says how much of the Value is content. An attribute therefore has to be
     * built with its own factory ({@link #rand}, {@link #res}, {@link #identity} …); a
     * bare payload that does not fill whole units is a programming error and is refused,
     * because zero octets appended to it would be read back as content.</p>
     *
     * @throws IllegalArgumentException when an attribute exceeds 255 units, or its Type,
     *                                  Length and Value do not fill whole 4-octet units
     */
    public static byte[] serialize(List<Attribute> attributes) {
        Objects.requireNonNull(attributes, "attributes");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (Attribute attribute : attributes) {
            byte[] value = attribute.value();
            if (!attribute.wellFramed()) {
                throw new IllegalArgumentException("attribute type " + attribute.type()
                        + " does not fill whole 4-octet units (RFC 4187 §8.1): value of "
                        + value.length + " octets");
            }
            int size = ATTRIBUTE_HEADER_LEN + value.length;
            if (size > MAX_ATTRIBUTE_LEN) {
                throw new IllegalArgumentException(
                        "attribute type " + attribute.type() + " exceeds " + MAX_ATTRIBUTE_LEN + " octets");
            }
            out.write(attribute.type());
            out.write(size / 4);
            out.write(value, 0, value.length);
        }
        return out.toByteArray();
    }

    // ---- classification --------------------------------------------------------

    /** RFC 4187 §8.1: types 128–255 are skippable, 0–127 are not. */
    public static boolean isSkippable(int type) {
        return type >= 128;
    }

    /**
     * True for the attribute types RFC 4187 defines for EAP-AKA (the table of §10.1).
     * The EAP-SIM-only types of the shared registry and the EAP-AKA' additions of
     * RFC 5448 are not EAP-AKA attributes.
     */
    public static boolean isEapAka(int type) {
        return switch (type) {
            case AT_RAND, AT_AUTN, AT_RES, AT_AUTS, AT_PADDING, AT_PERMANENT_ID_REQ, AT_MAC,
                 AT_NOTIFICATION, AT_ANY_ID_REQ, AT_IDENTITY, AT_FULLAUTH_ID_REQ, AT_COUNTER,
                 AT_COUNTER_TOO_SMALL, AT_NONCE_S, AT_CLIENT_ERROR_CODE, AT_IV, AT_ENCR_DATA,
                 AT_NEXT_PSEUDONYM, AT_NEXT_REAUTH_ID, AT_CHECKCODE, AT_RESULT_IND -> true;
            default -> false;
        };
    }

    /** Attribute name for diagnostics; the number when RFC 4187 §11 has no name for it. */
    public static String name(int type) {
        return switch (type) {
            case AT_RAND -> "AT_RAND";
            case AT_AUTN -> "AT_AUTN";
            case AT_RES -> "AT_RES";
            case AT_AUTS -> "AT_AUTS";
            case AT_PADDING -> "AT_PADDING";
            case AT_NONCE_MT -> "AT_NONCE_MT";
            case AT_PERMANENT_ID_REQ -> "AT_PERMANENT_ID_REQ";
            case AT_MAC -> "AT_MAC";
            case AT_NOTIFICATION -> "AT_NOTIFICATION";
            case AT_ANY_ID_REQ -> "AT_ANY_ID_REQ";
            case AT_IDENTITY -> "AT_IDENTITY";
            case AT_VERSION_LIST -> "AT_VERSION_LIST";
            case AT_SELECTED_VERSION -> "AT_SELECTED_VERSION";
            case AT_FULLAUTH_ID_REQ -> "AT_FULLAUTH_ID_REQ";
            case AT_COUNTER -> "AT_COUNTER";
            case AT_COUNTER_TOO_SMALL -> "AT_COUNTER_TOO_SMALL";
            case AT_NONCE_S -> "AT_NONCE_S";
            case AT_CLIENT_ERROR_CODE -> "AT_CLIENT_ERROR_CODE";
            case AT_KDF_INPUT -> "AT_KDF_INPUT";
            case AT_KDF -> "AT_KDF";
            case AT_IV -> "AT_IV";
            case AT_ENCR_DATA -> "AT_ENCR_DATA";
            case AT_NEXT_PSEUDONYM -> "AT_NEXT_PSEUDONYM";
            case AT_NEXT_REAUTH_ID -> "AT_NEXT_REAUTH_ID";
            case AT_CHECKCODE -> "AT_CHECKCODE";
            case AT_RESULT_IND -> "AT_RESULT_IND";
            case AT_BIDDING -> "AT_BIDDING";
            default -> "type " + type;
        };
    }

    /**
     * The first attribute type that occurs more than once, or {@code -1}. No EAP-AKA
     * message carries an attribute twice (the quantities of RFC 4187 §10.1 are 0 or 1),
     * and a duplicate is an error for the receiver (§6.3.1, §6.3.2).
     */
    public static int firstDuplicate(List<Attribute> attributes) {
        boolean[] seen = new boolean[256];
        for (Attribute attribute : attributes) {
            if (seen[attribute.type()]) {
                return attribute.type();
            }
            seen[attribute.type()] = true;
        }
        return -1;
    }

    /** First attribute of the given type, or {@code null}. */
    public static Attribute first(List<Attribute> attributes, int type) {
        for (Attribute attribute : attributes) {
            if (attribute.type() == type) {
                return attribute;
            }
        }
        return null;
    }

    /** Raw Value field of the first attribute of the given type, or {@code null}. */
    public static byte[] firstValue(List<Attribute> attributes, int type) {
        Attribute attribute = first(attributes, type);
        return attribute == null ? null : attribute.value();
    }

    // ---- encoders, one per layout of RFC 4187 §10 -------------------------------

    /** AT_RAND (RFC 4187 §10.6): Length 5, two reserved octets, the 16-octet RAND. */
    public static Attribute rand(byte[] rand) {
        return reservedThenSixteen(AT_RAND, rand, "RAND");
    }

    /** AT_AUTN (RFC 4187 §10.7): Length 5, two reserved octets, the 16-octet AUTN. */
    public static Attribute autn(byte[] autn) {
        return reservedThenSixteen(AT_AUTN, autn, "AUTN");
    }

    /** AT_MAC (RFC 4187 §10.15): Length 5, two reserved octets, the 16-octet MAC. */
    public static Attribute mac(byte[] mac) {
        return reservedThenSixteen(AT_MAC, mac, "MAC");
    }

    /**
     * AT_RES (RFC 4187 §10.8): a 2-octet RES length in bits, then the RES, padded with
     * zeros to the attribute boundary. RES is 32 to 128 bits; this encoder takes whole
     * octets.
     */
    public static Attribute res(byte[] res) {
        Objects.requireNonNull(res, "res");
        int bits = res.length * 8;
        if (bits < RES_MIN_BITS || bits > RES_MAX_BITS) {
            throw new IllegalArgumentException("RES must be 4 to 16 octets");
        }
        return lengthPrefixed(AT_RES, bits, res);
    }

    /** AT_AUTS (RFC 4187 §10.9): Length 4, the 14-octet AUTS, no reserved octets. */
    public static Attribute auts(byte[] auts) {
        Objects.requireNonNull(auts, "auts");
        if (auts.length != AUTS_LEN) {
            throw new IllegalArgumentException("AUTS must be " + AUTS_LEN + " octets");
        }
        return new Attribute(AT_AUTS, auts);
    }

    /**
     * AT_IDENTITY (RFC 4187 §10.5): a 2-octet actual identity length in octets, then the
     * identity, padded with zeros to the attribute boundary.
     */
    public static Attribute identity(byte[] identity) {
        Objects.requireNonNull(identity, "identity");
        if (identity.length == 0 || identity.length > MAX_ATTRIBUTE_LEN - 4) {
            throw new IllegalArgumentException("identity length out of range");
        }
        return lengthPrefixed(AT_IDENTITY, identity.length, identity);
    }

    /** AT_NOTIFICATION (RFC 4187 §10.19): Length 1, the 2-octet notification code. */
    public static Attribute notification(int code) {
        return twoOctets(AT_NOTIFICATION, code);
    }

    /** AT_CLIENT_ERROR_CODE (RFC 4187 §10.20): Length 1, the 2-octet client error code. */
    public static Attribute clientErrorCode(int code) {
        return twoOctets(AT_CLIENT_ERROR_CODE, code);
    }

    /**
     * AT_CHECKCODE (RFC 4187 §10.13): two reserved octets, then no checkcode (no
     * AKA-Identity round took place) or a 20-octet one.
     */
    public static Attribute checkcode(byte[] checkcode) {
        Objects.requireNonNull(checkcode, "checkcode");
        if (checkcode.length != 0 && checkcode.length != CHECKCODE_LEN) {
            throw new IllegalArgumentException("checkcode must be absent or 20 octets");
        }
        byte[] value = new byte[2 + checkcode.length];
        System.arraycopy(checkcode, 0, value, 2, checkcode.length);
        return new Attribute(AT_CHECKCODE, value);
    }

    /** AT_RESULT_IND (RFC 4187 §10.14): Length 1, two reserved octets. */
    public static Attribute resultInd() {
        return new Attribute(AT_RESULT_IND, new byte[2]);
    }

    // ---- decoders, one per layout of RFC 4187 §10 -------------------------------

    /** The 16-octet RAND of an AT_RAND; the reserved octets are ignored (RFC 4187 §10.6). */
    public static byte[] randOf(Attribute attribute) {
        return sixteenAfterReserved(attribute, AT_RAND);
    }

    /** The 16-octet AUTN of an AT_AUTN; the reserved octets are ignored (RFC 4187 §10.7). */
    public static byte[] autnOf(Attribute attribute) {
        return sixteenAfterReserved(attribute, AT_AUTN);
    }

    /** The 16-octet MAC of an AT_MAC; the reserved octets are ignored (RFC 4187 §10.15). */
    public static byte[] macOf(Attribute attribute) {
        return sixteenAfterReserved(attribute, AT_MAC);
    }

    /**
     * The RES length in bits declared by an AT_RES (RFC 4187 §10.8).
     *
     * @throws EapPacket.MalformedPacketException when the length is outside 32–128 bits
     *         or larger than the octets the attribute carries
     */
    public static int resBitsOf(Attribute attribute) {
        require(attribute, AT_RES);
        byte[] value = attribute.value;
        int bits = unsigned16(value, 0);
        if (bits < RES_MIN_BITS || bits > RES_MAX_BITS) {
            throw new EapPacket.MalformedPacketException(
                    "AT_RES declares " + bits + " bits; RES is 32 to 128 bits");
        }
        if ((bits + 7) / 8 > value.length - 2) {
            throw new EapPacket.MalformedPacketException(
                    "AT_RES declares " + bits + " bits but carries " + (value.length - 2) + " octets");
        }
        return bits;
    }

    /**
     * The RES of an AT_RES: the octets that hold the declared number of bits, without
     * the padding (RFC 4187 §10.8). Compare {@link #resBitsOf} as well — two RES values
     * of different bit lengths are different values.
     */
    public static byte[] resOf(Attribute attribute) {
        int bits = resBitsOf(attribute);
        return Arrays.copyOfRange(attribute.value, 2, 2 + (bits + 7) / 8);
    }

    /** The 14-octet AUTS of an AT_AUTS (RFC 4187 §10.9: Length 4, no reserved octets). */
    public static byte[] autsOf(Attribute attribute) {
        require(attribute, AT_AUTS);
        if (attribute.value.length != AUTS_LEN) {
            throw new EapPacket.MalformedPacketException(
                    "AT_AUTS must have Length 4 (14 octets of AUTS), got "
                            + attribute.value.length + " value octets");
        }
        return attribute.value();
    }

    /** The identity of an AT_IDENTITY, without the padding (RFC 4187 §10.5). */
    public static byte[] identityOf(Attribute attribute) {
        require(attribute, AT_IDENTITY);
        byte[] value = attribute.value;
        int actual = unsigned16(value, 0);
        if (actual == 0 || actual > value.length - 2) {
            throw new EapPacket.MalformedPacketException(
                    "AT_IDENTITY declares " + actual + " octets but carries " + (value.length - 2));
        }
        return Arrays.copyOfRange(value, 2, 2 + actual);
    }

    /** The notification code of an AT_NOTIFICATION (RFC 4187 §10.19). */
    public static int notificationCodeOf(Attribute attribute) {
        return codeOf(attribute, AT_NOTIFICATION);
    }

    /** The client error code of an AT_CLIENT_ERROR_CODE (RFC 4187 §10.20). */
    public static int clientErrorCodeOf(Attribute attribute) {
        return codeOf(attribute, AT_CLIENT_ERROR_CODE);
    }

    /**
     * The checkcode of an AT_CHECKCODE: empty when the attribute says that no
     * AKA-Identity round took place, 20 octets otherwise (RFC 4187 §10.13).
     */
    public static byte[] checkcodeOf(Attribute attribute) {
        require(attribute, AT_CHECKCODE);
        int length = attribute.value.length - 2;
        if (length != 0 && length != CHECKCODE_LEN) {
            throw new EapPacket.MalformedPacketException(
                    "AT_CHECKCODE carries " + length + " octets; a checkcode is absent or 20 octets");
        }
        return Arrays.copyOfRange(attribute.value, 2, attribute.value.length);
    }

    /**
     * True when the notification code implies failure: the S bit, the most significant
     * of the 16, is clear (RFC 4187 §6.1).
     */
    public static boolean notificationImpliesFailure(int code) {
        return (code & 0x8000) == 0;
    }

    /**
     * True when the P bit, the second most significant, is set: the code is one for the
     * phase before authentication (RFC 4187 §6.1). The reserved codes of §10.19 agree:
     * 16384 ("General failure", used before authentication) has the bit set, and 0, 1026,
     * 1031 and 32768 (all used after authentication) have it clear. A notification with
     * the bit clear carries AT_MAC, one with the bit set does not (RFC 4187 §9.10).
     * One sentence of §11 describes the bit the other way round; §6.1, §9.10 and the code
     * values are followed here.
     */
    public static boolean notificationIsBeforeAuthentication(int code) {
        return (code & 0x4000) != 0;
    }

    // ---- helpers ---------------------------------------------------------------

    private static Attribute reservedThenSixteen(int type, byte[] sixteen, String what) {
        Objects.requireNonNull(sixteen, what);
        if (sixteen.length != SIXTEEN) {
            throw new IllegalArgumentException(what + " must be 16 octets");
        }
        byte[] value = new byte[2 + SIXTEEN];
        System.arraycopy(sixteen, 0, value, 2, SIXTEEN);
        return new Attribute(type, value);
    }

    private static Attribute lengthPrefixed(int type, int declared, byte[] content) {
        int padded = (ATTRIBUTE_HEADER_LEN + 2 + content.length + 3) / 4 * 4;
        byte[] value = new byte[padded - ATTRIBUTE_HEADER_LEN];
        value[0] = (byte) (declared >>> 8);
        value[1] = (byte) declared;
        System.arraycopy(content, 0, value, 2, content.length);
        return new Attribute(type, value);
    }

    private static Attribute twoOctets(int type, int code) {
        if (code < 0 || code > 0xFFFF) {
            throw new IllegalArgumentException("code must fit in two octets");
        }
        return new Attribute(type, new byte[] {(byte) (code >>> 8), (byte) code});
    }

    private static byte[] sixteenAfterReserved(Attribute attribute, int type) {
        require(attribute, type);
        if (attribute.value.length != 2 + SIXTEEN) {
            throw new EapPacket.MalformedPacketException(
                    name(type) + " must have Length 5, got " + attribute.value.length + " value octets");
        }
        return Arrays.copyOfRange(attribute.value, 2, 2 + SIXTEEN);
    }

    private static int codeOf(Attribute attribute, int type) {
        require(attribute, type);
        if (attribute.value.length != 2) {
            throw new EapPacket.MalformedPacketException(
                    name(type) + " must have Length 1, got " + attribute.value.length + " value octets");
        }
        return unsigned16(attribute.value, 0);
    }

    private static void require(Attribute attribute, int type) {
        Objects.requireNonNull(attribute, "attribute");
        if (attribute.type() != type) {
            throw new IllegalArgumentException(
                    "expected " + name(type) + ", got " + name(attribute.type()));
        }
        if (attribute.value.length < 2) {
            // Cannot come out of parseAttributes(); guards a hand-built Attribute.
            throw new EapPacket.MalformedPacketException(
                    name(type) + " has a value shorter than two octets");
        }
    }

    private static int unsigned16(byte[] buffer, int at) {
        return ((buffer[at] & 0xFF) << 8) | (buffer[at + 1] & 0xFF);
    }
}
