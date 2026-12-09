/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * CAMARA Number Verification v2 device side. Java 8 / Android minSdk 24.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Strict JSON reader (RFC 8259) for the two documents of the SIM-based path:
 * the Aggregator's credential answer and the OS credential response. Both are
 * nested, so the flat reader in {@link QrSessionClient} cannot read them, and
 * this artifact has neither {@code org.json} nor a JSON library on its classpath.
 *
 * <p>It reads; it does not repair. Anything a second parser could read
 * differently is refused instead of resolved, because the next reader of the
 * same text is the OS or the Aggregator:</p>
 * <ul>
 *   <li>a member name used twice in one object;</li>
 *   <li>text after the value, a trailing comma, a leading zero, a raw control
 *       character in a string, an unknown escape;</li>
 *   <li>more than {@link #MAX_CHARS} characters or {@link #MAX_DEPTH} levels —
 *       the input comes from the network and must not exhaust the heap or the
 *       stack of the app's thread.</li>
 * </ul>
 *
 * <p>Values come back as {@code Map<String, Object>} (insertion-ordered),
 * {@code List<Object>}, {@code String}, {@code Boolean}, {@link Num} and
 * {@link #NULL}. A {@link Malformed} message names the broken rule and never
 * quotes the input: both documents carry tokens.</p>
 */
final class JsonTree {

    /** Largest document read. An authorization JWT with its x5c chain is a few KiB. */
    static final int MAX_CHARS = 256 * 1024;
    /** Deepest nesting read. The documents of this SDK need five levels. */
    static final int MAX_DEPTH = 32;

    /** JSON {@code null}: present, but no value. Distinct from an absent member. */
    static final Object NULL = new Object() {
        @Override
        public String toString() {
            return "null";
        }
    };

    /** The text is not the one JSON value the SDK asked for. */
    static final class Malformed extends Exception {
        Malformed(String rule) {
            super(rule);
        }
    }

    /** A JSON number, kept as written: the SDK compares none and re-encodes none. */
    static final class Num {
        final String text;

        Num(String text) {
            this.text = text;
        }

        @Override
        public String toString() {
            return text;
        }
    }

    private final String s;
    private int i;

    private JsonTree(String s) {
        this.s = s;
    }

    /** Reads {@code text} as exactly one JSON object. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> object(String text) throws Malformed {
        Object root = parse(text);
        if (!(root instanceof Map)) {
            throw new Malformed("the JSON value is not an object");
        }
        return (Map<String, Object>) root;
    }

    /** Reads {@code text} as exactly one JSON value. */
    static Object parse(String text) throws Malformed {
        if (text == null) {
            throw new Malformed("no JSON text");
        }
        if (text.length() > MAX_CHARS) {
            throw new Malformed("the JSON text is too large");
        }
        JsonTree reader = new JsonTree(text);
        reader.blanks();
        Object value = reader.value(0);
        reader.blanks();
        if (reader.i != text.length()) {
            throw new Malformed("text after the JSON value");
        }
        return value;
    }

    // ------------------------------------------------------------- typed access

    /** The member as an object, or null when absent or of another type. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> objectAt(Map<String, Object> owner, String name) {
        Object value = owner == null ? null : owner.get(name);
        return value instanceof Map ? (Map<String, Object>) value : null;
    }

    /** The member as an array, or null when absent or of another type. */
    @SuppressWarnings("unchecked")
    static List<Object> arrayAt(Map<String, Object> owner, String name) {
        Object value = owner == null ? null : owner.get(name);
        return value instanceof List ? (List<Object>) value : null;
    }

    /** The member as a string, or null when absent or of another type. */
    static String stringAt(Map<String, Object> owner, String name) {
        Object value = owner == null ? null : owner.get(name);
        return value instanceof String ? (String) value : null;
    }

    // ------------------------------------------------------------------ grammar

    private Object value(int depth) throws Malformed {
        if (depth > MAX_DEPTH) {
            throw new Malformed("the JSON text is nested too deep");
        }
        if (i >= s.length()) {
            throw new Malformed("the JSON text is cut off");
        }
        switch (s.charAt(i)) {
            case '{':
                return members(depth);
            case '[':
                return elements(depth);
            case '"':
                return string();
            case 't':
                literal("true");
                return Boolean.TRUE;
            case 'f':
                literal("false");
                return Boolean.FALSE;
            case 'n':
                literal("null");
                return NULL;
            default:
                return number();
        }
    }

    private Map<String, Object> members(int depth) throws Malformed {
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        i++;                                        // {
        blanks();
        if (peek() == '}') {
            i++;
            return out;
        }
        while (true) {
            if (peek() != '"') {
                throw new Malformed("a JSON member name must be a string");
            }
            String name = string();
            blanks();
            if (peek() != ':') {
                throw new Malformed("a JSON member has no value");
            }
            i++;
            blanks();
            Object value = value(depth + 1);
            if (out.containsKey(name)) {
                throw new Malformed("a JSON member name is repeated");
            }
            out.put(name, value);
            blanks();
            char next = peek();
            if (next == '}') {
                i++;
                return out;
            }
            if (next != ',') {
                throw new Malformed("the JSON object is not closed");
            }
            i++;
            blanks();
        }
    }

    private List<Object> elements(int depth) throws Malformed {
        List<Object> out = new ArrayList<Object>();
        i++;                                        // [
        blanks();
        if (peek() == ']') {
            i++;
            return out;
        }
        while (true) {
            out.add(value(depth + 1));
            blanks();
            char next = peek();
            if (next == ']') {
                i++;
                return out;
            }
            if (next != ',') {
                throw new Malformed("the JSON array is not closed");
            }
            i++;
            blanks();
        }
    }

    private String string() throws Malformed {
        StringBuilder sb = new StringBuilder();
        i++;                                        // opening quote
        while (i < s.length()) {
            char c = s.charAt(i++);
            if (c == '"') {
                return sb.toString();
            }
            if (c < 0x20) {
                throw new Malformed("a control character inside a JSON string");
            }
            if (c != '\\') {
                sb.append(c);
                continue;
            }
            if (i >= s.length()) {
                break;
            }
            char escape = s.charAt(i++);
            switch (escape) {
                case '"':
                case '\\':
                case '/':
                    sb.append(escape);
                    break;
                case 'b':
                    sb.append('\b');
                    break;
                case 'f':
                    sb.append('\f');
                    break;
                case 'n':
                    sb.append('\n');
                    break;
                case 'r':
                    sb.append('\r');
                    break;
                case 't':
                    sb.append('\t');
                    break;
                case 'u':
                    sb.append(unicode());
                    break;
                default:
                    throw new Malformed("an unknown escape inside a JSON string");
            }
        }
        throw new Malformed("a JSON string is not closed");
    }

    private char unicode() throws Malformed {
        if (i + 4 > s.length()) {
            throw new Malformed("a JSON string is not closed");
        }
        int code = 0;
        for (int k = 0; k < 4; k++) {
            int digit = Character.digit(s.charAt(i++), 16);
            if (digit < 0) {
                throw new Malformed("a \\u escape is not four hex digits");
            }
            code = (code << 4) | digit;
        }
        return (char) code;
    }

    /** RFC 8259 section 6: [-] int [frac] [exp], no leading zero, no bare sign. */
    private Num number() throws Malformed {
        int start = i;
        if (peek() == '-') {
            i++;
        }
        if (peek() == '0') {
            i++;
        } else if (digits() == 0) {
            throw new Malformed("not a JSON value");
        }
        if (peek() == '.') {
            i++;
            if (digits() == 0) {
                throw new Malformed("a JSON number has no fraction digits");
            }
        }
        if (peek() == 'e' || peek() == 'E') {
            i++;
            if (peek() == '+' || peek() == '-') {
                i++;
            }
            if (digits() == 0) {
                throw new Malformed("a JSON number has no exponent digits");
            }
        }
        return new Num(s.substring(start, i));
    }

    private int digits() {
        int from = i;
        while (i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9') {
            i++;
        }
        return i - from;
    }

    private void literal(String word) throws Malformed {
        if (!s.startsWith(word, i)) {
            throw new Malformed("not a JSON value");
        }
        i += word.length();
    }

    /** The four JSON whitespace characters, nothing else. */
    private void blanks() {
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
                return;
            }
            i++;
        }
    }

    /** The current character, or NUL at the end (NUL is never valid JSON here). */
    private char peek() {
        return i < s.length() ? s.charAt(i) : '\0';
    }
}
