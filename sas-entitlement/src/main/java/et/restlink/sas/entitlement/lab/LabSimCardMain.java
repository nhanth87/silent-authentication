/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.lab;

import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;

/**
 * CLI wrapper around {@link LabSimAkaCard}: the "SIM" half of the lab demo, with no
 * HTTP in it.
 *
 * <pre>
 *   java -cp ... et.restlink.sas.entitlement.lab.LabSimCardMain &lt;imsi&gt; &lt;challenge-b64&gt; [eap-identity]
 * </pre>
 *
 * <p>stdout is exactly one line — the base64 EAP-Response the peer sends — so a shell
 * driver can paste it straight into {@code POST /ts43/respond}. Normally that is an
 * {@code EAP-Response/AKA-Challenge}; when the card does not accept the challenge it is
 * the Authentication-Reject, Synchronization-Failure or Client-Error a peer sends
 * instead (RFC 4187 §9.5, §9.6, §9.9), and one line on stderr names which. The demo
 * script ({@code scripts/ts43-lab-demo.sh}) owns the transport and this class owns the
 * cryptography; the split is not cosmetic. Gate H24 forbids raw HTTP clients in the
 * runtime modules, and a device-side card has no business making one either.</p>
 *
 * <p><strong>Credentials.</strong> Without anything else the card is the lab subscriber
 * of the two simulators (3GPP TS 35.208 test set 1, sequence number 0). The environment
 * can provision another card: {@code LABSIM_K} and {@code LABSIM_OPC} (32 hex digits
 * each) and {@code LABSIM_SQN} (decimal SQNms, the highest sequence number the card has
 * accepted). Each run is a new card: it has no memory of earlier challenges beyond
 * {@code LABSIM_SQN}. The key material is never printed.</p>
 *
 * <p>Exit status: 0 when an EAP-Response was printed, 1 when the input is not an
 * EAP-Request/AKA-Challenge or the credentials are unusable, 2 on a usage error.</p>
 */
public final class LabSimCardMain {

    static final String ENV_K = "LABSIM_K";
    static final String ENV_OPC = "LABSIM_OPC";
    static final String ENV_SQN = "LABSIM_SQN";

    private LabSimCardMain() {
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            System.err.println("usage: LabSimCardMain <imsi> <challenge-b64> [eap-identity]");
            System.exit(2);
            return;
        }
        String imsi = args[0].trim();
        String challenge = args[1].trim();
        // RFC 4187 §7: the identity in the master key is the string the peer presented.
        // Without the third argument it is the bare IMSI, which is what the peer of the
        // lab scripts presents to /ts43.
        String eapIdentity = args.length > 2 ? args[2].trim() : imsi;
        try {
            LabSimAkaCard card = card(imsi, eapIdentity, System.getenv());
            String response = card.respond(challenge);
            if (card.lastAnswer() != LabSimAkaCard.Answer.CHALLENGE_RESPONSE) {
                System.err.println("card did not accept the challenge: answering " + card.lastAnswer());
            }
            // One line, no decoration: the driver reads stdout verbatim.
            System.out.println(response);
        } catch (RuntimeException e) {
            System.err.println("card refused to answer: " + e.getMessage());
            System.exit(1);
        }
    }

    /** The card the environment describes; the lab subscriber when it says nothing. */
    static LabSimAkaCard card(String imsi, String eapIdentity, Map<String, String> env) {
        byte[] k = key(env, ENV_K, LabSimAkaCard.DEFAULT_K_HEX);
        byte[] opc = key(env, ENV_OPC, LabSimAkaCard.DEFAULT_OPC_HEX);
        long sqn;
        try {
            sqn = Long.parseLong(value(env, ENV_SQN, "0"));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(ENV_SQN + " is not a decimal sequence number");
        }
        return new LabSimAkaCard(imsi, eapIdentity, k, opc, sqn);
    }

    /** A 16-octet key from the environment. The value never enters an error message. */
    private static byte[] key(Map<String, String> env, String name, String fallback) {
        try {
            byte[] key = HexFormat.of().parseHex(value(env, name, fallback));
            if (key.length == 16) {
                return key;
            }
        } catch (IllegalArgumentException e) {
            // reported below, without the value
        }
        throw new IllegalArgumentException(name + " is not 32 hexadecimal digits");
    }

    private static String value(Map<String, String> env, String name, String fallback) {
        String value = env.get(name);
        return value == null || value.isBlank() ? fallback : value.trim();
    }

    /** Exposed so a shell driver (or a test) can decode a challenge without a card. */
    public static byte[] decode(String base64) {
        return Base64.getDecoder().decode(base64.trim());
    }
}
