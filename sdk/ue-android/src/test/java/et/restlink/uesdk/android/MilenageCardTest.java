/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * Tests: the MILENAGE test card against the 3GPP conformance data, and the
 * three outcomes of the USIM authentication function.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class MilenageCardTest {

    /**
     * 3GPP TS 35.208 V18.0.0 clause 4.3, test sets 1, 3 and 4, in the column order of
     * the document: K, RAND, SQN, AMF, OP, OPc, f1, f1*, f2, f5, f3, f4, f5*. Copied
     * from the extraction kept in sas-entitlement's reference MilenageTest. Set 1 is
     * the lab subscriber of the HLR simulator; set 3 is "another card".
     */
    static final String[][] TS_35_208 = {
        {"465b5ce8b199b49faa5f0a2ee238a6bc", "23553cbe9637a89d218ae64dae47bf35", "ff9bb4d0b607", "b9b9",
            "cdc202d5123e20f62b6d676ac72cb318", "cd63cb71954a9f4e48a5994e37a02baf", "4a9ffac354dfafb3",
            "01cfaf9ec4e871e9", "a54211d5e3ba50bf", "aa689c648370", "b40ba9a3c58b2a05bbf0d987b21bf8cb",
            "f769bcd751044604127672711c6d3441", "451e8beca43b"},
        {"fec86ba6eb707ed08905757b1bb44b8f", "9f7c8d021accf4db213ccff0c7f71a6a", "9d0277595ffc", "725c",
            "dbc59adcb6f9a0ef735477b7fadf8374", "1006020f0a478bf6b699f15c062e42b3", "9cabc3e99baf7281",
            "95814ba2b3044324", "8011c48c0c214ed2", "33484dc2136b", "5dbdbb2954e8f3cde665b046179a5098",
            "59a92d3b476a0443487055cf88b2307b", "deacdd848cc6"},
        {"9e5944aea94b81165c82fbf9f32db751", "ce83dbc54ac0274a157c17f80d017bd6", "0b604a81eca8", "9e09",
            "223014c5806694c007ca1eeef57f004f", "a64a507ae1a2a98bb88eb4210135dc87", "74a58220cba84c49",
            "ac2cc74a96871837", "f365cd683cd92e96", "f0b9c08ad02e", "e203edb3971574f5a94b0d61b816345d",
            "0c4524adeac041c4dd830d20854fc46b", "6085a86c6f63"},
    };

    static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) {
            sb.append(String.format("%02x", x & 0xff));
        }
        return sb.toString();
    }

    @Test
    void conformanceDataOfTs35208() {
        for (String[] s : TS_35_208) {
            byte[] k = hex(s[0]);
            byte[] rand = hex(s[1]);
            byte[] opc = MilenageCard.opc(k, hex(s[4]));
            assertEquals(s[5], hex(opc), "OPc");
            MilenageCard card = new MilenageCard("655010000000001", k, opc, 0);
            assertEquals(s[6], hex(card.f1(rand, hex(s[2]), hex(s[3]))), "f1");
            assertEquals(s[7], hex(card.f1star(rand, hex(s[2]), hex(s[3]))), "f1*");
            assertEquals(s[8], hex(card.f2(rand)), "f2");
            assertEquals(s[9], hex(card.f5(rand)), "f5");
            assertEquals(s[10], hex(card.f3(rand)), "f3");
            assertEquals(s[11], hex(card.f4(rand)), "f4");
            assertEquals(s[12], hex(card.f5star(rand)), "f5*");
        }
    }

    /** AUTN = (SQN xor AK) || AMF || MAC-A, TS 33.102 clause 6.3.2, built with the network's copy of K. */
    static byte[] autn(MilenageCard network, byte[] rand, long sqn, byte[] amf) {
        byte[] sqnOctets = new byte[6];
        for (int i = 5; i >= 0; i--) {
            sqnOctets[i] = (byte) sqn;
            sqn >>>= 8;
        }
        byte[] ak = network.f5(rand);
        byte[] mac = network.f1(rand, sqnOctets, amf);
        byte[] autn = new byte[16];
        for (int i = 0; i < 6; i++) {
            autn[i] = (byte) (sqnOctets[i] ^ ak[i]);
        }
        System.arraycopy(amf, 0, autn, 6, 2);
        System.arraycopy(mac, 0, autn, 8, 8);
        return autn;
    }

    @Test
    void freshStaleAndForeignChallenges() {
        byte[] k = hex(TS_35_208[0][0]);
        byte[] opc = hex(TS_35_208[0][5]);
        byte[] rand = hex(TS_35_208[0][1]);
        MilenageCard card = new MilenageCard("655010000000001", k, opc, 0);
        MilenageCard network = new MilenageCard("x", k, opc, 0);
        byte[] fresh = autn(network, rand, 32, new byte[] {(byte) 0x80, 0});

        IccAuthenticator.AkaResult ok = card.authenticate(rand, fresh);
        assertEquals(IccAuthenticator.AkaResult.Kind.SUCCESS, ok.kind());
        assertEquals(TS_35_208[0][8], hex(ok.res()));
        assertEquals(TS_35_208[0][10], hex(ok.ck()));
        assertEquals(TS_35_208[0][11], hex(ok.ik()));
        assertEquals("AkaResult[SUCCESS]", ok.toString());

        // The same SQN again is stale: AUTS = (SQNms xor f5*) || f1*(SQNms, RAND, 0000).
        IccAuthenticator.AkaResult sync = card.authenticate(rand, fresh);
        assertEquals(IccAuthenticator.AkaResult.Kind.SYNCHRONISATION_FAILURE, sync.kind());
        byte[] akStar = network.f5star(rand);
        byte[] sqnMs = new byte[6];
        for (int i = 0; i < 6; i++) {
            sqnMs[i] = (byte) (sync.auts()[i] ^ akStar[i]);
        }
        assertArrayEquals(new byte[] {0, 0, 0, 0, 0, 32}, sqnMs);
        assertArrayEquals(network.f1star(rand, sqnMs, new byte[2]),
                java.util.Arrays.copyOfRange(sync.auts(), 6, 14));

        MilenageCard stranger = new MilenageCard("x", hex(TS_35_208[1][0]), hex(TS_35_208[1][5]), 0);
        assertEquals(IccAuthenticator.AkaResult.Kind.AUTHENTICATION_REJECTED,
                stranger.authenticate(rand, autn(network, rand, 64, new byte[2])).kind());

        ok.wipe();
        assertFalse(hex(ok.ck()).equals(TS_35_208[0][10]), "wipe() clears CK");
    }
}
