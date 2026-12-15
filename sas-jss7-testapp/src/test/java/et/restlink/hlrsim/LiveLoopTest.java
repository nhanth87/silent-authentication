/*
 * Simulated home HLR for the Silent Auth SAS lab (Restlink, Ethiopia).
 * Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.hlrsim;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Timeout;

/**
 * Live loop over real loopback SCTP: client stack (replica of the SAS MAP
 * verifier dialogs) against the simulated home HLR server stack, both in one
 * JVM but two independent jSS7 stacks talking M3UA/SCCP/TCAP/MAP.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@Timeout(60)
class LiveLoopTest {

    private static final String HOST = "127.0.0.1";
    private static final String IMSI = "636012000000001";
    private static final java.util.HexFormat HEX = java.util.HexFormat.of();

    private static HlrSimulator sim;
    private static LiveMapClient client;

    @BeforeAll
    void startStacks() throws Exception {
        int hlrPort = freePort();
        int clientPort = freePort();

        sim = new HlrSimulator(HOST, hlrPort, clientPort);
        sim.start();

        client = new LiveMapClient(HOST, clientPort, hlrPort);
        client.start();

        // Wait for both SCTP associations to reach ESTABLISHED (max ~15 s).
        long deadline = System.currentTimeMillis() + 15_000;
        while (!(sim.associationConnected() && client.associationConnected())) {
            assertTrue(System.currentTimeMillis() < deadline,
                    () -> "SCTP association not established in time (server=" + sim.associationConnected()
                            + " client=" + client.associationConnected() + ")");
            Thread.sleep(100);
        }
    }

    @AfterAll
    void stopStacks() throws Exception {
        if (client != null) {
            client.stop();
        }
        if (sim != null) {
            sim.stop();
        }
        cleanPersistedState();
    }

    private static int freePort() throws Exception {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    /** jSS7 layers persist XML state into CWD; tests keep the tree clean. */
    private static void cleanPersistedState() throws Exception {
        try (var files = Files.list(Path.of(""))) {
            files.filter(p -> {
                        String name = p.getFileName().toString();
                        return name.startsWith("hlr-sim-") || name.startsWith("sas-live-");
                    })
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (Exception ignore) {
                            // best effort
                        }
                    });
        }
    }

    @Test
    @Order(1)
    void psiToTheHlrIsLeftUnansweredAsTheStandardSays() throws Exception {
        // TS 29.002 clause 8.11.2.1: PSI requests information from the VLR/SGSN/MME; the HLR
        // sends it and does not answer it. A verifier that sent PSI to the HLR passed here before.
        sim.state().setAttached(true);
        var future = client.runPsi(SimState.DEFAULT_IMSI);
        assertThrows(TimeoutException.class, () -> future.get(1_500, TimeUnit.MILLISECONDS),
                "the HLR must not answer PSI");
        boolean dropped = sim.log().snapshot().stream()
                .anyMatch(e -> "provideSubscriberInfo".equals(e.operation()) && "DROPPED".equals(e.result()));
        assertTrue(dropped, "the sim logs the PSI it left unanswered");
    }

    @Test
    @Order(2)
    void saiAnswersOneMilenageQuintupletWithARealAutnWithinBudget() throws Exception {
        sim.state().reset();
        long start = System.currentTimeMillis();
        var response = client.runSai(SimState.DEFAULT_IMSI).get(2_000, TimeUnit.MILLISECONDS);
        long elapsed = System.currentTimeMillis() - start;

        var quintuplets = response.getAuthenticationSetList().getQuintupletList();
        assertTrue(quintuplets != null, "expected UMTS quintuplets (EAP-AKA needs CK and IK)");
        assertEquals(1, quintuplets.getAuthenticationQuintuplets().size(), "exactly one vector requested");
        var q = quintuplets.getAuthenticationQuintuplets().get(0);

        // Check the vector the way a USIM does (3GPP TS 33.102 clause 6.3.3), with the lab K/OPc.
        Milenage m = new Milenage(HEX.parseHex(SimState.LAB_K_HEX), HEX.parseHex(SimState.LAB_OPC_HEX));
        byte[] rand = q.getRand();
        assertEquals(16, rand.length, "RAND must be 16 octets");
        assertEquals(HEX.formatHex(m.f2(rand)), HEX.formatHex(q.getXres()), "XRES = f2(RAND)");
        assertEquals(HEX.formatHex(m.f3(rand)), HEX.formatHex(q.getCk()), "CK = f3(RAND)");
        assertEquals(HEX.formatHex(m.f4(rand)), HEX.formatHex(q.getIk()), "IK = f4(RAND)");
        assertEquals((1L << 5) | 1, sqnOf(m, rand, q.getAutn()), "AUTN: MAC verifies, first SQN of the subscriber");
        assertTrue(elapsed <= 2_000, "SAI took " + elapsed + " ms (budget 2000 ms)");
    }

    @Test
    @Order(6)
    void saiWithReSynchronisationInfoResetsTheSequenceNumber() throws Exception {
        sim.state().reset();
        Milenage m = new Milenage(HEX.parseHex(SimState.LAB_K_HEX), HEX.parseHex(SimState.LAB_OPC_HEX));
        var first = client.runSai(SimState.DEFAULT_IMSI).get(2_000, TimeUnit.MILLISECONDS)
                .getAuthenticationSetList().getQuintupletList().getAuthenticationQuintuplets().get(0);

        // The card is far ahead: it refuses the challenge and answers AUTS (TS 33.102 clause 6.3.3).
        long cardSqn = (4000L << 5) | 9;
        byte[] sqnMs = HEX.parseHex(String.format("%012x", cardSqn));
        byte[] akStar = m.f5star(first.getRand());
        byte[] auts = new byte[14];
        for (int i = 0; i < 6; i++) {
            auts[i] = (byte) (sqnMs[i] ^ akStar[i]);
        }
        System.arraycopy(m.f1star(first.getRand(), sqnMs, new byte[2]), 0, auts, 6, 8);

        // One vector per answer: two quintuplets do not fit the unsegmented SCCP UDT this lab uses.
        var after = client.runSai(SimState.DEFAULT_IMSI, 1, first.getRand(), auts).get(2_000, TimeUnit.MILLISECONDS)
                .getAuthenticationSetList().getQuintupletList().getAuthenticationQuintuplets();
        assertEquals(1, after.size());
        assertEquals((4001L << 5) | 10, sqnOf(m, after.get(0).getRand(), after.get(0).getAutn()));
        assertTrue(sim.log().snapshot().stream().anyMatch(e -> e.toString().contains("resync=RESET")),
                "the outcome of the re-synchronisation is in the message log");

        // A forged AUTS that claims a card ahead of the HLR (so it must be verified, clause 6.3.5
        // step 4) gets an error component, never vectors, and moves nothing.
        byte[] ahead = HEX.parseHex(String.format("%012x", (9000L << 5) | 1));
        byte[] forged = new byte[14];
        for (int i = 0; i < 6; i++) {
            forged[i] = (byte) (ahead[i] ^ akStar[i]);
        }
        System.arraycopy(m.f1star(first.getRand(), ahead, new byte[2]), 0, forged, 6, 8);
        forged[13] ^= 1;
        long before = sim.state().sqn(SimState.DEFAULT_IMSI);
        var refused = client.runSai(SimState.DEFAULT_IMSI, 1, first.getRand(), forged);
        assertThrows(Exception.class, () -> refused.get(2_000, TimeUnit.MILLISECONDS),
                "a refused re-synchronisation must not return vectors");
        assertEquals(before, sim.state().sqn(SimState.DEFAULT_IMSI));
    }

    /** SQN recovered from AUTN after checking its MAC; -1 when the MAC is wrong. */
    private static long sqnOf(Milenage m, byte[] rand, byte[] autn) {
        byte[] ak = m.f5(rand);
        byte[] sqn = new byte[6];
        for (int i = 0; i < 6; i++) {
            sqn[i] = (byte) (autn[i] ^ ak[i]);
        }
        byte[] xmac = m.f1(rand, sqn, java.util.Arrays.copyOfRange(autn, 6, 8));
        if (!java.util.Arrays.equals(xmac, java.util.Arrays.copyOfRange(autn, 8, 16))) {
            return -1;
        }
        return Long.parseLong(HEX.formatHex(sqn), 16);
    }

    @Test
    @Order(3)
    void atiFromTheAllowListedGsmScfIsAnsweredWithStateAndImei() throws Exception {
        // TS 29.002 clause 8.11.1: the gsmSCF asks the HLR; clause 8.11.1.3: the HLR screens
        // the gsmSCF-Address. The lab allow-list holds HlrSimulator.LAB_GSMSCF.
        sim.state().setAttached(true);
        var answer = client.runAti(SimState.DEFAULT_MSISDN, HlrSimulator.LAB_GSMSCF)
                .answered().get(2_000, TimeUnit.MILLISECONDS);
        assertTrue(answer.answered(), () -> "ATI failed: " + answer.errorText());
        assertTrue(answer.reachable(), "assumedIdle while attached");
        assertEquals(SimState.DEFAULT_IMEI, answer.imei(), "the IMEI the VLR holds");

        sim.state().setImei(SimState.DEFAULT_MSISDN, "354000000000017");
        var swapped = client.runAti(SimState.DEFAULT_MSISDN, HlrSimulator.LAB_GSMSCF)
                .answered().get(2_000, TimeUnit.MILLISECONDS);
        assertEquals("354000000000017", swapped.imei(), "a device swap shows as a new IMEI");
    }

    @Test
    @Order(3)
    void atiFromAnUnlistedGsmScfGetsAtiNotAllowed() throws Exception {
        var answer = client.runAti(SimState.DEFAULT_MSISDN, LiveMapClient.DEFAULT_LOCAL_GT)
                .answered().get(2_000, TimeUnit.MILLISECONDS);
        assertFalse(answer.answered(), "an unlisted gsmSCF is refused");
        assertTrue(answer.errorText() != null && answer.errorText().startsWith("error:"),
                () -> "expected the ATI-NotAllowed error component, got " + answer.errorText());
        boolean refused = sim.log().snapshot().stream()
                .anyMatch(e -> "anyTimeInterrogation".equals(e.operation()) && "ERROR atiNotAllowed".equals(e.result()));
        assertTrue(refused, "the sim logs the refusal");
    }

    @Test
    @Order(4)
    void detachedAtiAnswersNotReachableAndNoImei() throws Exception {
        sim.state().setAttached(false);
        try {
            var answer = client.runAti(SimState.DEFAULT_MSISDN, HlrSimulator.LAB_GSMSCF)
                    .answered().get(2_000, TimeUnit.MILLISECONDS);
            assertTrue(answer.answered(), "the HLR answers ATI for a detached subscriber");
            assertFalse(answer.reachable(), "netDetNotReachable is not reachable");
            assertNull(answer.imei(), "no IMEI without a serving VLR");
        } finally {
            sim.state().setAttached(true);
        }
    }

    @Test
    @Order(5)
    void zeroVectorSaiReturnsErrorAndClientFailsClosed() throws Exception {
        sim.state().setVectors(0);
        try {
            var future = client.runSai(SimState.DEFAULT_IMSI);
            assertThrows(Exception.class,
                    () -> future.get(2_000, TimeUnit.MILLISECONDS),
                    "vectors=0 must yield an error component, never an empty set");
        } finally {
            sim.state().setVectors(1);
        }
    }
}
