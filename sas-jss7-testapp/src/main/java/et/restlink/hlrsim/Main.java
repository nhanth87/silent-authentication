/*
 * Simulated home HLR for the Silent Auth SAS lab (Restlink, Ethiopia).
 * Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.hlrsim;

import java.util.concurrent.CountDownLatch;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import et.restlink.hlrsim.web.ControlWebServer;

/**
 * Entry point: jSS7 server stack (simulated home HLR) + control web UI.
 *
 * <p>Defaults match the SAS sample config {@code ss7-sas.json}: the simulated
 * HLR listens on SCTP {@code 127.0.0.1:2906} expecting the SAS ASP to dial in
 * from {@code 127.0.0.1:2905}, and the control UI serves {@code :8087}.</p>
 */
public final class Main {

    private static final Logger LOG = LogManager.getLogger(Main.class);

    public static void main(String[] args) throws Exception {
        String host = "127.0.0.1";
        int listenPort = 2906;
        int peerPort = 2905;
        int httpPort = 8087;
        // Vector source and lab subscriber credentials. The environment variable lets an
        // existing launch script select the mode without changing its arguments.
        String gsmScfAllow = null;
        String vectors = System.getenv().getOrDefault("HLRSIM_VECTORS", "milenage");
        String kHex = SimState.LAB_K_HEX;
        String opcHex = SimState.LAB_OPC_HEX;
        String opHex = null;
        String amfHex = SimState.LAB_AMF_HEX;
        long sqn = 0;

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--host" -> host = requireValue(args, ++i, "--host");
                case "--listen-port" -> listenPort = Integer.parseInt(requireValue(args, ++i, "--listen-port"));
                case "--peer-port" -> peerPort = Integer.parseInt(requireValue(args, ++i, "--peer-port"));
                case "--http-port" -> httpPort = Integer.parseInt(requireValue(args, ++i, "--http-port"));
                case "--vectors" -> vectors = requireValue(args, ++i, "--vectors");
                case "--k" -> kHex = requireValue(args, ++i, "--k");
                case "--opc" -> opcHex = requireValue(args, ++i, "--opc");
                case "--op" -> opHex = requireValue(args, ++i, "--op");
                case "--amf" -> amfHex = requireValue(args, ++i, "--amf");
                case "--sqn" -> sqn = Long.parseLong(requireValue(args, ++i, "--sqn"));
                case "--gsmscf-allow" -> gsmScfAllow = requireValue(args, ++i, "--gsmscf-allow");
                case "--help", "-h" -> {
                    System.out.println("usage: hlrsim [--host 127.0.0.1] [--listen-port 2906]"
                            + " [--peer-port 2905] [--http-port 8087]"
                            + " [--vectors milenage|lab-sha256] [--k <32 hex>]"
                            + " [--opc <32 hex> | --op <32 hex>] [--amf <4 hex>] [--sqn <n>]"
                            + " [--gsmscf-allow <digits>[,<digits>…]]  (default " + HlrSimulator.LAB_GSMSCF + ")"
                            + "   (env HLRSIM_VECTORS sets the default of --vectors)");
                    return;
                }
                default -> throw new IllegalArgumentException("unknown arg: " + args[i]);
            }
        }

        java.util.HexFormat hex = java.util.HexFormat.of();
        byte[] k = hex.parseHex(kHex);
        byte[] opc = opHex != null ? SimState.opcFromOp(k, hex.parseHex(opHex)) : hex.parseHex(opcHex);
        SimState state = new SimState(SimState.VectorMode.parse(vectors), k, opc, hex.parseHex(amfHex), sqn);
        // The mode is worth a line; the key material is not, lab default or otherwise.
        LOG.info("[hlr-sim] vectors: {}", state.vectorMode());

        HlrSimulator hlr = new HlrSimulator(host, listenPort, peerPort, state);
        if (gsmScfAllow != null) {
            java.util.Set<String> allow = new java.util.TreeSet<>();
            for (String a : gsmScfAllow.split(",")) {
                String digits = a.trim().replaceFirst("^\\+", "");
                if (!digits.matches("[0-9]{3,15}")) {
                    throw new IllegalArgumentException("--gsmscf-allow takes E.164 numbers");
                }
                allow.add(digits);
            }
            hlr.setAllowedGsmScf(allow);
        }
        hlr.start();

        ControlWebServer web = new ControlWebServer(hlr);
        web.start(host, httpPort);

        CountDownLatch done = new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            web.stop();
            hlr.stop();
            done.countDown();
        }, "hlrsim-shutdown"));

        LOG.info("[hlr-sim] ready — SCTP {}:{}", host, listenPort);
        done.await();
    }

    private static String requireValue(String[] args, int index, String flag) {
        if (index >= args.length) {
            throw new IllegalArgumentException(flag + " needs a value");
        }
        return args[index];
    }
}
