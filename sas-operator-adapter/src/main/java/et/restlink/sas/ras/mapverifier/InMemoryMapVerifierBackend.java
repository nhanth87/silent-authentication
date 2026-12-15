/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.mapverifier;

import et.restlink.sas.model.LabLocation;
import et.restlink.sas.model.AccessTech;
import et.restlink.sas.model.FallbackReason;
import et.restlink.sas.model.VerificationEvidence;

import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Pilot MAP verifier: a seeded subscriber table standing in for one any-time
 * interrogation of the own HLR (reachable + location, and an IMEI when one is seeded)
 * plus a lab SIM-change age. Nothing here is signalled; no interconnect is ever asked.
 *
 * <p>Access-tech dispatch (fail-closed):</p>
 * <ul>
 *   <li>GS_2G3G → MAP ATI to the own HLR (this backend, lab stand-in).</li>
 *   <li>LTE / NR → Diameter S6a verifier RA (not this backend).</li>
 *   <li>WIFI   → SWx/EAP-AKA TS.43 (P1 — returns {@link FallbackReason#WIFI_NOT_READY}).</li>
 * </ul>
 */
public final class InMemoryMapVerifierBackend implements MapVerifierBackend {

    /** SIM-swap cooldown: IMSI change younger than this ⇒ suspect. */
    public static final long SWAP_COOLDOWN_MS = 24 * 60 * 60 * 1000L;

    private record Subscriber(String imsi, boolean attached, long lastImsiChangeEpochMs,
                              String vlrRegion) {
    }

    private final Map<String, Subscriber> subscribers = new ConcurrentHashMap<>();
    private final Map<String, String> imeis = new ConcurrentHashMap<>();
    private final Map<String, et.restlink.sas.model.CellIdentity> cells = new ConcurrentHashMap<>();
    private final Map<String, Map<ForwardingType, Boolean>> forwardings = new ConcurrentHashMap<>();
    private volatile IdentityObserver imeiObserver;
    private final long simulatedLatencyMs;
    private final String expectedRegion;

    public InMemoryMapVerifierBackend() {
        this(0L, "AA");
    }

    public InMemoryMapVerifierBackend(long simulatedLatencyMs, String expectedRegion) {
        this.simulatedLatencyMs = simulatedLatencyMs;
        this.expectedRegion = expectedRegion;
    }

    public void seed(String msisdn, String imsi, boolean attached,
                     long lastImsiChangeEpochMs, String vlrRegion) {
        subscribers.put(msisdn, new Subscriber(imsi, attached, lastImsiChangeEpochMs, vlrRegion));
    }

    /** Lab IMEI of a seeded subscriber (14-16 digits), reported by {@link #interrogate}. */
    public void seedImei(String msisdn, String imei) {
        imeis.put(msisdn, imei);
    }

    /** Lab serving cell of a seeded subscriber, reported by {@link #interrogate} as the CGI of an ATI. */
    public void seedCell(String msisdn, et.restlink.sas.model.CellIdentity cell) {
        cells.put(msisdn, cell);
    }

    /** Lab forwarding state of a seeded subscriber: the services the "HLR" reports. */
    public void seedForwarding(String msisdn, Map<ForwardingType, Boolean> reported) {
        forwardings.put(msisdn, Map.copyOf(reported));
    }

    /** Same contract as the live backend: the TAC+SNR of every IMEI an answer carries. */
    public void setImeiObserver(IdentityObserver observer) {
        this.imeiObserver = observer;
    }

    /**
     * Lab stand-in for one ATI: an unknown number is the HLR's unknownSubscriber; a seeded
     * IMEI is handed to the observer exactly as the live backend does.
     */
    @Override
    public CompletableFuture<AtiResult> interrogate(String msisdn) {
        Subscriber s = subscribers.get(msisdn);
        if (s == null) {
            return CompletableFuture.completedFuture(AtiResult.refused(MapUserError.UNKNOWN_SUBSCRIBER));
        }
        String tacSnr = ImeiDigits.tacSnr(imeis.get(msisdn)).orElse(null);
        IdentityObserver observer = imeiObserver;
        if (tacSnr != null && observer != null) {
            observer.observed(msisdn, tacSnr);
        }
        boolean located = expectedRegion.equalsIgnoreCase(s.vlrRegion());
        return CompletableFuture.completedFuture(AtiResult.answered(s.attached(), true,
                LabLocation.of(located), tacSnr != null, cells.get(msisdn)));
    }

    /** Lab stand-in for the ATSI questions: the seeded services, or none reported. */
    @Override
    public CompletableFuture<ForwardingResult> forwarding(String msisdn) {
        if (!subscribers.containsKey(msisdn)) {
            return CompletableFuture.completedFuture(ForwardingResult.refused(MapUserError.UNKNOWN_SUBSCRIBER));
        }
        return CompletableFuture.completedFuture(
                ForwardingResult.answered(forwardings.getOrDefault(msisdn, Map.of())));
    }

    /**
     * Read-only binding age for the CAMARA SimSwap surface — the MAP
     * {@code lastUpdateLocation} / SAI freshness the verifier scores as
     * {@code notSimSwapped}. Empty when the subscriber is unknown (callers fail
     * closed, never "not swapped"). No ATI, no interconnect query.
     */
    public java.util.Optional<Long> lastImsiChangeEpochMs(String msisdn) {
        Subscriber s = subscribers.get(msisdn);
        return s == null ? java.util.Optional.empty()
                : java.util.Optional.of(s.lastImsiChangeEpochMs());
    }

    @Override
    public CompletableFuture<VerificationEvidence> verify(String msisdn,
                                                          String imsi,
                                                          AccessTech accessTech,
                                                          long nowMs) {
        return CompletableFuture.supplyAsync(() -> {
            if (simulatedLatencyMs > 0L) {
                try {
                    Thread.sleep(simulatedLatencyMs);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }
            }
            if (!NO_INTERCONNECT_ATI) {
                return VerificationEvidence.fail(FallbackReason.VERIFY_ERROR, "MAP");
            }
            if (accessTech != AccessTech.GS_2G3G) {
                FallbackReason why = switch (accessTech) {
                    case WIFI -> FallbackReason.WIFI_NOT_READY;
                    default -> FallbackReason.VERIFY_ERROR;
                };
                return VerificationEvidence.fail(why, "MAP");
            }

            Subscriber s = subscribers.get(msisdn);
            if (s == null) {
                // ATI on an unknown subscriber returns an error component (fail closed).
                return VerificationEvidence.fail(FallbackReason.VERIFY_ERROR, "MAP-ATI");
            }
            if (imsi != null && !imsi.equals(s.imsi())) {
                // Resolved IMSI ≠ the lab HLR's IMSI ⇒ SIM-swap suspect (lab SIM records).
                return VerificationEvidence.fail(FallbackReason.SIM_SWAP_SUSPECT, "MAP-LAB-SIM");
            }

            boolean reachable = s.attached();
            boolean notSimSwapped = (nowMs - s.lastImsiChangeEpochMs()) >= SWAP_COOLDOWN_MS;
            boolean locationPlausible = expectedRegion.equalsIgnoreCase(s.vlrRegion());

            // Stands in for ATI (71) to the own HLR plus the lab SIM records — never PSI (70)
            // to the HLR, never SAI (56) on the verify path.
            return VerificationEvidence.ok(reachable, notSimSwapped, locationPlausible,
                    "MAP-ATI").withLocation(LabLocation.of(locationPlausible));
        });
    }
}