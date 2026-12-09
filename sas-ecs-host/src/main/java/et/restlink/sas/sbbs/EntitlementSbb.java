/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.sbbs;

import et.restlink.sas.id.PhoneNumberNormalizer;
import com.microjainslee.api.ActivityContextInterface;
import com.microjainslee.api.RaCommandPort;
import com.microjainslee.api.Sbb;
import com.microjainslee.api.SleeEvent;
import com.microjainslee.api.SleeEventHandler;
import com.microjainslee.api.annotations.InjectRa;

import et.restlink.sas.coordinator.EntitlementCoordinator;
import et.restlink.sas.coordinator.EntitlementSessions;
import et.restlink.sas.entitlement.EntitlementConfig;
import et.restlink.sas.entitlement.EntitlementTokenService;
import et.restlink.sas.entitlement.eap.EapAkaServer;
import et.restlink.sas.entitlement.eap.EapPacket;
import et.restlink.sas.entitlement.ts43.Ts43Answer;
import et.restlink.sas.entitlement.ts43.Ts43Exchange;
import et.restlink.sas.events.Ts43RequestEvent;
import et.restlink.sas.fsm.SasTimeouts;
import et.restlink.sas.model.Ts43Result;
import et.restlink.sas.ras.authvector.AuthVector;
import et.restlink.sas.ras.authvector.command.AbortAuthVectorCommand;
import et.restlink.sas.ras.authvector.command.FetchVectorCommand;
import et.restlink.sas.ras.authvector.command.ResyncVectorCommand;
import et.restlink.sas.ras.binding.SubscriberBinding;
import et.restlink.sas.ras.binding.command.AbortBindingCommand;
import et.restlink.sas.ras.binding.command.LookupBindingCommand;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * The TS.43 entitlement SBB — D6/Shape S, the one surface allowed to terminate
 * EAP-AKA. Everything it does happens inside the micro-jainslee container: the REST
 * layer submits an event and awaits (H24).
 *
 * <pre>
 * CHALLENGE hop:  VECTORING ──vector──► CHALLENGE_SENT
 * RESPOND  hop:    CHALLENGE_SENT ──AT_MAC ok, AT_RES ok, binding ok──► COMPLETE
 *                       │                    │
 *                       │                    └─► resync (AT_AUTS) ──fresh vector──► CHALLENGE_SENT
 *                       └─► REFUSED (any missing evidence, timeout, mismatch)
 * </pre>
 *
 * <p><strong>Ordering is normative.</strong> {@code AT_MAC} is verified before
 * {@code AT_RES} (RFC 4187 §10.15) and the number is confirmed against the network
 * only after the SIM has proved possession. A peer that cannot produce a valid MAC
 * never causes a signalling dialog at all.</p>
 *
 * <p><strong>Fail-closed.</strong> A refused vector, a timeout, a bad MAC, a bad RES,
 * an unconfirmed number — every one of them ends in {@link Ts43Result.Outcome#FAILURE}.
 * The only way to get a token out of this SBB is to have a network-sourced vector
 * <em>and</em> a matching response <em>and</em> a number the network agrees with.</p>
 *
 * <p><strong>Privacy (H8).</strong> The IMSI is used to fetch the vector and is
 * carried into the token; it never appears in the {@link Ts43Result}. The MSISDN in
 * the token is the one the network confirmed, not the one the caller asked for.</p>
 *
 * <p><strong>Zeroization.</strong> Every path that leaves this SBB with a live key
 * wipes it: verified, refused, timed out, or released.</p>
 */
public final class EntitlementSbb implements Sbb, SleeEventHandler {

    private static final Logger LOG = LogManager.getLogger(EntitlementSbb.class);

    /** Vector fetch budget. One MAP/SS7 dialog, aborted on expiry — no leak. */
    private static final long VECTOR_BUDGET_MS = SasTimeouts.MAP_MS + 100L;

    /** Number-binding budget. Same reasoning: one dialog, bounded. */
    private static final long BINDING_BUDGET_MS = SasTimeouts.MAP_MS + 100L;

    /**
     * Identifier of the first Challenge of an activity. Every later request of the same
     * exchange takes {@link EapAkaServer#nextIdentifier()} (RFC 3748 §4.1: a new request
     * changes the Identifier).
     */
    private static final int FIRST_IDENTIFIER = 1;

    private final EntitlementCoordinator coordinator;
    private final EntitlementSessions sessions;
    private final EntitlementTokenService tokens;
    private final EntitlementConfig config;

    /** The GSMA TS.43 wire; null when this SBB was built for the former shape only. */
    private final EntitlementWire wire;

    @InjectRa(name = "auth-vector-ra")
    private volatile RaCommandPort authVectorRa;

    @InjectRa(name = "subscriber-binding-ra")
    private volatile RaCommandPort bindingRa;

    public EntitlementSbb(EntitlementCoordinator coordinator, EntitlementSessions sessions,
                          EntitlementTokenService tokens, EntitlementConfig config) {
        this(coordinator, sessions, tokens, config, null);
    }

    /**
     * @param wireDeps what the TS.43 wire needs on top of the former shape; null leaves
     *                 that wire unserved (every {@link Ts43Exchange} is answered 500)
     */
    public EntitlementSbb(EntitlementCoordinator coordinator, EntitlementSessions sessions,
                          EntitlementTokenService tokens, EntitlementConfig config,
                          EntitlementWire.Deps wireDeps) {
        this.coordinator = coordinator;
        this.sessions = sessions;
        this.tokens = tokens;
        this.config = config;
        this.wire = wireDeps == null ? null : new EntitlementWire(sessions, tokens, config, wireDeps,
                new EntitlementWire.Network() {
                    @Override
                    public EntitlementWire.VectorFetch fetchVector(String ref, String imsi,
                                                                   byte[] rand, byte[] auts) {
                        return fetch(ref, imsi, rand, auts);
                    }

                    @Override
                    public String numberOf(String ref, String imsi) {
                        // No claim: the device sends no number, the source discovers it.
                        return lookupNumber(ref, imsi, null);
                    }
                });
    }

    @Override
    public void onEvent(SleeEvent event, ActivityContextInterface aci) throws Exception {
        if (event instanceof Ts43Exchange exchange) {
            // The TS.43 wire: one exchange per HTTP request, answered whatever happens —
            // an exception out of here would leave the caller waiting for its budget.
            Ts43Answer answer = wire == null
                    ? Ts43Answer.refused(500, Ts43Answer.Session.UNTOUCHED, "the TS.43 wire is not configured")
                    : wire.handle(exchange);
            coordinator.completeWire(exchange.id(), answer);
            LOG.info("[ts43] exchange={} kind={} status={}", exchange.id(), exchange.kind(), answer.status());
            return;
        }
        if (!(event instanceof Ts43RequestEvent evt)) {
            return;
        }
        Ts43Result result = drive(evt);
        coordinator.complete(evt.reqId(), evt.phase(), result);
        LOG.info("[ts43] hop={} reqId={} outcome={}", evt.phase(), evt.reqId(), result.outcome());
    }

    private Ts43Result drive(Ts43RequestEvent evt) {
        return evt.phase() == Ts43RequestEvent.Phase.CHALLENGE
                ? challenge(evt)
                : respond(evt);
    }

    // ---- hop 1: Challenge --------------------------------------------------

    private Ts43Result challenge(Ts43RequestEvent evt) {
        if (isBlank(evt.imsi())) {
            return Ts43Result.failure(evt.reqId(), "IMSI is required");
        }
        PeerIdentity peer = PeerIdentity.parse(evt.imsi());
        if (peer == null) {
            // Refused before any vector is fetched: a vector costs the AuC a sequence number.
            return Ts43Result.failure(evt.reqId(), "identity is not a permanent EAP-AKA identity");
        }
        if (!isBlank(evt.claimedMsisdn()) && claimOf(evt) == null) {
            // A malformed claim is refused, never silently turned into "no claim"
            // (which would switch the binding step to discovery).
            return Ts43Result.failure(evt.reqId(), "claimed number is not a valid E.164 number");
        }
        AuthVector vector = fetchVector(evt.reqId(), peer.imsi(), null, null);
        if (vector == null) {
            return Ts43Result.failure(evt.reqId(), "no authentication vector available");
        }
        String refusal = vectorRefusal(vector);
        if (refusal != null) {
            vector.wipe();
            return Ts43Result.failure(evt.reqId(), refusal);
        }
        EapAkaServer server = EapAkaServer.begin(peer.identity(), vector.ck(), vector.ik(),
                vector.rand(), vector.autn(), vector.xres(), new byte[0]);
        vector.wipe();
        if (server.state() != EapAkaServer.State.CHALLENGE_SENT) {
            server.wipe();
            return Ts43Result.failure(evt.reqId(),
                    server.failureReason().orElse("cannot start an EAP-AKA session"));
        }
        EapPacket packet;
        try {
            packet = server.buildChallenge(FIRST_IDENTIFIER, false);
        } catch (RuntimeException e) {
            server.wipe();
            LOG.warn("[ts43] no Challenge could be built reqId={}: {}", evt.reqId(), e.getMessage());
            return Ts43Result.failure(evt.reqId(), "cannot start an EAP-AKA session");
        }
        sessions.put(new EntitlementSessions.Session(evt.reqId(), peer.imsi(),
                claimOf(evt), server, false, System.currentTimeMillis()));
        return Ts43Result.challenge(evt.reqId(), Base64.getEncoder().encodeToString(packet.encode()),
                "challenge issued");
    }

    /**
     * Null when the vector can be used on this path, the reason otherwise. This path
     * offers EAP-AKA (RFC 4187) only — TS.43 references no other method — so a vector the
     * operator issued for EAP-AKA' (its CK'/IK' are bound to an access network name,
     * RFC 5448 §3.1 and §3.3) is refused here, before a server exists that would have to
     * refuse it.
     */
    private static String vectorRefusal(AuthVector vector) {
        if (!AuthVector.EAP_AKA.equals(vector.scheme())) {
            return "network vector is not an EAP-AKA vector";
        }
        if (!vector.hasSessionKeys()) {
            // GSM triplet: cannot ground EAP-AKA. Refuse, never downgrade.
            return "network vector cannot ground EAP-AKA";
        }
        return null;
    }

    // ---- hop 2: Response ---------------------------------------------------

    private Ts43Result respond(Ts43RequestEvent evt) {
        long now = System.currentTimeMillis();
        Optional<EntitlementSessions.Session> maybe = sessions.take(evt.reqId(), now);
        if (maybe.isEmpty()) {
            // No live session: unknown id, expired activity, or a replayed response.
            return Ts43Result.failure(evt.reqId(), "no outstanding challenge for this reqId");
        }
        EntitlementSessions.Session session = maybe.get();
        EapAkaServer server = session.server();
        // The session lives on only when a new Challenge went out after a resync.
        boolean sessionContinues = false;
        try {
            PeerIdentity peer = PeerIdentity.parse(evt.imsi());
            if (peer == null || !session.imsi().equals(peer.imsi())) {
                // The Response must be answered by the SIM the Challenge was built
                // for; a different IMSI on the same reqId is not a near-miss.
                return Ts43Result.failure(evt.reqId(), "IMSI does not match the challenge");
            }
            EapPacket packet = parse(evt.responseB64());
            if (packet == null) {
                return Ts43Result.failure(evt.reqId(), "response is not a decodable EAP packet");
            }
            EapAkaServer.Result result = server.acceptResponse(packet, false);
            if (result == EapAkaServer.Result.SEND_CHALLENGE) {
                Ts43Result next = resync(evt, session, server);
                sessionContinues = next.outcome() == Ts43Result.Outcome.CHALLENGE;
                return next;
            }
            if (result != EapAkaServer.Result.SUCCESS) {
                return Ts43Result.failure(evt.reqId(),
                        server.failureReason().orElse("EAP verification failed"));
            }
            // SIM possession proven. Now — and only now — confirm the number.
            String confirmed = confirmNumber(evt, session.imsi());
            if (confirmed == null) {
                return Ts43Result.failure(evt.reqId(),
                        "network did not confirm the claimed number");
            }
            String token = tokens.issueToken(confirmed, session.imsi(), EntitlementTokenService.EAP_AKA);
            LOG.info("[ts43] EAP verified, number confirmed, token minted reqId={}", evt.reqId());
            return Ts43Result.success(evt.reqId(), token, config.tokenTtlSeconds());
        } finally {
            // Every terminal exit — success, refusal, malformed input — wipes the keys.
            // After a resync the same server carries the new vector and its session was
            // stored again; wiping it here would end the exchange it has just continued.
            if (!sessionContinues) {
                server.wipe();
            }
        }
    }

    /**
     * Resync: the peer answered with a Synchronization-Failure (RFC 4187 §9.6), so the
     * vector of that Challenge is spent. The AuC is asked for a new one with the two
     * things it resynchronises on — the RAND of the Challenge the peer refused and the
     * AUTS it sent (TS 33.102 clause 6.3.5) — and the same session goes on with a new
     * Challenge, which is a new request and therefore carries a new Identifier
     * (RFC 3748 §4.1). The one-resync cap of {@link EapAkaServer} and of the RA is what
     * stops a loop from moving the AuC sequence number again and again.
     */
    private Ts43Result resync(Ts43RequestEvent evt, EntitlementSessions.Session session,
                              EapAkaServer server) {
        byte[] rand = server.challengeRand();
        byte[] auts = server.auts();
        if (rand == null || auts == null) {
            return Ts43Result.failure(evt.reqId(), "resynchronisation refused");
        }
        AuthVector fresh = fetchVector(evt.reqId(), session.imsi(), rand, auts);
        if (fresh == null) {
            return Ts43Result.failure(evt.reqId(), "resynchronisation refused: no vector");
        }
        try {
            String refusal = vectorRefusal(fresh);
            if (refusal != null) {
                return Ts43Result.failure(evt.reqId(), "resynchronisation refused: " + refusal);
            }
            server.beginResync(fresh.ck(), fresh.ik(), fresh.rand(), fresh.autn(), fresh.xres());
            if (server.state() != EapAkaServer.State.CHALLENGE_SENT) {
                return Ts43Result.failure(evt.reqId(),
                        server.failureReason().orElse("resynchronisation refused"));
            }
            EapPacket packet = server.buildChallenge(server.nextIdentifier(), false);
            sessions.put(new EntitlementSessions.Session(session.reqId(), session.imsi(),
                    session.claimedMsisdn(), server, false, System.currentTimeMillis()));
            return Ts43Result.challenge(evt.reqId(),
                    Base64.getEncoder().encodeToString(packet.encode()), "resynchronisation");
        } catch (RuntimeException e) {
            LOG.warn("[ts43] resync failed reqId={}: {}", evt.reqId(), e.getMessage());
            return Ts43Result.failure(evt.reqId(), "resynchronisation refused");
        } finally {
            fresh.wipe();
        }
    }

    // ---- network legs ------------------------------------------------------

    /**
     * One vector from the operator: a plain fetch, or — when {@code rand} and
     * {@code auts} are given — the request after a synchronization failure.
     *
     * @param imsi the subscriber, in digits (never the NAI)
     */
    private AuthVector fetchVector(String reqId, String imsi, byte[] rand, byte[] auts) {
        return fetch(reqId, imsi, rand, auts).vector();
    }

    /**
     * {@link #fetchVector} with the reason a vector is missing: the operator answered
     * and gave none, or no answer could be had. The TS.43 wire needs the difference —
     * the first is a permanent refusal for that identity, the second a temporary error
     * (GSMA TS.43 v13.0 clause 2.8.1, Table 7).
     */
    private EntitlementWire.VectorFetch fetch(String reqId, String imsi, byte[] rand, byte[] auts) {
        RaCommandPort port = authVectorRa;
        if (port == null) {
            LOG.warn("[ts43] no auth-vector RA bound — fail-closed");
            return EntitlementWire.VectorFetch.sourceUnreachable();
        }
        String scheme = AuthVector.EAP_AKA;
        CompletableFuture<AuthVector> reply = new CompletableFuture<>();
        try {
            if (auts != null) {
                port.sendCommand(new ResyncVectorCommand(reqId, imsi, scheme, rand, auts, reply));
            } else {
                port.sendCommand(new FetchVectorCommand(reqId, imsi, scheme, reply));
            }
            return EntitlementWire.VectorFetch.of(reply.get(VECTOR_BUDGET_MS, TimeUnit.MILLISECONDS));
        } catch (TimeoutException te) {
            // The RA aborts on its own budget; this covers a stalled backend and
            // still guarantees one dialog is not left open (H7).
            port.sendCommand(new AbortAuthVectorCommand(reqId, "ts43:" + reqId));
            return EntitlementWire.VectorFetch.sourceUnreachable();
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            port.sendCommand(new AbortAuthVectorCommand(reqId, "ts43-interrupted"));
            return EntitlementWire.VectorFetch.sourceUnreachable();
        } catch (ExecutionException ee) {
            // The RA types its failure (AuthVectorFailure): REFUSED — the operator answered
            // without a vector; UNREACHABLE — no answer was had; INVALID — the answer was
            // unusable. An untyped failure reads as REFUSED, the fail-closed reading: it ends
            // in a refused authentication, never in a retry loop against the AuC.
            EntitlementWire.VectorFetch failed = EntitlementWire.VectorFetch.failed(ee.getCause());
            LOG.warn("[ts43] vector fetch failed reqId={} cause={}: {}", reqId, failed.failure(),
                    ee.getCause() == null ? null : ee.getCause().getMessage());
            return failed;
        }
    }

    /**
     * Confirm the claimed number against the network. Returns the E.164 the network
     * confirmed, or {@code null} when it would not.
     *
     * <p>Which question gets asked is the source's business: a discovery source
     * ({@code sh-udr}, {@code swx-sar}) is asked for the number from the IMSI, while
     * a number-driven source (MAP {@code SendIMSI}) is asked whether the claim holds.
     * The RA decides, and a source that cannot answer is simply not consulted.</p>
     */
    private String confirmNumber(Ts43RequestEvent evt, String imsi) {
        // A null claim is passed through on purpose: a discovery source (sh-udr,
        // SWx/SAR) can answer it, a number-driven one (MAP SendIMSI) answers
        // unresolved, and the result decides.
        return lookupNumber(evt.reqId(), imsi, claimOf(evt));
    }

    /**
     * Ask the subscriber-binding RA which number belongs to {@code imsi}.
     *
     * @param claim the number to confirm, or null to have a discovery source find it
     * @return the E.164 number the network answered, or null — unresolved, a binding
     *         for another SIM, a timeout: every one of them fails closed
     */
    private String lookupNumber(String reqId, String imsi, String claim) {
        RaCommandPort port = bindingRa;
        if (port == null) {
            LOG.warn("[ts43] no subscriber-binding RA bound — fail-closed");
            return null;
        }
        CompletableFuture<SubscriberBinding> reply = new CompletableFuture<>();
        port.sendCommand(new LookupBindingCommand(reqId, imsi, claim, reply));
        try {
            SubscriberBinding binding = reply.get(BINDING_BUDGET_MS, TimeUnit.MILLISECONDS);
            if (!binding.resolved()) {
                LOG.info("[ts43] number binding unresolved reqId={} source={}",
                        reqId, binding.source());
                return null;
            }
            if (binding.imsi() != null && !binding.imsi().equals(imsi)) {
                LOG.warn("[ts43] binding is for a different SIM — refusing reqId={}", reqId);
                return null;
            }
            String msisdn = binding.msisdn();
            return msisdn == null || msisdn.isBlank() ? null : msisdn;
        } catch (TimeoutException te) {
            port.sendCommand(new AbortBindingCommand(reqId, "ts43:" + reqId));
            return null;
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            return null;
        } catch (ExecutionException ee) {
            return null;
        }
    }

    // ---- helpers -----------------------------------------------------------

    /**
     * What the peer presented as its identity, and the subscriber in it.
     *
     * <p>{@code identity} is the string as the peer sent it: RFC 4187 §7 puts the peer
     * identity into the master key "as-is", so it is never rewritten — not to the bare
     * IMSI, not to another realm. {@code imsi} is what the operator is asked about.</p>
     *
     * <p>Accepted forms. A permanent identity of RFC 4187 §4.1.1.6, {@code "0" | IMSI}
     * with or without {@code @realm} (the {@code EAP_ID} of a TS.43 request has the
     * realm): the IMSI is the digits after the leading zero. And a string of at most 15
     * digits without a realm, which is taken as the IMSI itself — the form the present
     * {@code /ts43} request carries in its {@code imsi} parameter; the peer of that
     * request keys its side with the same string. Anything else (a pseudonym, a fast
     * re-authentication identity, the {@code "6" | IMSI} of EAP-AKA') is refused: this
     * path runs no AKA-Identity round that could ask for the permanent identity.</p>
     */
    private record PeerIdentity(String imsi, byte[] identity) {

        /** RFC 4187 §4.1.1.6: an IMSI is not more than 15 decimal digits. */
        private static final int IMSI_MAX_DIGITS = 15;

        /** Null when the string is not an identity this path can use. */
        static PeerIdentity parse(String sent) {
            if (sent == null) {
                return null;
            }
            String identity = sent.trim();
            int at = identity.indexOf('@');
            String username = at < 0 ? identity : identity.substring(0, at);
            if (at >= 0 && at == identity.length() - 1) {
                return null; // "@" with no realm
            }
            if (username.isEmpty() || !username.chars().allMatch(c -> c >= '0' && c <= '9')) {
                return null;
            }
            String imsi;
            if (at < 0 && username.length() <= IMSI_MAX_DIGITS) {
                imsi = username;
            } else if (username.charAt(0) == '0' && username.length() > 1
                    && username.length() - 1 <= IMSI_MAX_DIGITS) {
                imsi = username.substring(1);
            } else {
                return null;
            }
            return new PeerIdentity(imsi, identity.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static EapPacket parse(String responseB64) {
        if (isBlank(responseB64)) {
            return null;
        }
        try {
            byte[] raw = Base64.getDecoder().decode(responseB64.trim());
            return EapPacket.parse(raw, 0);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** The bank's claimed number in canonical form; null when absent or not a number. */
    private static String claimOf(Ts43RequestEvent evt) {
        return PhoneNumberNormalizer.toE164(evt.claimedMsisdn()).orElse(null);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}