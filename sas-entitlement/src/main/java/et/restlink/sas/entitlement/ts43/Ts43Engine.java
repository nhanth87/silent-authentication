/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import java.util.concurrent.CompletableFuture;

/**
 * Port from the TS.43 entitlement resource into the running entitlement engine. Adapted
 * by the host's bootstrap — the one seam into the container (gate H24) — and stubbed in
 * library tests.
 *
 * <p>Unlike the two-hop port of the former shape, every HTTP request is one exchange
 * with its own id and its own activity: what binds the rounds of an EAP-AKA exchange
 * together is the session the cookie names, which the SBB owns, so a second answer on a
 * session is processed as a new request and not replayed from a recorded one.</p>
 */
public interface Ts43Engine {

    /** Submit one request and get its answer. The future never completes exceptionally by design. */
    CompletableFuture<Ts43Answer> submit(Ts43Exchange exchange);

    /**
     * The HTTP caller stopped waiting. Whatever the exchange would still produce is
     * dropped, and a session it was about to open or continue is destroyed.
     */
    void abandon(Ts43Exchange exchange);
}
