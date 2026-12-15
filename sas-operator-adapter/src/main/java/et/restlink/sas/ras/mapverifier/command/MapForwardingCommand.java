/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.mapverifier.command;

import com.microjainslee.api.OutboundCommand;

import et.restlink.sas.ras.mapverifier.ForwardingResult;

import java.util.concurrent.CompletableFuture;

/**
 * SBB → MAP verifier RA: the call-forwarding state of a number from the own HLR, by MAP
 * any-time subscription interrogation (3GPP TS 29.002 clause 8.11.3) — one dialog per
 * forwarding service, all inside the MAP budget.
 */
public record MapForwardingCommand(
        String reqId,
        String msisdn,
        CompletableFuture<ForwardingResult> reply) implements OutboundCommand {
}
