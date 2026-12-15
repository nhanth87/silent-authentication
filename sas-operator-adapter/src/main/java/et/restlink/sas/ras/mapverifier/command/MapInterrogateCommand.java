/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.mapverifier.command;

import com.microjainslee.api.OutboundCommand;

import et.restlink.sas.ras.mapverifier.AtiResult;

import java.util.concurrent.CompletableFuture;

/**
 * SBB → MAP verifier RA: one any-time interrogation of the own HLR for a number
 * (3GPP TS 29.002 clause 8.11.1: location, subscriber state and IMEI). One TCAP dialog;
 * the RA completes {@link #reply()} with the answer or a fail-closed ending within the
 * MAP budget.
 */
public record MapInterrogateCommand(
        String reqId,
        String msisdn,
        CompletableFuture<AtiResult> reply) implements OutboundCommand {
}
