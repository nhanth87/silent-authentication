/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.subscriber;

import et.restlink.sas.subscriber.dto.MonitoringEventReports;
import et.restlink.sas.subscriber.dto.MonitoringEventSubscription;
import et.restlink.sas.subscriber.dto.OperatorTokenRedeemReq;
import et.restlink.sas.subscriber.dto.CallForwardingInfo;
import et.restlink.sas.subscriber.dto.CallForwardingReq;
import et.restlink.sas.subscriber.dto.DeviceChangeInfo;
import et.restlink.sas.subscriber.dto.KycAgeInfo;
import et.restlink.sas.subscriber.dto.KycAgeReq;
import et.restlink.sas.subscriber.dto.LocationAreaInfo;
import et.restlink.sas.subscriber.dto.LocationReq;
import et.restlink.sas.subscriber.dto.DeviceChangeReq;
import et.restlink.sas.subscriber.dto.SimChangeInfo;
import et.restlink.sas.subscriber.dto.SubscriptionInfo;
import et.restlink.sas.subscriber.dto.SubscriptionReq;
import et.restlink.sas.subscriber.dto.SimChangeReq;
import et.restlink.sas.subscriber.dto.SubscriberVerificationResult;
import et.restlink.sas.subscriber.dto.UeIdInfo;
import et.restlink.sas.subscriber.dto.UeIdReq;

import java.util.concurrent.CompletableFuture;

/**
 * The boundary between the CAMARA gateway and whatever knows the subscriber (layered ADR
 * R1). sas-camara only ever calls this interface; sas-ecs implements it over the operator
 * adapter, and a real NEF / operator platform could implement it later without touching
 * sas-camara.
 *
 * <p>One method per operation of {@code sas-subscriber-exposure-v1.yaml}. Every future
 * completes — with a value or a problem — and never exceptionally for a business outcome;
 * the implementation decides the data source, never the caller.</p>
 */
public interface SubscriberService {

    /** {@code POST /ue-id/retrieve}: who holds this IP:port at that time. */
    CompletableFuture<ExposureOutcome<UeIdInfo>> retrieveUeId(ExposureContext ctx, UeIdReq req);

    /** {@code POST /monitoring-event/{scsAsId}/subscriptions}: immediate one-time report. */
    CompletableFuture<ExposureOutcome<MonitoringEventReports>> monitor(
            ExposureContext ctx, String scsAsId, MonitoringEventSubscription req);

    /** {@code POST /sim-change/retrieve}: latest SIM change, or {@code NO_EVIDENCE}. */
    CompletableFuture<ExposureOutcome<SimChangeInfo>> retrieveSimChange(
            ExposureContext ctx, SimChangeReq req);

    /**
     * {@code POST /device-change/retrieve}: the latest device (IMEI) change, or since when no
     * change was observed, or {@code NO_EVIDENCE}. An implementation that does not offer it
     * answers {@code TRANSPORT_UNAVAILABLE} (fail closed).
     */
    default CompletableFuture<ExposureOutcome<DeviceChangeInfo>> retrieveDeviceChange(
            ExposureContext ctx, DeviceChangeReq req) {
        return notOffered();
    }

    /**
     * {@code POST /call-forwarding/retrieve}: the forwarding services the operator reported,
     * or {@code NO_EVIDENCE}. Not offered ⇒ {@code TRANSPORT_UNAVAILABLE}.
     */
    default CompletableFuture<ExposureOutcome<CallForwardingInfo>> retrieveCallForwarding(
            ExposureContext ctx, CallForwardingReq req) {
        return notOffered();
    }

    /**
     * {@code POST /subscription/retrieve}: tenure, number assignment and contract type from
     * the subscription-history source, or {@code NO_EVIDENCE}. Not offered ⇒
     * {@code TRANSPORT_UNAVAILABLE}.
     */
    default CompletableFuture<ExposureOutcome<SubscriptionInfo>> retrieveSubscription(
            ExposureContext ctx, SubscriptionReq req) {
        return notOffered();
    }

    /**
     * {@code POST /location/retrieve}: the area the network locates the subscriber in (exposure
     * 1.3.0), or {@code NO_EVIDENCE}. Not offered ⇒ {@code TRANSPORT_UNAVAILABLE}.
     */
    default CompletableFuture<ExposureOutcome<LocationAreaInfo>> retrieveLocation(
            ExposureContext ctx, LocationReq req) {
        return notOffered();
    }

    /**
     * {@code POST /kyc-age/verify}: the age-threshold check of the contract holder (exposure
     * 1.3.0), or {@code NO_EVIDENCE} for an unknown subscriber. Not offered ⇒
     * {@code TRANSPORT_UNAVAILABLE}.
     */
    default CompletableFuture<ExposureOutcome<KycAgeInfo>> verifyKycAge(
            ExposureContext ctx, KycAgeReq req) {
        return notOffered();
    }

    /** {@code POST /operator-token/redeem}: single use, keyed on (token jti, request id). */
    CompletableFuture<ExposureOutcome<SubscriberVerificationResult>> redeemOperatorToken(
            ExposureContext ctx, OperatorTokenRedeemReq req);

    /** The answer of an operation this implementation does not offer: fail closed. */
    private static <T> CompletableFuture<ExposureOutcome<T>> notOffered() {
        return CompletableFuture.completedFuture(ExposureOutcome.problem(
                ExposureCause.TRANSPORT_UNAVAILABLE, "operation not offered by this subscriber service"));
    }
}
