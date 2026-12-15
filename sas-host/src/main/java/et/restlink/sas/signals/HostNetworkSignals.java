/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

import et.restlink.sas.api.ExposureAdapters;
import et.restlink.sas.api.SasVerifyEngine;
import et.restlink.sas.id.PhoneNumberNormalizer;
import et.restlink.sas.subscriber.ExposureOutcome;
import et.restlink.sas.subscriber.SubscriberService;
import et.restlink.sas.subscriber.dto.CallForwarding;
import et.restlink.sas.subscriber.dto.CallForwardingInfo;
import et.restlink.sas.subscriber.dto.CallForwardingReq;
import et.restlink.sas.subscriber.dto.DeviceChangeInfo;
import et.restlink.sas.subscriber.dto.DeviceChangeReq;
import et.restlink.sas.subscriber.dto.SubscriptionInfo;
import et.restlink.sas.subscriber.dto.SubscriptionReq;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BiFunction;

/**
 * Gateway adapter for the fraud-signal APIs: one sas-ecs exposure call per question
 * ({@code /device-change/retrieve}, {@code /call-forwarding/retrieve},
 * {@code /subscription/retrieve}). Every refusal, timeout or unreadable answer is "no
 * evidence"; nothing is cached on the gateway.
 */
@ApplicationScoped
public class HostNetworkSignals implements NetworkSignalPort {

    private static final Logger LOG = LogManager.getLogger(HostNetworkSignals.class);

    static final int BUDGET_MS = 2000;
    private static final long WAIT_GRACE_MS = 200L;

    @Inject
    SasVerifyEngine bootstrap;

    @Override
    public ChangeEvidence deviceChange(String msisdnE164) {
        DeviceChangeInfo info = ask(msisdnE164, "device-change",
                (s, d) -> s.retrieveDeviceChange(ExposureAdapters.context("devswap", BUDGET_MS),
                        new DeviceChangeReq(bootstrap.afId(), d)));
        return deviceEvidence(info);
    }

    @Override
    public ForwardingEvidence callForwarding(String msisdnE164) {
        CallForwardingInfo info = ask(msisdnE164, "call-forwarding",
                (s, d) -> s.retrieveCallForwarding(ExposureAdapters.context("callfwd", BUDGET_MS),
                        new CallForwardingReq(bootstrap.afId(), d)));
        return forwardingEvidence(info);
    }

    @Override
    public SubscriptionEvidence subscription(String msisdnE164) {
        SubscriptionInfo info = ask(msisdnE164, "subscription",
                (s, d) -> s.retrieveSubscription(ExposureAdapters.context("subscr", BUDGET_MS),
                        new SubscriptionReq(bootstrap.afId(), d)));
        return subscriptionEvidence(info);
    }

    @Override
    public AreaEvidence location(String msisdnE164) {
        et.restlink.sas.subscriber.dto.LocationAreaInfo info = ask(msisdnE164, "location",
                (s, d) -> s.retrieveLocation(ExposureAdapters.context("locate", BUDGET_MS),
                        new et.restlink.sas.subscriber.dto.LocationReq(bootstrap.afId(), d, null)));
        return areaEvidence(info);
    }

    @Override
    public KycAgeEvidence kycAge(String msisdnE164, KycAgeQuery q) {
        et.restlink.sas.subscriber.dto.KycAgeInfo info = ask(msisdnE164, "kyc-age",
                (s, d) -> s.verifyKycAge(ExposureAdapters.context("kycage", BUDGET_MS),
                        new et.restlink.sas.subscriber.dto.KycAgeReq(bootstrap.afId(), d, q.ageThreshold(),
                                q.idDocument(), q.name(), q.givenName(), q.familyName(), q.middleNames(),
                                q.familyNameAtBirth(), q.birthdate(), q.email(),
                                q.includeContentLock(), q.includeParentalControl())));
        return kycEvidence(info);
    }

    static AreaEvidence areaEvidence(et.restlink.sas.subscriber.dto.LocationAreaInfo info) {
        if (info == null) {
            return null;
        }
        Instant at = ExposureAdapters.instant(info.lastLocationTime());
        return at == null ? null : new AreaEvidence(info.latitude(), info.longitude(), info.radius(), at);
    }

    static KycAgeEvidence kycEvidence(et.restlink.sas.subscriber.dto.KycAgeInfo info) {
        if (info == null || info.ageCheck() == null) {
            return null;
        }
        return new KycAgeEvidence(info.ageCheck(), info.verifiedStatus(), info.identityMatchScore(),
                info.contentLock(), info.parentalControl());
    }

    static ChangeEvidence deviceEvidence(DeviceChangeInfo info) {
        if (info == null) {
            return ChangeEvidence.noEvidence();
        }
        Instant changed = ExposureAdapters.instant(info.latestDeviceChange());
        if (changed != null) {
            return ChangeEvidence.changedAt(changed);
        }
        Instant since = ExposureAdapters.instant(info.monitoredSince());
        return since == null ? ChangeEvidence.noEvidence() : ChangeEvidence.noChangeSince(since);
    }

    static ForwardingEvidence forwardingEvidence(CallForwardingInfo info) {
        if (info == null || info.forwardings() == null) {
            return ForwardingEvidence.none();
        }
        Map<Forwarding, Boolean> services = new EnumMap<>(Forwarding.class);
        for (CallForwarding f : info.forwardings()) {
            Forwarding kind = f == null ? null : Forwarding.ofExposureType(f.type());
            if (kind != null && f.active() != null) {
                services.put(kind, f.active());
            }
        }
        return new ForwardingEvidence(services);
    }

    static SubscriptionEvidence subscriptionEvidence(SubscriptionInfo info) {
        if (info == null) {
            return null;
        }
        try {
            return new SubscriptionEvidence(LocalDate.parse(info.subscriberSince()),
                    LocalDate.parse(info.numberAssignedSince()), info.contractType(),
                    LocalDate.parse(info.evaluableFrom()));
        } catch (DateTimeParseException | NullPointerException e) {
            LOG.warn("[SAS] subscription answer unreadable — no evidence");
            return null;
        }
    }

    /** One exposure call; {@code null} for every failure on the way. */
    private <T> T ask(String msisdnE164, String what,
                      BiFunction<SubscriberService, String, CompletableFuture<ExposureOutcome<T>>> call) {
        SubscriberService service = bootstrap == null ? null : bootstrap.subscribers();
        if (service == null) {
            LOG.error("[SAS] {} evidence requested with no subscriber exposure wired — failing closed", what);
            return null;
        }
        String digits = PhoneNumberNormalizer.toDigits(msisdnE164).orElse(null);
        if (digits == null) {
            return null;
        }
        try {
            ExposureOutcome<T> answer = call.apply(service, digits).get(BUDGET_MS + WAIT_GRACE_MS,
                    TimeUnit.MILLISECONDS);
            if (answer == null || !answer.ok()) {
                LOG.info("[SAS] {}: no evidence ({})", what, answer == null ? "no answer" : answer.cause());
                return null;
            }
            return answer.value();
        } catch (TimeoutException e) {
            LOG.warn("[SAS] {}: the entitlement server did not answer — failing closed", what);
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } catch (ExecutionException | RuntimeException e) {
            return null;
        }
    }
}
