/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

import et.restlink.sas.subscriber.dto.CallForwarding;
import et.restlink.sas.subscriber.dto.CallForwardingInfo;
import et.restlink.sas.subscriber.dto.DeviceChangeInfo;
import et.restlink.sas.subscriber.dto.SubscriptionInfo;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.LocalDate;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Exposure answers → the fraud-signal evidence; anything unreadable is no evidence. */
class HostNetworkSignalsTest {

    private static final String T = "2026-12-01T10:00:00Z";

    @Test
    void deviceChangeShapes() {
        assertEquals(ChangeEvidence.changedAt(Instant.parse(T)), HostNetworkSignals.deviceEvidence(
                DeviceChangeInfo.changed("251911111111", T, T, "IMEI_HISTORY")));
        assertEquals(ChangeEvidence.noChangeSince(Instant.parse(T)), HostNetworkSignals.deviceEvidence(
                DeviceChangeInfo.monitored("251911111111", T, T, "IMEI_HISTORY")));
        assertEquals(ChangeEvidence.noEvidence(), HostNetworkSignals.deviceEvidence(null));
        assertEquals(ChangeEvidence.noEvidence(), HostNetworkSignals.deviceEvidence(
                new DeviceChangeInfo("251911111111", "yesterday", null, T, "X")));
    }

    @Test
    void forwardingKeepsOnlyTheReportedKnownServices() {
        ForwardingEvidence e = HostNetworkSignals.forwardingEvidence(new CallForwardingInfo("251911111111",
                Arrays.asList(new CallForwarding("UNCONDITIONAL", true), new CallForwarding("BUSY", false),
                        new CallForwarding("SOMETHING", true), new CallForwarding("NO_REPLY", null), null),
                T, "MAP_ATSI"));
        assertEquals(Boolean.TRUE, e.active(Forwarding.UNCONDITIONAL));
        assertEquals(Boolean.FALSE, e.active(Forwarding.BUSY));
        assertNull(e.active(Forwarding.NO_REPLY));
        assertFalse(e.complete());
        assertTrue(HostNetworkSignals.forwardingEvidence(null).empty());
        assertTrue(HostNetworkSignals.forwardingEvidence(new CallForwardingInfo("1", List.of(), T, "X")).empty());
    }

    @Test
    void subscriptionNeedsEveryDate() {
        SubscriptionEvidence s = HostNetworkSignals.subscriptionEvidence(new SubscriptionInfo("251911111111",
                "2023-01-01", "2024-09-21", "PAYM", "2021-01-01", T, "LAB_SUBSCRIPTIONS"));
        assertEquals(LocalDate.parse("2023-01-01"), s.subscriberSince());
        assertEquals(LocalDate.parse("2024-09-21"), s.numberAssignedSince());
        assertEquals("PAYM", s.contractType());
        assertNull(HostNetworkSignals.subscriptionEvidence(new SubscriptionInfo("1", "2023-01-01", null, null,
                "2021-01-01", T, "X")));
        assertNull(HostNetworkSignals.subscriptionEvidence(null));
    }
}
