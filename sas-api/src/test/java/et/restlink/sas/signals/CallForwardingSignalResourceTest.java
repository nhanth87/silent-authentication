/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

import et.restlink.sas.signals.CallForwardingSignalResource.Request;
import org.junit.jupiter.api.Test;

import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static et.restlink.sas.signals.SignalTestSupport.*;
import static org.junit.jupiter.api.Assertions.*;

/** CAMARA Call Forwarding Signal 0.5.0: CFU, the list, "inactive" only from a full report. */
class CallForwardingSignalResourceTest {

    private static final String N = "+251911111111";
    private final AtomicReference<ForwardingEvidence> answer = new AtomicReference<>(ForwardingEvidence.none());
    private final NetworkSignalPort port = new NetworkSignalPort() {
        @Override
        public ChangeEvidence deviceChange(String m) {
            throw new AssertionError();
        }

        @Override
        public ForwardingEvidence callForwarding(String m) {
            return answer.get();
        }

        @Override
        public SubscriptionEvidence subscription(String m) {
            throw new AssertionError();
        }
    };

    private CallForwardingSignalResource lab() throws Exception {
        return wire(new CallForwardingSignalResource(), port, false);
    }

    private static ForwardingEvidence of(Boolean cfu, Boolean cfb, Boolean cfnrc, Boolean cfnry) {
        Map<Forwarding, Boolean> m = new EnumMap<>(Forwarding.class);
        if (cfu != null) m.put(Forwarding.UNCONDITIONAL, cfu);
        if (cfb != null) m.put(Forwarding.BUSY, cfb);
        if (cfnrc != null) m.put(Forwarding.NOT_REACHABLE, cfnrc);
        if (cfnry != null) m.put(Forwarding.NO_REPLY, cfnry);
        return new ForwardingEvidence(m);
    }

    @Test
    void unconditionalActiveOrNot() throws Exception {
        answer.set(of(true, false, false, false));
        assertEquals("{\"active\":true}", json(lab().checkUnconditional(new Request(N), "c", "Bearer lab")));
        answer.set(of(false, true, null, null));
        assertEquals("{\"active\":false}", json(lab().checkUnconditional(new Request(N), "c", "Bearer lab")));
    }

    @Test
    void unconditionalNotReportedIsNotInactive() throws Exception {
        answer.set(of(null, false, false, false));
        assertError(404, "IDENTIFIER_NOT_FOUND", lab().checkUnconditional(new Request(N), "c", "Bearer lab"));
        answer.set(ForwardingEvidence.none());
        assertError(404, "IDENTIFIER_NOT_FOUND", lab().checkUnconditional(new Request(N), "c", "Bearer lab"));
    }

    @Test
    void retrieveListsTheActiveServicesInSpecOrder() throws Exception {
        answer.set(of(true, true, false, true));
        assertEquals("[\"unconditional\",\"conditional_busy\",\"conditional_no_answer\"]",
                json(lab().retrieveForwardings(new Request(N), "c", "Bearer lab")));
        answer.set(of(null, null, true, null));
        assertEquals("[\"conditional_not_reachable\"]",
                json(lab().retrieveForwardings(new Request(N), "c", "Bearer lab")));
    }

    @Test
    void inactiveOnlyWhenAllFourWereReported() throws Exception {
        answer.set(of(false, false, false, false));
        assertEquals("[\"inactive\"]", json(lab().retrieveForwardings(new Request(N), "c", "Bearer lab")));
        answer.set(of(false, false, null, false));
        assertError(404, "IDENTIFIER_NOT_FOUND", lab().retrieveForwardings(new Request(N), "c", "Bearer lab"));
    }

    @Test
    void scopes() throws Exception {
        CallForwardingSignalResource r = wire(new CallForwardingSignalResource(), port, true);
        answer.set(of(false, false, false, false));
        assertError(403, "PERMISSION_DENIED", r.retrieveForwardings(new Request(N), "c1",
                bearer(CallForwardingSignalResource.SCOPE_UNCONDITIONAL_CHECK, null)));
        assertEquals(200, r.retrieveForwardings(new Request(N), "c2",
                bearer(CallForwardingSignalResource.SCOPE_FORWARDINGS_RETRIEVE, null)).getStatus());
        assertEquals(200, r.checkUnconditional(new Request(null), "c3",
                bearer(CallForwardingSignalResource.SCOPE_UNCONDITIONAL_CHECK, N)).getStatus());
        assertError(422, "UNNECESSARY_IDENTIFIER", r.checkUnconditional(new Request(N), "c4",
                bearer(CallForwardingSignalResource.SCOPE_UNCONDITIONAL_CHECK, N)));
    }
}
