/*
 * Silent Auth — Restlink (Ethiopia).
 * The simulator's SIM swap, device swap and forwarding controls.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.hlrsim;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SimStateIdentityTest {

    @Test
    void aSimSwapMovesTheNumberToTheNewImsiForSendImsi() {
        SimState s = new SimState();
        s.reset();
        assertEquals(SimState.DEFAULT_IMSI, s.byMsisdn("251911111111").orElseThrow().imsi());
        s.swapSim(SimState.DEFAULT_MSISDN, "655019999999999");
        assertEquals("655019999999999", s.byMsisdn("251911111111").orElseThrow().imsi(),
                "SendIMSI answers the new SIM");
        assertTrue(s.byImsi(SimState.DEFAULT_IMSI).isPresent(), "the old SIM still exists by its IMSI");
        assertThrows(IllegalArgumentException.class, () -> s.swapSim(SimState.DEFAULT_MSISDN, "12"));
        assertThrows(IllegalArgumentException.class, () -> s.swapSim("+251900000000", "655019999999998"));
    }

    @Test
    void theHandsetAndTheForwardingServicesArePerNumber() {
        SimState s = new SimState();
        s.reset();
        assertEquals(SimState.DEFAULT_IMEI, s.imei(SimState.DEFAULT_MSISDN));
        s.setImei(SimState.DEFAULT_MSISDN, "3569380356438012");               // IMEISV
        assertEquals("3569380356438012", s.imei("251911111111"));
        assertThrows(IllegalArgumentException.class, () -> s.setImei(SimState.DEFAULT_MSISDN, "35"));
        assertFalse(s.forwardingActive(SimState.DEFAULT_MSISDN, 0x21));
        s.setForwarding(SimState.DEFAULT_MSISDN, 0x21, true);
        assertTrue(s.forwardingActive("251911111111", 0x21), "CFU active");
        assertFalse(s.forwardingActive(SimState.DEFAULT_MSISDN, 0x29), "CFB untouched");
        s.setForwarding(SimState.DEFAULT_MSISDN, 0x21, false);
        assertFalse(s.forwardingActive(SimState.DEFAULT_MSISDN, 0x21));
        s.reset();
        assertEquals(SimState.DEFAULT_IMEI, s.imei(SimState.DEFAULT_MSISDN), "reset restores the default");
    }
}
