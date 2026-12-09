/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import org.junit.jupiter.api.Test;

import static et.restlink.sas.entitlement.ts43.Ts43PathFilter.Route.NOT_FOUND;
import static et.restlink.sas.entitlement.ts43.Ts43PathFilter.Route.TO_RESOURCE;
import static et.restlink.sas.entitlement.ts43.Ts43PathFilter.Route.UNCHANGED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Where a request path goes: the one entitlement URL at its configured path, and the
 * former {@code /ts43/challenge} + {@code /ts43/respond} shape behind its switch.
 */
class Ts43PathFilterTest {

    @Test
    void theFormerShapeAnswersOnlyWhileItsSwitchIsOn() {
        assertEquals(UNCHANGED, Ts43PathFilter.route("/ts43/challenge", "/ts43", true));
        assertEquals(UNCHANGED, Ts43PathFilter.route("/ts43/respond", "/ts43", true));
        assertEquals(NOT_FOUND, Ts43PathFilter.route("/ts43/challenge", "/ts43", false));
        assertEquals(NOT_FOUND, Ts43PathFilter.route("/ts43/respond", "/ts43", false));
        // Whatever the configured path is, the former shape has only ever lived here.
        assertEquals(NOT_FOUND, Ts43PathFilter.route("/ts43/respond", "/entitlement/v1", false));
    }

    @Test
    void theEntitlementUrlIsServedAtTheConfiguredPathOnly() {
        assertEquals(UNCHANGED, Ts43PathFilter.route("/ts43", "/ts43", false), "the default needs no rewrite");
        assertEquals(TO_RESOURCE, Ts43PathFilter.route("/aes/config", "/aes/config", false));
        assertEquals(NOT_FOUND, Ts43PathFilter.route("/ts43", "/aes/config", false),
                "the internal path is not a second address");
    }

    @Test
    void everythingElseIsLeftAlone() {
        for (String path : new String[] {"/", "/entitlement/issue", "/jwks.json",
                "/sas-subscriber-exposure/v1/operator-token/redeem", "/ts43/other", "/ts43x"}) {
            assertEquals(UNCHANGED, Ts43PathFilter.route(path, "/ts43", false), path);
            assertEquals(UNCHANGED, Ts43PathFilter.route(path, "/aes/config", false), path);
        }
    }

    @Test
    void pathsAreComparedWithoutATrailingSlash() {
        assertEquals("/ts43", Ts43PathFilter.normalise("ts43"));
        assertEquals("/ts43", Ts43PathFilter.normalise("/ts43/"));
        assertEquals("/ts43/challenge", Ts43PathFilter.normalise("ts43/challenge/"));
        assertEquals("/", Ts43PathFilter.normalise(""));
        assertEquals("/", Ts43PathFilter.normalise(null));
    }

    @Test
    void aConfiguredPathMustBeAPath() {
        for (String bad : new String[] {"ts43", "/", "/ts43/", "/a b", "/a?b", ""}) {
            Ts43Config config = new Ts43Config();
            config.path = bad;
            config.authTokenTtlSeconds = 3600;
            config.retryAfterSeconds = 30;
            config.limitWindowSeconds = 60;
            assertThrows(IllegalStateException.class, config::init, bad);
        }
    }
}
