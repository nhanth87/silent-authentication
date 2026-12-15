/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.camara;

import et.restlink.sas.signals.CallForwardingSignalResource;
import et.restlink.sas.signals.DeviceSwapRequests;
import et.restlink.sas.signals.DeviceSwapResource;
import et.restlink.sas.signals.KycTenureResource;
import et.restlink.sas.signals.NumberRecyclingResource;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

/** The fraud-signal APIs under the {@code /camara} API root, as SIM Swap and NV are. */
public final class CamaraSignalResources {

    private CamaraSignalResources() {
    }

    @Singleton
    @Path("/camara/device-swap/v1")
    public static class DeviceSwap {
        private final DeviceSwapResource delegate;

        @Inject
        public DeviceSwap(DeviceSwapResource delegate) {
            this.delegate = delegate;
        }

        @POST
        @Path("/check")
        @Consumes(MediaType.APPLICATION_JSON)
        @Produces(MediaType.APPLICATION_JSON)
        public Response check(DeviceSwapRequests.Check body, @HeaderParam("x-correlator") String c,
                              @HeaderParam("Authorization") String a) {
            return delegate.check(body, c, a);
        }

        @POST
        @Path("/retrieve-date")
        @Consumes(MediaType.APPLICATION_JSON)
        @Produces(MediaType.APPLICATION_JSON)
        public Response retrieveDate(DeviceSwapRequests.RetrieveDate body, @HeaderParam("x-correlator") String c,
                                     @HeaderParam("Authorization") String a) {
            return delegate.retrieveDate(body, c, a);
        }
    }

    @Singleton
    @Path("/camara/call-forwarding-signal/v0.5")
    public static class CallForwardingSignal {
        private final CallForwardingSignalResource delegate;

        @Inject
        public CallForwardingSignal(CallForwardingSignalResource delegate) {
            this.delegate = delegate;
        }

        @POST
        @Path("/check-unconditional-forwarding")
        @Consumes(MediaType.APPLICATION_JSON)
        @Produces(MediaType.APPLICATION_JSON)
        public Response checkUnconditional(CallForwardingSignalResource.Request body,
                                           @HeaderParam("x-correlator") String c,
                                           @HeaderParam("Authorization") String a) {
            return delegate.checkUnconditional(body, c, a);
        }

        @POST
        @Path("/retrieve-forwardings")
        @Consumes(MediaType.APPLICATION_JSON)
        @Produces(MediaType.APPLICATION_JSON)
        public Response retrieveForwardings(CallForwardingSignalResource.Request body,
                                            @HeaderParam("x-correlator") String c,
                                            @HeaderParam("Authorization") String a) {
            return delegate.retrieveForwardings(body, c, a);
        }
    }

    @Singleton
    @Path("/camara/number-recycling/v0.3")
    public static class NumberRecycling {
        private final NumberRecyclingResource delegate;

        @Inject
        public NumberRecycling(NumberRecyclingResource delegate) {
            this.delegate = delegate;
        }

        @POST
        @Path("/check")
        @Consumes(MediaType.APPLICATION_JSON)
        @Produces(MediaType.APPLICATION_JSON)
        public Response check(NumberRecyclingResource.Request body, @HeaderParam("x-correlator") String c,
                              @HeaderParam("Authorization") String a) {
            return delegate.check(body, c, a);
        }
    }

    @Singleton
    @Path("/camara/kyc-tenure/v0.3")
    public static class KycTenure {
        private final KycTenureResource delegate;

        @Inject
        public KycTenure(KycTenureResource delegate) {
            this.delegate = delegate;
        }

        @POST
        @Path("/check-tenure")
        @Consumes(MediaType.APPLICATION_JSON)
        @Produces(MediaType.APPLICATION_JSON)
        public Response checkTenure(KycTenureResource.Request body, @HeaderParam("x-correlator") String c,
                                    @HeaderParam("Authorization") String a) {
            return delegate.checkTenure(body, c, a);
        }
    }
}
