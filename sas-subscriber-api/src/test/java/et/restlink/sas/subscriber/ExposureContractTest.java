/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.subscriber;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.networknt.schema.JsonSchema;
import com.networknt.schema.JsonSchemaFactory;
import com.networknt.schema.SchemaValidatorsConfig;
import com.networknt.schema.SpecVersion;
import com.networknt.schema.ValidationMessage;

import et.restlink.sas.subscriber.dto.IpAddr;
import et.restlink.sas.subscriber.dto.LocationInfo;
import et.restlink.sas.subscriber.dto.MonitoringEventReport;
import et.restlink.sas.subscriber.dto.MonitoringEventReports;
import et.restlink.sas.subscriber.dto.MonitoringEventSubscription;
import et.restlink.sas.subscriber.dto.OperatorTokenRedeemReq;
import et.restlink.sas.subscriber.dto.PlmnId;
import et.restlink.sas.subscriber.dto.ProblemDetails;
import et.restlink.sas.subscriber.dto.CallForwarding;
import et.restlink.sas.subscriber.dto.CallForwardingInfo;
import et.restlink.sas.subscriber.dto.CallForwardingReq;
import et.restlink.sas.subscriber.dto.DeviceChangeInfo;
import et.restlink.sas.subscriber.dto.DeviceChangeReq;
import et.restlink.sas.subscriber.dto.SimChangeInfo;
import et.restlink.sas.subscriber.dto.SubscriptionInfo;
import et.restlink.sas.subscriber.dto.SubscriptionReq;
import et.restlink.sas.subscriber.dto.SimChangeReq;
import et.restlink.sas.subscriber.dto.SubscriberVerificationResult;
import et.restlink.sas.subscriber.dto.UeIdInfo;
import et.restlink.sas.subscriber.dto.UeIdReq;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Layered ADR §9.1 test A, contract half: the Java contract and
 * {@code docs/design/openapi/sas-subscriber-exposure-v1.yaml} cannot drift apart.
 */
class ExposureContractTest {

    private static final Path OPENAPI =
            Path.of("..", "docs", "design", "openapi", "sas-subscriber-exposure-v1.yaml");
    private static final ObjectMapper JSON = ExposureJson.mapper();

    private static JsonNode openapi;
    private static JsonSchemaFactory factory;
    private static SchemaValidatorsConfig config;

    @BeforeAll
    static void load() throws Exception {
        openapi = new ObjectMapper(new YAMLFactory()).readTree(OPENAPI.toFile());
        factory = JsonSchemaFactory.getInstance(SpecVersion.VersionFlag.V202012);
        config = SchemaValidatorsConfig.builder().formatAssertionsEnabled(true).build();
    }

    /** Validate {@code instance} against {@code components.schemas.<name>}. */
    private static Set<ValidationMessage> validate(String schemaName, JsonNode instance) {
        ObjectNode root = JSON.createObjectNode();
        root.put("$schema", "https://json-schema.org/draft/2020-12/schema");
        root.put("$ref", "#/components/schemas/" + schemaName);
        root.set("components", openapi.get("components"));
        JsonSchema schema = factory.getSchema(root, config);
        return schema.validate(instance);
    }

    private static JsonNode json(Object dto) {
        return JSON.valueToTree(dto);
    }

    private static JsonNode json(String text) throws Exception {
        return JSON.readTree(text);
    }

    // ---- every DTO, as the code serializes it, satisfies the contract -------

    static final UeIdReq UE_ID_REQ = new UeIdReq("sas-camara", new IpAddr("10.20.30.40", null),
            55555, "2026-10-01T06:00:00.000Z", null);
    static final MonitoringEventSubscription MON_REQ = new MonitoringEventSubscription(
            "251911111111", ExposureApi.UE_REACHABILITY, List.of(ExposureApi.LOCATION_REPORTING),
            ExposureApi.LAST_KNOWN_LOCATION, 1, true);

    @Test
    void everyDtoSerializesIntoItsSchema() {
        Map<String, Object> samples = Map.ofEntries(
                Map.entry("UeIdReq", UE_ID_REQ),
                Map.entry("UeIdInfo", new UeIdInfo("msisdn-251911111111",
                        "2026-10-01T05:59:58.120Z", "GX")),
                Map.entry("MonitoringEventSubscription", MON_REQ),
                Map.entry("MonitoringEventReports", new MonitoringEventReports(List.of(
                        new MonitoringEventReport(ExposureApi.UE_REACHABILITY, "251911111111",
                                "2026-10-01T06:00:00.410Z", true, null, null),
                        new MonitoringEventReport(ExposureApi.LOCATION_REPORTING, "251911111111",
                                "2026-10-01T06:00:00.410Z", null, new PlmnId("636", "01"),
                                new LocationInfo(4))), "MAP_PSI")),
                Map.entry("SimChangeReq", new SimChangeReq("sas-camara", "251911111111")),
                Map.entry("SimChangeInfo", new SimChangeInfo("251911111111", "2026-09-01T10:00:00Z",
                        "2026-10-01T06:00:00.390Z", "HLR_SIM_DB")),
                Map.entry("DeviceChangeReq", new DeviceChangeReq("sas-camara", "251911111111")),
                Map.entry("DeviceChangeInfo", DeviceChangeInfo.changed("251911111111",
                        "2026-09-01T10:00:00Z", "2026-10-01T06:00:00.390Z", "IMEI_HISTORY")),
                Map.entry("CallForwardingReq", new CallForwardingReq("sas-camara", "251911111111")),
                Map.entry("CallForwardingInfo", new CallForwardingInfo("251911111111", List.of(
                        new CallForwarding(ExposureApi.FORWARDING_UNCONDITIONAL, true),
                        new CallForwarding(ExposureApi.FORWARDING_BUSY, false)),
                        "2026-10-01T06:00:00.390Z", "MAP_ATSI")),
                Map.entry("SubscriptionReq", new SubscriptionReq("sas-camara", "251911111111")),
                Map.entry("SubscriptionInfo", new SubscriptionInfo("251911111111", "2024-01-15",
                        "2025-03-01", "PAYM", "2023-01-01", "2026-10-01T06:00:00.390Z", "LAB_SUBSCRIBER")),
                Map.entry("LocationReq", new et.restlink.sas.subscriber.dto.LocationReq("sas-camara",
                        "251911111111", 60)),
                Map.entry("LocationAreaInfo", new et.restlink.sas.subscriber.dto.LocationAreaInfo(
                        "251911111111", 9.03, 38.74, 800, "2026-10-01T05:58:00Z", "2026-10-01T06:00:00Z",
                        "LAB_CELL_SITES")),
                Map.entry("KycAgeReq", new et.restlink.sas.subscriber.dto.KycAgeReq("sas-camara",
                        "251911111111", 18, null, null, "Abebe", null, null, null, "1990-05-01", null, true, null)),
                Map.entry("KycAgeInfo", new et.restlink.sas.subscriber.dto.KycAgeInfo("true", true, 100,
                        "false", null, "2026-10-01T06:00:00Z", "LAB_KYC")),
                Map.entry("OperatorTokenRedeemReq", new OperatorTokenRedeemReq("sas-camara",
                        "eyJlcGsiOnsia3R5IjoiRUMiLCJjcnYi", "bank-a-backend")),
                Map.entry("SubscriberVerificationResult", new SubscriberVerificationResult(
                        "251911111111", ExposureApi.AUTH_METHOD_EAP_AKA, "2026-10-01T05:59:41Z",
                        true, "3f0c2b0e-8d1a-4b52-9a49-0f7e4a1c2d11")),
                Map.entry("ProblemDetails", ExposureCause.NO_BINDING.problem("no subscriber holds it")));
        samples.forEach((name, dto) ->
                assertEquals(Set.of(), validate(name, json(dto)), name + " drifted from the contract"));
    }

    @Test
    void everyProblemOfEveryCauseIsAValidProblemDetails() {
        for (ExposureCause cause : ExposureCause.values()) {
            assertEquals(Set.of(), validate("ProblemDetails", json(cause.problem("x", "param"))),
                    cause.name());
        }
    }

    // ---- SIM change: the two shapes of the answer (contract v1.1.0) -----------

    @Test
    void simChangeAnswerForANumberWithoutASimIsInTheContract() {
        SimChangeInfo noSim = SimChangeInfo.noSim("251911111111", "2026-10-01T06:00:00.390Z", "HLR_SIM_DB");
        assertEquals("{\"msisdn\":\"251911111111\",\"eventTime\":\"2026-10-01T06:00:00.390Z\","
                + "\"evidenceSource\":\"HLR_SIM_DB\",\"simAssociated\":false}", ExposureJson.write(noSim));
        assertEquals(Set.of(), validate("SimChangeInfo", json(noSim)), "the no-SIM answer drifted from the contract");
        assertEquals(noSim, ExposureJson.read(ExposureJson.write(noSim), SimChangeInfo.class).value());
    }

    @Test
    void simChangeAnswerIsOneShapeOrTheOther() throws Exception {
        String head = "{\"msisdn\":\"251911111111\",\"eventTime\":\"2026-10-01T06:00:00Z\","
                + "\"evidenceSource\":\"HLR_SIM_DB\"";
        String date = ",\"latestSimChange\":\"2026-09-01T10:00:00Z\"";
        // a bound SIM: the date, simAssociated absent (the v1.0.0 answer) or true
        assertEquals(Set.of(), validate("SimChangeInfo", json(head + date + "}")));
        assertEquals(Set.of(), validate("SimChangeInfo", json(head + date + ",\"simAssociated\":true}")));
        // no SIM ever: simAssociated false and no date
        assertEquals(Set.of(), validate("SimChangeInfo", json(head + ",\"simAssociated\":false}")));
        // anything else says nothing a caller could act on, and is not an answer
        assertFalse(validate("SimChangeInfo", json(head + "}")).isEmpty(), "neither a date nor 'no SIM'");
        assertFalse(validate("SimChangeInfo", json(head + ",\"simAssociated\":true}")).isEmpty(), "bound, no date");
        assertFalse(validate("SimChangeInfo", json(head + date + ",\"simAssociated\":false}")).isEmpty(),
                "a date for a number without a SIM");
        assertFalse(validate("SimChangeInfo", json(head + ",\"latestSimChange\":null,\"simAssociated\":false}"))
                .isEmpty(), "null is not a date");
    }

    // ---- contract 1.2.0: monitoredSince, device change, forwarding, subscription ----

    @Test
    void simChangeThirdShapeIsBoundWithNoChangeSinceMonitoredSince() throws Exception {
        SimChangeInfo monitored = SimChangeInfo.monitored("251911111111", "2026-12-01T08:00:00Z",
                "2026-12-10T06:00:00Z", "IMSI_HISTORY");
        assertEquals("{\"msisdn\":\"251911111111\",\"eventTime\":\"2026-12-10T06:00:00Z\","
                + "\"evidenceSource\":\"IMSI_HISTORY\",\"monitoredSince\":\"2026-12-01T08:00:00Z\"}",
                ExposureJson.write(monitored));
        assertEquals(Set.of(), validate("SimChangeInfo", json(monitored)));
        assertEquals(monitored, ExposureJson.read(ExposureJson.write(monitored), SimChangeInfo.class).value());
        String head = "{\"msisdn\":\"251911111111\",\"eventTime\":\"2026-10-01T06:00:00Z\","
                + "\"evidenceSource\":\"IMSI_HISTORY\"";
        String since = ",\"monitoredSince\":\"2026-09-01T10:00:00Z\"";
        assertEquals(Set.of(), validate("SimChangeInfo", json(head + since + ",\"simAssociated\":true}")));
        assertFalse(validate("SimChangeInfo", json(head + since
                + ",\"latestSimChange\":\"2026-09-01T10:00:00Z\"}")).isEmpty(), "a date and monitoredSince");
        assertFalse(validate("SimChangeInfo", json(head + since + ",\"simAssociated\":false}")).isEmpty(),
                "monitoredSince for a number without a SIM");
    }

    @Test
    void deviceChangeAnswerCarriesExactlyOneDateAndNeverTheImei() throws Exception {
        String head = "{\"msisdn\":\"251911111111\",\"eventTime\":\"2026-10-01T06:00:00Z\","
                + "\"evidenceSource\":\"IMEI_HISTORY\"";
        String changed = ",\"latestDeviceChange\":\"2026-09-01T10:00:00Z\"";
        String since = ",\"monitoredSince\":\"2026-08-01T10:00:00Z\"";
        assertEquals(Set.of(), validate("DeviceChangeInfo", json(head + changed + "}")));
        assertEquals(Set.of(), validate("DeviceChangeInfo", json(head + since + "}")));
        assertEquals(Set.of(), validate("DeviceChangeInfo", json(DeviceChangeInfo.monitored("251911111111",
                "2026-08-01T10:00:00Z", "2026-10-01T06:00:00Z", "IMEI_HISTORY"))));
        assertFalse(validate("DeviceChangeInfo", json(head + "}")).isEmpty(), "no date at all");
        assertFalse(validate("DeviceChangeInfo", json(head + changed + since + "}")).isEmpty(), "both dates");
        assertFalse(validate("DeviceChangeInfo", json(head + changed
                + ",\"imei\":\"35209900176148\"}")).isEmpty(), "the IMEI never crosses");
    }

    @Test
    void callForwardingAnswerNamesOnlyTheFourServices() throws Exception {
        String head = "{\"msisdn\":\"251911111111\",\"eventTime\":\"2026-10-01T06:00:00Z\","
                + "\"evidenceSource\":\"MAP_ATSI\",\"forwardings\":";
        for (String type : ExposureApi.FORWARDING_TYPES) {
            assertEquals(Set.of(), validate("CallForwardingInfo",
                    json(head + "[{\"type\":\"" + type + "\",\"active\":true}]}")), type);
        }
        assertFalse(validate("CallForwardingInfo", json(head + "[]}")).isEmpty(), "nothing reported is 404");
        assertFalse(validate("CallForwardingInfo", json(head + "[{\"type\":\"CONDITIONAL\",\"active\":true}]}"))
                .isEmpty(), "unknown type");
        assertFalse(validate("CallForwardingInfo", json(head + "[{\"type\":\"BUSY\"}]}")).isEmpty(),
                "active is required");
        assertFalse(validate("CallForwardingInfo", json(head
                + "[{\"type\":\"BUSY\",\"active\":true,\"forwardedToNumber\":\"251900000000\"}]}"))
                .isEmpty(), "the forwarded-to number never crosses");
    }

    @Test
    void subscriptionAnswerUsesFullDatesAndTheThreeContractTypes() throws Exception {
        String ok = "{\"msisdn\":\"251911111111\",\"subscriberSince\":\"2024-01-15\","
                + "\"numberAssignedSince\":\"2025-03-01\",\"evaluableFrom\":\"2023-01-01\","
                + "\"eventTime\":\"2026-10-01T06:00:00Z\",\"evidenceSource\":\"LAB_SUBSCRIBER\"";
        assertEquals(Set.of(), validate("SubscriptionInfo", json(ok + "}")), "contractType is optional");
        for (String type : ExposureApi.CONTRACT_TYPES) {
            assertEquals(Set.of(), validate("SubscriptionInfo", json(ok + ",\"contractType\":\"" + type + "\"}")));
        }
        assertFalse(validate("SubscriptionInfo", json(ok + ",\"contractType\":\"Business\"}")).isEmpty());
        assertFalse(validate("SubscriptionInfo", json(ok.replace("2024-01-15", "2024-01-15T00:00:00Z") + "}"))
                .isEmpty(), "a full-date, not a date-time");
        assertFalse(validate("SubscriptionInfo", json(ok.replace(",\"evaluableFrom\":\"2023-01-01\"", "") + "}"))
                .isEmpty(), "evaluableFrom is required");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"afId\":\"sas-camara\",\"msisdn\":\"251911111111\"}",
            "{\"afId\":\"sas-camara\",\"msisdn\":\"+251911111111\"}",
            "{\"afId\":\"sas-camara\",\"msisdn\":\"2519\"}",
            "{\"afId\":\"\",\"msisdn\":\"251911111111\"}",
            "{\"msisdn\":\"251911111111\"}",
    })
    void newRequestValidatorsAgreeWithTheSchema(String body) throws Exception {
        agree("DeviceChangeReq", body, DeviceChangeReq.class, ExposureRequestValidator::deviceChange);
        agree("CallForwardingReq", body, CallForwardingReq.class, ExposureRequestValidator::callForwarding);
        agree("SubscriptionReq", body, SubscriptionReq.class, ExposureRequestValidator::subscription);
    }

    // ---- closed sets agree with the document ---------------------------------

    @Test
    void causeEnumEqualsTheContractEnum() {
        Set<String> contract = new TreeSet<>();
        openapi.at("/components/schemas/ProblemDetails/properties/cause/enum")
                .forEach(n -> contract.add(n.asText()));
        Set<String> code = Arrays.stream(ExposureCause.values()).map(Enum::name)
                .collect(Collectors.toCollection(TreeSet::new));
        assertEquals(contract, code);
    }

    @Test
    void pathsAndScopesEqualTheContract() {
        Set<String> paths = new TreeSet<>();
        openapi.get("paths").fieldNames().forEachRemaining(paths::add);
        assertEquals(new TreeSet<>(List.of(ExposureApi.UE_ID_PATH, ExposureApi.MONITORING_PATH,
                ExposureApi.SIM_CHANGE_PATH, ExposureApi.DEVICE_CHANGE_PATH, ExposureApi.CALL_FORWARDING_PATH,
                ExposureApi.SUBSCRIPTION_PATH, ExposureApi.LOCATION_PATH, ExposureApi.KYC_AGE_PATH,
                ExposureApi.REDEEM_PATH)), paths);
        Set<String> scopes = new TreeSet<>();
        openapi.at("/components/securitySchemes/oAuth2ClientCredentials/flows/clientCredentials/scopes")
                .fieldNames().forEachRemaining(scopes::add);
        assertEquals(new TreeSet<>(List.of(ExposureApi.SCOPE_UE_ID, ExposureApi.SCOPE_MONITORING,
                ExposureApi.SCOPE_SIM_CHANGE, ExposureApi.SCOPE_DEVICE_CHANGE, ExposureApi.SCOPE_CALL_FORWARDING,
                ExposureApi.SCOPE_SUBSCRIPTION, ExposureApi.SCOPE_LOCATION, ExposureApi.SCOPE_KYC_AGE,
                ExposureApi.SCOPE_OPERATOR_TOKEN)), scopes);
        assertTrue(openapi.at("/servers/0/url").asText().endsWith(ExposureApi.BASE_PATH));
    }

    // ---- negative cases named by the contract review -------------------------

    @Test
    void answerWithoutGpsiIsNotAContractAnswer() throws Exception {
        assertFalse(validate("UeIdInfo", json(
                "{\"bindingObservedAt\":\"2026-10-01T05:59:58Z\",\"evidenceSource\":\"GX\"}")).isEmpty());
        assertFalse(validate("UeIdInfo", json(
                "{\"gpsi\":\"+251911111111\",\"bindingObservedAt\":\"2026-10-01T05:59:58Z\","
                        + "\"evidenceSource\":\"GX\"}")).isEmpty(), "E.164 is not a GPSI");
    }

    @Test
    void imsiCannotHideInAnAnswer() throws Exception {
        assertFalse(validate("UeIdInfo", json("{\"gpsi\":\"msisdn-251911111111\","
                + "\"bindingObservedAt\":\"2026-10-01T05:59:58Z\",\"evidenceSource\":\"GX\","
                + "\"imsi\":\"655010000000001\"}")).isEmpty());
        assertFalse(validate("SubscriberVerificationResult", json("{\"msisdn\":\"251911111111\","
                + "\"authMethod\":\"EAP-AKA\",\"authenticatedAt\":\"2026-10-01T05:59:41Z\","
                + "\"simVerified\":true,\"tokenId\":\"t\",\"imsi\":\"655010000000001\"}")).isEmpty());
    }

    @Test
    void authMethodIsOnlyWhatIsImplemented() throws Exception {
        assertFalse(validate("SubscriberVerificationResult", json("{\"msisdn\":\"251911111111\","
                + "\"authMethod\":\"EAP-AKA'\",\"authenticatedAt\":\"2026-10-01T05:59:41Z\","
                + "\"simVerified\":true,\"tokenId\":\"t\"}")).isEmpty());
    }

    @Test
    void strictJsonRefusesUnknownFieldsAndCoercions() {
        assertEquals("INVALID_ARGUMENT", ExposureJson.read(
                "{\"afId\":\"a\",\"msisdn\":\"251911111111\",\"x\":1}", SimChangeReq.class).cause());
        assertEquals("UNSUPPORTED_ADDRESS_TYPE", ExposureJson.read(
                "{\"afId\":\"a\",\"ueMacAddr\":\"00-11-22-33-44-55\"}", UeIdReq.class).cause());
        assertEquals("INVALID_ARGUMENT", ExposureJson.read(
                "{\"afId\":\"a\",\"ueIpAddr\":{\"ipv4Addr\":\"10.0.0.1\"},\"portNumber\":\"55555\","
                        + "\"observedAt\":\"2026-10-01T06:00:00Z\"}", UeIdReq.class).cause());
        assertEquals("INVALID_ARGUMENT", ExposureJson.read("not json", SimChangeReq.class).cause());
        assertEquals("INVALID_ARGUMENT", ExposureJson.read("", SimChangeReq.class).cause());
    }

    // ---- validator ⇔ schema: both accept, or both refuse ---------------------

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"afId\":\"sas-camara\",\"msisdn\":\"251911111111\"}",
            "{\"afId\":\"sas-camara\",\"msisdn\":\"+251911111111\"}",
            "{\"afId\":\"sas-camara\",\"msisdn\":\"2519\"}",
            "{\"afId\":\"sas-camara\",\"msisdn\":\"2519111111111111\"}",
            "{\"afId\":\"\",\"msisdn\":\"251911111111\"}",
            "{\"msisdn\":\"251911111111\"}",
    })
    void simChangeValidatorAgreesWithTheSchema(String body) throws Exception {
        agree("SimChangeReq", body, SimChangeReq.class, ExposureRequestValidator::simChange);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"afId\":\"a\",\"ueIpAddr\":{\"ipv4Addr\":\"10.20.30.40\"},\"portNumber\":55555,\"observedAt\":\"2026-10-01T06:00:00Z\"}",
            "{\"afId\":\"a\",\"ueIpAddr\":{\"ipv6Addr\":\"2001:db8::1\"},\"portNumber\":1,\"observedAt\":\"2026-10-01T06:00:00+03:00\"}",
            "{\"afId\":\"a\",\"ueIpAddr\":{\"ipv4Addr\":\"10.20.30.40\"},\"observedAt\":\"2026-10-01T06:00:00Z\"}",
            "{\"afId\":\"a\",\"ueIpAddr\":{\"ipv4Addr\":\"10.20.30.40\"},\"portNumber\":0,\"observedAt\":\"2026-10-01T06:00:00Z\"}",
            "{\"afId\":\"a\",\"ueIpAddr\":{\"ipv4Addr\":\"10.20.30.40\"},\"portNumber\":55555}",
            "{\"afId\":\"a\",\"ueIpAddr\":{\"ipv4Addr\":\"10.20.30.40\"},\"portNumber\":55555,\"observedAt\":\"yesterday\"}",
            "{\"afId\":\"a\",\"ueIpAddr\":{\"ipv4Addr\":\"10.20.30.400\"},\"portNumber\":55555,\"observedAt\":\"2026-10-01T06:00:00Z\"}",
            "{\"afId\":\"a\",\"ueIpAddr\":{},\"portNumber\":55555,\"observedAt\":\"2026-10-01T06:00:00Z\"}",
            "{\"afId\":\"a\",\"ueIpAddr\":{\"ipv4Addr\":\"10.0.0.1\",\"ipv6Addr\":\"::1\"},\"portNumber\":5,\"observedAt\":\"2026-10-01T06:00:00Z\"}",
    })
    void ueIdValidatorAgreesWithTheSchema(String body) throws Exception {
        agree("UeIdReq", body, UeIdReq.class, ExposureRequestValidator::ueId);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"msisdn\":\"251911111111\",\"monitoringType\":\"UE_REACHABILITY\",\"maximumNumberOfReports\":1,\"immediateRep\":true}",
            "{\"msisdn\":\"251911111111\",\"monitoringType\":\"UE_REACHABILITY\",\"addnMonTypes\":[\"LOCATION_REPORTING\"],\"locationType\":\"LAST_KNOWN_LOCATION\",\"maximumNumberOfReports\":1,\"immediateRep\":true}",
            "{\"msisdn\":\"251911111111\",\"monitoringType\":\"ROAMING_STATUS\",\"maximumNumberOfReports\":1,\"immediateRep\":true}",
            "{\"msisdn\":\"251911111111\",\"monitoringType\":\"UE_REACHABILITY\",\"maximumNumberOfReports\":2,\"immediateRep\":true}",
            "{\"msisdn\":\"251911111111\",\"monitoringType\":\"UE_REACHABILITY\",\"maximumNumberOfReports\":1,\"immediateRep\":false}",
            "{\"msisdn\":\"251911111111\",\"monitoringType\":\"UE_REACHABILITY\",\"maximumNumberOfReports\":1}",
            "{\"msisdn\":\"251911111111\",\"monitoringType\":\"UE_REACHABILITY\",\"locationType\":\"CURRENT_LOCATION\",\"maximumNumberOfReports\":1,\"immediateRep\":true}",
            "{\"msisdn\":\"251911111111\",\"monitoringType\":\"UE_REACHABILITY\",\"addnMonTypes\":[\"LOCATION_REPORTING\",\"UE_REACHABILITY\"],\"maximumNumberOfReports\":1,\"immediateRep\":true}",
    })
    void monitoringValidatorAgreesWithTheSchema(String body) throws Exception {
        agree("MonitoringEventSubscription", body, MonitoringEventSubscription.class,
                req -> ExposureRequestValidator.monitoring("sas-camara", req));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"afId\":\"a\",\"operatorToken\":\"eyJlcGsiOnsia3R5IjoiRUMi\",\"clientId\":\"bank\"}",
            "{\"afId\":\"a\",\"operatorToken\":\"short\",\"clientId\":\"bank\"}",
            "{\"afId\":\"a\",\"operatorToken\":\"eyJlcGsiOnsia3R5IjoiRUMi\"}",
    })
    void redeemValidatorAgreesWithTheSchema(String body) throws Exception {
        agree("OperatorTokenRedeemReq", body, OperatorTokenRedeemReq.class,
                ExposureRequestValidator::redeem);
    }

    private static <T> void agree(String schemaName, String body, Class<T> type,
                                  Function<T, Optional<ProblemDetails>> rule) throws Exception {
        boolean schemaOk = validate(schemaName, json(body)).isEmpty();
        ExposureOutcome<T> parsed = ExposureJson.read(body, type);
        boolean codeOk = parsed.ok() && rule.apply(parsed.value()).isEmpty();
        assertEquals(schemaOk, codeOk, "schema and validator disagree on " + body);
    }

    @Test
    void headerRules() {
        assertTrue(ExposureRequestValidator.headers("req-0001", "2500").isEmpty());
        assertFalse(ExposureRequestValidator.headers("short", "2500").isEmpty());
        assertFalse(ExposureRequestValidator.headers("req 0001 x", "2500").isEmpty());
        assertFalse(ExposureRequestValidator.headers("req-0001", "0").isEmpty());
        assertFalse(ExposureRequestValidator.headers("req-0001", "3001").isEmpty());
        assertFalse(ExposureRequestValidator.headers("req-0001", null).isEmpty());
        assertFalse(ExposureRequestValidator.headers("req-0001", "fast").isEmpty());
    }
}
