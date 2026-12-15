/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.location;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import et.restlink.sas.model.CellIdentity;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * The lab location table ({@code sas.ecs.lab.location-json}), invented for a test run:
 * <pre>
 * {"plmn":"636-01",
 *  "cells":[{"lac":100,"cellId":1001,"latitude":9.03,"longitude":38.74,"radius":800}],
 *  "subscribers":[{"msisdn":"+251911111111","lac":100,"cellId":1001}]}
 * </pre>
 * {@code plmn} (default 636-01, the lab HLR's) completes every cell. {@code subscribers}
 * says which cell the in-memory HLR reports for a number; the live HLR is asked instead.
 * A table outside this format refuses the boot — a half-read fixture would make a test pass
 * or fail for the wrong reason.
 */
public final class LabLocationTable {

    public static final String PROPERTY = "sas.ecs.lab.location-json";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Set<String> TOP = Set.of("plmn", "cells", "subscribers");
    private static final Set<String> CELL = Set.of("lac", "cellId", "latitude", "longitude", "radius");
    private static final Set<String> SUB = Set.of("msisdn", "lac", "cellId");

    private final Map<String, CellSiteSource.Site> sites;
    private final Map<String, CellIdentity> serving;

    private LabLocationTable(Map<String, CellSiteSource.Site> sites, Map<String, CellIdentity> serving) {
        this.sites = Map.copyOf(sites);
        this.serving = Map.copyOf(serving);
    }

    public static LabLocationTable empty() {
        return new LabLocationTable(Map.of(), Map.of());
    }

    /** The cell the in-memory HLR reports for each E.164 number. */
    public Map<String, CellIdentity> serving() {
        return serving;
    }

    public CellSiteSource source() {
        Map<String, CellSiteSource.Site> table = sites;
        return new CellSiteSource() {
            @Override
            public Optional<Site> lookup(CellIdentity cell) {
                return Optional.ofNullable(table.get(cell.key()));
            }

            @Override
            public String evidenceSource() {
                return "LAB_CELL_SITES";
            }
        };
    }

    public static LabLocationTable parse(String json) {
        if (json == null || json.isBlank()) {
            return empty();
        }
        JsonNode root;
        try {
            root = MAPPER.readTree(json);
        } catch (JsonProcessingException e) {
            throw bad("is not JSON");
        }
        if (root == null || !root.isObject()) {
            throw bad("must be a JSON object");
        }
        known(root, TOP, "");
        String plmn = root.has("plmn") ? root.path("plmn").asText("") : "636-01";
        if (!plmn.matches("[0-9]{3}-[0-9]{2,3}")) {
            throw bad("plmn must be mcc-mnc, e.g. 636-01");
        }
        String mcc = plmn.substring(0, 3);
        String mnc = plmn.substring(4);
        Map<String, CellSiteSource.Site> sites = new HashMap<>();
        JsonNode cells = root.path("cells");
        for (int i = 0; i < cells.size(); i++) {
            JsonNode c = cells.get(i);
            String at = "cells[" + i + "]: ";
            known(c, CELL, at);
            CellIdentity id = cell(mcc, mnc, c, at);
            try {
                if (sites.put(id.key(), new CellSiteSource.Site(number(c, "latitude", at), number(c, "longitude", at),
                        number(c, "radius", at))) != null) {
                    throw bad(at + "the same cell appears twice");
                }
            } catch (IllegalArgumentException e) {
                throw bad(at + e.getMessage());
            }
        }
        Map<String, CellIdentity> serving = new HashMap<>();
        JsonNode subs = root.path("subscribers");
        for (int i = 0; i < subs.size(); i++) {
            JsonNode s = subs.get(i);
            String at = "subscribers[" + i + "]: ";
            known(s, SUB, at);
            String msisdn = s.path("msisdn").asText("");
            if (!msisdn.matches("\\+[1-9][0-9]{4,14}")) {
                throw bad(at + "msisdn must be E.164");
            }
            if (serving.put(msisdn, cell(mcc, mnc, s, at)) != null) {
                throw bad(at + "the same msisdn appears twice");
            }
        }
        return new LabLocationTable(sites, serving);
    }

    private static CellIdentity cell(String mcc, String mnc, JsonNode n, String at) {
        if (!n.path("lac").isIntegralNumber() || !n.path("cellId").isIntegralNumber()) {
            throw bad(at + "lac and cellId must be whole numbers");
        }
        try {
            return new CellIdentity(mcc, mnc, n.get("lac").asInt(), n.get("cellId").asInt());
        } catch (IllegalArgumentException e) {
            throw bad(at + e.getMessage());
        }
    }

    private static double number(JsonNode n, String field, String at) {
        if (!n.path(field).isNumber()) {
            throw bad(at + field + " must be a number");
        }
        return n.get(field).asDouble();
    }

    private static void known(JsonNode n, Set<String> allowed, String at) {
        if (!n.isObject()) {
            throw bad(at + "must be an object");
        }
        for (var names = n.fieldNames(); names.hasNext(); ) {
            if (!allowed.contains(names.next())) {
                throw bad(at + "unknown field (known: " + new TreeSet<>(allowed) + ")");
            }
        }
    }

    private static IllegalStateException bad(String why) {
        return new IllegalStateException(PROPERTY + " " + why);
    }

    /** For tests: the cells this table knows. */
    public List<String> cellKeys() {
        return sites.keySet().stream().sorted().toList();
    }
}
