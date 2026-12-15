/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.kyc;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * The lab KYC table ({@code sas.ecs.lab.kyc-json}), invented for a test run: a JSON array of
 * {@code {"msisdn","birthdate","idDocument","givenName","familyName","middleNames",
 * "familyNameAtBirth","email","verified","contentLock","parentalControl"}}; only {@code msisdn}
 * is required. A table outside this format refuses the boot.
 */
public final class LabKycTable {

    public static final String PROPERTY = "sas.ecs.lab.kyc-json";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Set<String> FIELDS = Set.of("msisdn", "birthdate", "idDocument", "givenName",
            "familyName", "middleNames", "familyNameAtBirth", "email", "verified", "contentLock", "parentalControl");

    private final Map<String, KycSource.Holder> holders;

    private LabKycTable(Map<String, KycSource.Holder> holders) {
        this.holders = Map.copyOf(holders);
    }

    public KycSource source() {
        return new KycSource() {
            @Override
            public Optional<Holder> lookup(String msisdnE164) {
                return Optional.ofNullable(holders.get(msisdnE164));
            }

            @Override
            public String evidenceSource() {
                return "LAB_KYC";
            }
        };
    }

    public int size() {
        return holders.size();
    }

    public static LabKycTable parse(String json) {
        if (json == null || json.isBlank()) {
            return new LabKycTable(Map.of());
        }
        JsonNode root;
        try {
            root = MAPPER.readTree(json);
        } catch (JsonProcessingException e) {
            throw bad("is not JSON");
        }
        if (root == null || !root.isArray()) {
            throw bad("must be a JSON array");
        }
        Map<String, KycSource.Holder> out = new HashMap<>();
        for (int i = 0; i < root.size(); i++) {
            JsonNode row = root.get(i);
            String at = "row " + i + ": ";
            if (!row.isObject()) {
                throw bad(at + "must be an object");
            }
            for (var names = row.fieldNames(); names.hasNext(); ) {
                if (!FIELDS.contains(names.next())) {
                    throw bad(at + "unknown field (known: " + new TreeSet<>(FIELDS) + ")");
                }
            }
            String msisdn = row.path("msisdn").asText("");
            if (!msisdn.matches("\\+[1-9][0-9]{4,14}")) {
                throw bad(at + "msisdn must be E.164");
            }
            LocalDate birth = null;
            if (row.hasNonNull("birthdate")) {
                try {
                    birth = LocalDate.parse(row.get("birthdate").asText());
                } catch (DateTimeParseException e) {
                    throw bad(at + "birthdate must be YYYY-MM-DD");
                }
            }
            KycSource.Holder h = new KycSource.Holder(text(row, "idDocument"), text(row, "givenName"),
                    text(row, "familyName"), text(row, "middleNames"), text(row, "familyNameAtBirth"), birth,
                    text(row, "email"), row.path("verified").asBoolean(false), flag(row, "contentLock", at),
                    flag(row, "parentalControl", at));
            if (out.put(msisdn, h) != null) {
                throw bad(at + "the same msisdn appears twice");
            }
        }
        return new LabKycTable(out);
    }

    private static String text(JsonNode row, String f) {
        return row.hasNonNull(f) ? row.get(f).asText() : null;
    }

    private static Boolean flag(JsonNode row, String f, String at) {
        if (!row.hasNonNull(f)) {
            return null;
        }
        if (!row.get(f).isBoolean()) {
            throw bad(at + f + " must be true, false or absent");
        }
        return row.get(f).asBoolean();
    }

    private static IllegalStateException bad(String why) {
        return new IllegalStateException(PROPERTY + " " + why);
    }
}
