/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.simswap;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/**
 * CAMARA SimSwap v2.2.0 {@code POST /sim-swap/v2/check} request body
 * ({@code CreateCheckSimSwap}). {@code phoneNumber} is optional and only
 * allowed with a 2-legged access token — with a user-bound (3-legged) token the
 * identifier comes from the token and an explicit number answers
 * {@code 422 UNNECESSARY_IDENTIFIER}. {@code maxAge} is the look-back window in
 * hours (spec: integer, 1..2400, default 240). Unknown properties are rejected as
 * {@code 400 INVALID_ARGUMENT}.
 *
 * <p>{@code maxAge} is kept as the raw JSON value on purpose: bound to an
 * {@code Integer}, the JSON binder would turn {@code "12"} or {@code 1.5} into a
 * number, or fail outside the CAMARA error format. The resource checks the type
 * itself ({@code 400 INVALID_ARGUMENT}) and then the range
 * ({@code 400 OUT_OF_RANGE}).</p>
 */
@JsonIgnoreProperties(ignoreUnknown = false)
public record SimSwapCheckRequest(String phoneNumber, Object maxAge) {
}
