# CAMARA Number Verification r1.3 (API v1.0.0, ICM r0.2.1)

Snapshot of `camaraproject/NumberVerification` tag `r1.3` (Apache-2.0): the OpenAPI
definition and the two Gherkin test plans, kept to implement and check the v1
surface at `/number-verification/v1` (also under `/camara`).

How v1 differs from the v2.1.x surface (`../r4.2/`), as implemented:

- Same verification and token rules (single-use, network-authenticated, bound number).
- `x-correlator` is a plain string (any printable value, up to 256 characters).
- A token bound to no phone number answers `403 INVALID_TOKEN_CONTEXT`.
- The 401 and 403 messages are the ones the r1.3 test plan asserts, verbatim.
- Scopes are the same: `number-verification:verify`,
  `number-verification:device-phone-number:read`.

Live checks: `scripts/camara-nv2-conformance.sh` section 2.1b.
