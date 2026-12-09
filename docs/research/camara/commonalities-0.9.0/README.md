# CAMARA Commonalities 0.9.0 — `CAMARA_common.yaml` snapshot

Source: https://github.com/camaraproject/Commonalities, tag `r4.4` (the release that carries Commonalities
version 0.9.0, per its CHANGELOG), file `artifacts/common/CAMARA_common.yaml`, fetched 2026-12-09.
License: Apache-2.0 (upstream), copied unchanged. NV r4.2 and SIM Swap r4.3 declare
`x-camara-commonalities: 0.9.0` and defer their generic error responses to this file.

Used for: the 429 codes. `components.responses.Generic429` allows `QUOTA_EXCEEDED` (a business quota was
exceeded) and `TOO_MANY_REQUESTS` (a rate or spike-arrest limit was reached). The gateway's per-tenant quota
answers `QUOTA_EXCEEDED`; a rate limit (per number, per source) answers `TOO_MANY_REQUESTS`.
