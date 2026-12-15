# CAMARA fraud-signal APIs: spec snapshots

Unchanged copies of the CAMARA API definitions, test definitions and changelogs that the four
fraud-signal surfaces of sas-camara implement. Upstream license: Apache-2.0. Fetched 2026-12-10.
Do not edit these files. A new upstream release goes into a new `rX.Y/` folder.

| Folder | Upstream repository, tag | API version, server path | Implemented by |
|---|---|---|---|
| `device-swap/r4.3/` | https://github.com/camaraproject/DeviceSwap, `r4.3` | 1.1.0, `/device-swap/v1` | `sas-api/.../signals/DeviceSwapResource.java` |
| `call-forwarding-signal/r4.3/` | https://github.com/camaraproject/CallForwardingSignal, `r4.3` | 0.5.0, `/call-forwarding-signal/v0.5` | `sas-api/.../signals/CallForwardingSignalResource.java` |
| `number-recycling/r3.3/` | https://github.com/camaraproject/NumberRecycling, `r3.3` | 0.3.0, `/number-recycling/v0.3` | `sas-api/.../signals/NumberRecyclingResource.java` |
| `kyc-tenure/r3.4/` | https://github.com/camaraproject/Tenure, `r3.4` | 0.3.0, `/kyc-tenure/v0.3` | `sas-api/.../signals/KycTenureResource.java` |

File names: `<api>.yaml` is `code/API_definitions/<api>.yaml`; the `.feature` files are
`code/Test_definitions/*.feature`; `CHANGELOG.md` is the repository's changelog at the tag.

Where the evidence comes from, and what each answer means, is in
[`docs/design/fraud-signal-apis.md`](../../design/fraud-signal-apis.md).
