# UML plans

PlantUML sources for the login flows. Render with `plantuml -tsvg -o img docs/design/uml/0*.puml`
(or any PlantUML server / IDE plugin).

| File | Shows |
|---|---|
| `img/*.svg` | Rendered images of the diagrams below (regenerate with the command above, `-o img`) |
| `01-components.puml` | Overview sequence of all three flows, ending with the answer to the app (`loginSuccess` true or false) |
| `01b-app-login-network-numbered.puml` | Network-based login (NV 2.1 auth code), arrows 1-18; as built |
| `01c-app-login-sim-numbered.puml` | SIM-based login per the CAMARA operator-token guide (OpenID4VP + Digital Credentials), arrows 1-20; target, the SDK as built differs |
| `01d-qr-login-numbered.puml` | Desktop QR login as a bank-side pairing, arrows 1-20; target, the gateway's `/qr-session` as built differs |
| `04-device-sdk-state.puml` | Device SDK state machine shared by the three device SDKs |

Sources of truth: `docs/design/camara-nv2-device-sdk.md`, `docs/design/camara-qr-handoff.md`,
`sdk/bank-backend/README.md`. Not proven on a real handset or a real HLR; see the SDK audits.
