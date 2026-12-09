# Silent Auth UE SDK (iOS)

Swift Package `UESDK` — **CAMARA Number Verification v2** on iOS (silent
authorization over `NWConnection` pinned to cellular, TS.43 operator-token path,
QR claim) plus the older device-side poster for the Silent Auth SAS
`POST /session-tuple` endpoint. `URLSession` with a 3 s request/resource
timeout. Devices cannot observe the real CGNAT IP/port, so the body carries
`ts` plus an optional app-supplied `msisdn`; nulls are omitted
(`encodeIfPresent`). No authentication logic — approval happens server-side.

## Build a bank login app, step by step

This guide builds the login of a bank app on iOS with **SwiftUI** and this Swift package. The SDK's
`SilentLogin` runs the **SIM-based** login (v2) **first**: the operator's **App Clip** returns a GSMA TS.43
token, which the bank presents. It falls back to the **network-based** login (v1, the silent
`/authorize` over the cellular interface) by itself. The bank runs Number Verification and SIM Swap and
answers `loginSuccess` true or false. The guide also covers what happens when both fail (OTP) and how the
phone confirms a sign-in on a computer (QR). The app logic (`BankAPI.swift`, `LoginFlow.swift`) was compiled
against this package. The SwiftUI files need Apple's SDK and were not compiled here; build them in
Xcode first. The backend calls were run end to end against the packaged Restlink servers. The sample
needs **iOS 16** (`NavigationStack`, VisionKit scanner); the SDK itself needs iOS 14.

```
 app ─ tap ─► SDK SilentLogin                                         bank backend
   v2  open the operator's App Clip ─ user is in the App Clip ─ deep link back with a TS.43 token
       token ───────────────────────────────────► POST /api/login/operator-token
                                                     JWT bearer sub=operatortoken:… → /verify → /sim-swap
       ◄── {"loginSuccess":true|false,…}   or {"tokenUnusable":true} / no token ─► v1 below
   v1  POST /api/login/start ─► authorization URL ─► /authorize over the CELLULAR interface
       redirect to redirect_uri caught ─► code + state ─► POST /api/login/complete → /verify → /sim-swap
       ◄── {"loginSuccess":true,"session":…}  or  {"loginSuccess":false,"next":"OTP"}
   both paths unusable ─► SilentLogin.Failure ─► OTP      (computer sign-in: QR, step 5)
```

Who does what: the **app** shows the screen and runs `authorize` over cellular. The **bank backend**
keeps the PKCE verifier and state, makes every CAMARA call and decides. The **app never receives a
phone number, a CAMARA token or a verdict it could be tricked into trusting**: only the bank's
`loginSuccess` and session.

### Step 0: what you need

| | |
|---|---|
| Bank backend | the six endpoints of the [reference login backend](../bank-backend/README.md#reference-login-backend-used-by-the-android-ios-and-web-guides) |
| Gateway values | the operator's Restlink base URL and its `issuer` (discovery document); the app's tenant key for the QR claim |
| SDK | this package: Xcode → File → Add Package Dependencies… → the repository, product `UESDK` |
| Capabilities | Associated Domains with the bank's universal link (the App Clip returns there); `NSCameraUsageDescription` for the QR scanner |
| v2: the operator's App Clip | shipped by the **operator** (Apple carrier entitlements). It must return a **bare** TS.43 temporary token issued by the operator's entitlement server to the bank's return URL, with the agreed parameter names (`return_uri`, `state`, `token`, `error` by default). Until it exists pass `appClip: nil`: v2 reports `noTokenSource` and v1 runs |

### Step 1: design the login screen

One phone-number field and **one primary button**. The silent login runs only on a tap, and the
screen has four states:

| State | What the user sees | Buttons |
|---|---|---|
| idle | number field, "Sign in with my mobile number" (operator green `#078930`), the hint "Uses your mobile data for a moment. No SMS code needed." | sign in; "Signing in on a computer? Scan its QR code" |
| checking | spinner in the button, "Checking your mobile line…" (1-3 s, at most 15 s) | all disabled |
| signed in | next screen | — |
| fallback | why, in plain words | "Send me a one-time code" |

`LoginView.swift` (screen + its model; the model calls `LoginFlow`, step 2):

```swift
import SwiftUI
import UESDK

@MainActor
final class LoginModel: ObservableObject {
    enum Phase { case idle, checking, signedIn, fallback }

    @Published var phone = "+2519"
    @Published var phase = Phase.idle
    @Published var message = ""

    let flow: LoginFlow
    init(flow: LoginFlow) { self.flow = flow }

    var validPhone: Bool { phone.range(of: #"^\+[1-9][0-9]{7,14}$"#, options: .regularExpression) != nil }

    func signIn() {
        phase = .checking
        message = "Checking your mobile line…"
        Task {
            switch await flow.signIn(phone: phone) {
            case .answer(let a) where a.loginSuccess:                     // 4. the bank said true
                Keychain.save(a.session ?? "", account: "bank_session")
                phase = .signedIn
            case .answer(let a):                                          // 4. the bank said false
                fallBack(a.reason == "SIM_SWAPPED"
                         ? "Your SIM card changed recently. Confirm with a one-time code."
                         : "We could not confirm your mobile line.")
            case .deviceFailed(let code):                                 // 5. the SDK could not prove the line
                fallBack(code == "cellular_unavailable"
                         ? "Turn on mobile data, or sign in with a code instead."
                         : "We could not confirm your mobile line.")
            case .unavailable:
                fallBack("Silent sign-in is unavailable right now.")
            }
        }
    }

    private func fallBack(_ why: String) { phase = .fallback; message = why }
}

struct LoginView: View {
    @StateObject var model: LoginModel
    @State private var scanning = false

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                TextField("+251911111111", text: $model.phone)
                    .keyboardType(.phonePad)
                    .textContentType(.telephoneNumber)
                    .textFieldStyle(.roundedBorder)
                    .disabled(model.phase == .checking)

                Button(action: model.signIn) {                            // the silent sign-in button
                    HStack {
                        if model.phase == .checking { ProgressView().tint(.white) }
                        else { Image(systemName: "simcard") }
                        Text(model.phase == .checking ? "Checking…" : "Sign in with my mobile number")
                    }
                    .frame(maxWidth: .infinity, minHeight: 52)
                }
                .buttonStyle(.borderedProminent)
                .tint(Color(red: 0.03, green: 0.54, blue: 0.19))           // #078930
                .disabled(model.phase == .checking || !model.validPhone)

                Text("Uses your mobile data for a moment. No SMS code needed.")
                    .font(.footnote).foregroundStyle(.secondary)

                if !model.message.isEmpty { Text(model.message).multilineTextAlignment(.center) }
                if model.phase == .fallback {
                    NavigationLink("Send me a one-time code") { Text("Your existing OTP screen") }
                }
                Spacer()
                Button {                                                  // the phone confirms a computer sign-in
                    scanning = true
                } label: {
                    Label("Signing in on a computer? Scan its QR code", systemImage: "qrcode.viewfinder")
                }
                .disabled(model.phase == .checking)
            }
            .padding(24)
            .navigationTitle("Sign in")
            .navigationDestination(isPresented: .constant(model.phase == .signedIn)) { Text("Welcome") }
            .sheet(isPresented: $scanning) { QRScanAndConfirmView(flow: model.flow) }
        }
    }
}

/// Minimal Keychain write for the bank session (kSecClassGenericPassword).
enum Keychain {
    static func save(_ value: String, account: String) {
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                   kSecAttrAccount as String: account]
        SecItemDelete(base as CFDictionary)
        var add = base
        add[kSecValueData as String] = Data(value.utf8)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }
}
```

The QR confirmation (used in step 5) asks before anything is sent. `QRScanAndConfirmView.swift`:

```swift
import SwiftUI
import VisionKit
import UESDK

/// Scan the computer's QR code, show where the sign-in started, ask, then claim.
struct QRScanAndConfirmView: View {
    let flow: LoginFlow
    @Environment(\.dismiss) private var dismiss
    @State private var started: QrSessionClient.Initiation?
    @State private var code = ""
    @State private var busy = false
    @State private var result: String?

    var body: some View {
        NavigationStack {
            Group {
                if let result {
                    Text(result).multilineTextAlignment(.center).padding()
                } else if let started {
                    confirm(started)
                } else {
                    QRScanner { scanned in
                        Task {
                            do { started = try await flow.initiation(scanned: scanned) }
                            catch { result = "This code has expired. Refresh it on your computer." }
                        }
                    }
                }
            }
            .navigationTitle("Sign in on a computer")
            .toolbar { Button("Close") { dismiss() } }
        }
    }

    private func confirm(_ s: QrSessionClient.Initiation) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Someone is signing in to your bank account"
                 + (s.initiatorDevice.map { " on \($0)" } ?? "")
                 + (s.initiatorLocation.map { " near \($0)" } ?? "")
                 + " at \(s.createdAt).").font(.headline)
            Text("Only continue if this is you, on a computer in front of you.")
            if s.bindingCodeRequired {
                TextField("Two-digit code shown on the computer", text: $code)
                    .keyboardType(.numberPad).textFieldStyle(.roundedBorder)
            }
            Button(busy ? "Confirming…" : "Yes, it is me") {
                busy = true
                Task {
                    let r = await flow.confirm(s, bindingCode: s.bindingCodeRequired ? code : nil)
                    result = r.approved
                        ? "Done. Go back to your computer: you are signed in there."
                        : "Not confirmed (\(r.reason ?? "unknown")). Start again on your computer."
                    busy = false
                }
            }
            .buttonStyle(.borderedProminent)
            .disabled(busy || (s.bindingCodeRequired && code.range(of: #"^[0-9]{2}$"#, options: .regularExpression) == nil))
            Button("No, it was not me", role: .cancel) { dismiss() }
        }
        .padding(24)
    }
}

/// VisionKit's live scanner (iOS 16+), QR codes only; hands the first silentauth:// payload back.
struct QRScanner: UIViewControllerRepresentable {
    let onScan: (String) -> Void

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let vc = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])])
        vc.delegate = context.coordinator
        try? vc.startScanning()
        return vc
    }

    func updateUIViewController(_ vc: DataScannerViewController, context: Context) {}
    func makeCoordinator() -> Coordinator { Coordinator(onScan: onScan) }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let onScan: (String) -> Void
        private var done = false
        init(onScan: @escaping (String) -> Void) { self.onScan = onScan }

        func dataScanner(_ scanner: DataScannerViewController, didAdd items: [RecognizedItem],
                         allItems: [RecognizedItem]) {
            for case .barcode(let b) in items {
                if !done, let text = b.payloadStringValue, text.hasPrefix(QrSessionClient.payloadScheme) {
                    done = true
                    scanner.stopScanning()
                    onScan(text)
                }
            }
        }
    }
}
```

`BankApp.swift` holds the configuration values:

```swift
import SwiftUI
import UESDK

@main
struct BankApp: App {
    // The operator's App Clip (v2). Agree the URL and the parameter names with the operator;
    // the return URL is one of this app's universal links (apple-app-site-association).
    private let appClip = try? AppClipOperatorTokenSource(
        operatorURL: URL(string: "https://appclip.operator.example.et/nv")!,
        returnURL: URL(string: "https://bank.example.et/sim-token")!)

    var body: some Scene {
        WindowGroup {
            LoginView(model: LoginModel(flow: LoginFlow(
                bank: BankAPI(baseURL: URL(string: "https://api.bank.example.et")!),
                sasBaseURL: "https://sas.example.et",        // the operator's Restlink gateway
                sasIssuer: "https://sas.example.et",         // its discovery "issuer"
                appTenantKey: "replace-with-the-app-tenant-key",
                appClip: appClip)))
                .onOpenURL { url in _ = appClip?.handle(url) }   // the App Clip's callback comes back here
        }
    }
}
```

### Step 2: connect the screen to the SDK

| Product | SDK call | Where |
|---|---|---|
| Number Verification, SIM-based first (v2), network-based fallback (v1) | `SilentLogin(configuration:).run(backend)` | `LoginFlow.signIn` |
| — v2 | `AppClipOperatorTokenSource.fetchOperatorToken()` (opens the App Clip, waits for `handle(url)`) → `backend.withOperatorToken` | inside `SilentLogin`; `BankApp` forwards `.onOpenURL` |
| — v1 | `backend.startNetworkLogin` → `NumberVerification.authorize` → `backend.completeNetworkLogin` | inside `SilentLogin` |
| SIM Swap | **none on the phone**: the bank backend asks with a 2-legged token and the verified number | backend `simSwapCheck` |
| Confirm a computer sign-in (QR) | `QrSessionClient.parsePayload`, `initiation(sasBaseUrl:sessionId:apiKey:)`, `claim(…bindingCode:)` | `LoginFlow.initiation`, `LoginFlow.confirm` |

`SilentLogin` falls back to v1 when there is no App Clip source, the user comes back without a token,
the 60 s v2 budget runs out, or the bank says the token is unusable; a usable token whose verification
says "not this number" is the bank's **false**. In v1, `authorize` sends every hop over an
`NWConnection` with `requiredInterfaceType = .cellular`, even when Wi-Fi is up, and stops at the bank's
`redirect_uri` without loading it. `expectedIssuer` makes
it check the `iss` of the redirect (RFC 9207). Errors are short codes (`AuthorizationError.error`),
never the URL, the code or a number. `LoginFlow.swift`:

```swift
import Foundation
import UESDK

/// The login, without any UI: what the button and the QR screen call.
struct LoginFlow {
    let bank: BankAPI
    let sasBaseURL: String          // the operator's Restlink gateway, e.g. https://sas.example.et
    let sasIssuer: String           // the gateway's discovery "issuer"
    let appTenantKey: String?       // the app's own tenant key (QR operations only)

    /// The operator's App Clip as the SIM-based (v2) token source; nil until the operator ships one.
    let appClip: AppClipOperatorTokenSource?

    /// Sign-in: SIM-based (v2, the operator's App Clip) first, network-based (v1) as the fallback.
    /// The bank backend runs Number Verification and SIM Swap and decides.
    func signIn(phone: String) async -> LoginAnswerOrError {
        var configuration = SilentLogin.Configuration()           // mode .simThenNetwork by default
        configuration.operatorTokens = appClip                    // nil: v2 reports noTokenSource, v1 runs
        configuration.simBudget = 60                              // the user is in the App Clip meanwhile
        configuration.network.requirement = .cellular             // v1: .cellular4GPlus refuses 2G/3G
        configuration.network.expectedIssuer = sasIssuer          // v1: RFC 9207 check of the redirect
        var loginId: String?
        let backend = SilentLogin.Backend<LoginAnswer>(
            withOperatorToken: { token in                         // v2: the bank presents the token
                try await bank.operatorToken(phone: phone, token: token)
            },
            startNetworkLogin: {                                  // v1: the bank builds the URL
                let start = try await bank.start(phone: phone)
                loginId = start.loginId
                return start.authorizeUrl
            },
            completeNetworkLogin: { code, state in                // v1: the redirect's code and state
                try await bank.complete(loginId: loginId ?? "", code: code, state: state)
            })
        do {
            let r = try await SilentLogin(configuration: configuration).run(backend)
            return .answer(r.answer)                              // loginSuccess true / false
        } catch let f as SilentLogin.Failure {                    // no path could prove the line
            let code = f.networkError ?? "device_error"
            if let id = loginId { _ = try? await bank.failed(loginId: id, error: code) }
            return .deviceFailed(code)
        } catch {
            return .unavailable                                   // the bank backend could not be reached
        }
    }

    /// QR: read where the computer sign-in started (show it before anything is sent).
    func initiation(scanned: String) async throws -> QrSessionClient.Initiation {
        let id = try QrSessionClient.parsePayload(scanned)
        return try await QrSessionClient().initiation(sasBaseUrl: sasBaseURL, sessionId: id,
                                                      apiKey: appTenantKey)
    }

    /// QR: claim the computer sign-in over cellular with the two digits the user typed.
    func confirm(_ started: QrSessionClient.Initiation, bindingCode: String?) async -> (approved: Bool, reason: String?) {
        do {
            let c = try await QrSessionClient().claim(sasBaseUrl: sasBaseURL, sessionId: started.sessionId,
                                                      bearer: CellularBearer(), requirement: .cellular,
                                                      apiKey: appTenantKey, bindingCode: bindingCode)
            return (c.approved, c.fallbackReason)
        } catch {
            return (false, Self.code(of: error))
        }
    }

    /// The SDK's error as a short code (never a URL, a code or a number).
    static func code(of error: Error) -> String {
        switch error {
        case is CellularBearer.Unavailable: return "cellular_unavailable"
        case let e as AuthorizationError: return e.error         // access_denied, invalid_state, …
        case is QrSessionClient.NoSuchSession: return "no_such_session"
        default: return "network_error"
        }
    }
}

enum LoginAnswerOrError {
    case answer(LoginAnswer)          // the bank decided: look at loginSuccess
    case deviceFailed(String)         // the SDK could not prove the line: OTP
    case unavailable                  // the bank backend could not be reached: OTP
}
```

### Step 3: connect to the bank backend, and where the result comes from

**v2:** `POST /api/login/operator-token {phone, operatorToken}` → the bank calls
`nv.verifyWithOperatorToken(token, phone)` (JWT bearer `sub=operatortoken:`, then `/verify`) and answers
`loginSuccess`, or `{"tokenUnusable":true}` and the SDK runs v1.

**v1:** the "callback" is the redirect to the bank's registered `redirect_uri`, which the SDK catches.
Its `code` and `state` go to the backend at once:

1. `POST /api/login/start {"phone":"+2519…"}` → `{loginId, authorizeUrl, state}` (the app ignores
   `state`: the SDK checks it).
2. `authorize(authorizeUrl)` → `code`, `state`.
3. `POST /api/login/complete {loginId, code, state}`. The backend runs `nv.complete(code, state)`,
   then `nv.verify(token, phone)` (Number Verification, **true** when the line is the number typed),
   then `nv.clientCredentials(SCOPE_SIM_SWAP_CHECK)` + `nv.simSwapCheck(t, phone, 240)` (SIM Swap,
   **true** when the SIM changed in the last 240 hours). It answers
   `loginSuccess = verified && !swapped`.

The decision table and the whole backend are in the
[reference login backend](../bank-backend/README.md#how-the-bank-decides-true-or-false).
`BankAPI.swift` is the app's whole contract with it:

```swift
import Foundation

/// The bank backend's answer: `loginSuccess` is the only thing the app acts on.
struct LoginAnswer: Decodable {
    let loginSuccess: Bool      // true only when the bank issued a session
    let session: String?        // the bank's own session token (store it in the Keychain)
    let reason: String?         // NUMBER_NOT_VERIFIED, SIM_SWAPPED, access_denied, …
    let next: String?           // what to offer instead: "OTP"
    let tokenUnusable: Bool     // v2 only: the token could not be used, the SDK falls back to v1

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        // Anything but a JSON true is false.
        loginSuccess = (try? c.decode(Bool.self, forKey: .loginSuccess)) ?? false
        session = try? c.decode(String.self, forKey: .session)
        reason = try? c.decode(String.self, forKey: .reason)
        next = try? c.decode(String.self, forKey: .next)
        tokenUnusable = (try? c.decode(Bool.self, forKey: .tokenUnusable)) ?? false
    }

    private enum CodingKeys: String, CodingKey { case loginSuccess, session, reason, next, tokenUnusable }
}

struct LoginStart: Decodable {
    let loginId: String
    let authorizeUrl: String
}

/// The app's calls to ITS OWN bank backend. The app never calls the operator's CAMARA APIs.
struct BankAPI {
    let baseURL: URL                                  // e.g. https://api.bank.example.et

    /// v2: POST /api/login/operator-token → the answer, or nil when the token was unusable.
    func operatorToken(phone: String, token: String) async throws -> LoginAnswer? {
        let a: LoginAnswer = try await post("/api/login/operator-token", ["phone": phone, "operatorToken": token])
        return a.tokenUnusable ? nil : a
    }

    /// POST /api/login/start → {loginId, authorizeUrl}
    func start(phone: String) async throws -> LoginStart {
        try await post("/api/login/start", ["phone": phone])
    }

    /// POST /api/login/complete → {loginSuccess, session?, reason?, next?}
    func complete(loginId: String, code: String, state: String) async throws -> LoginAnswer {
        try await post("/api/login/complete", ["loginId": loginId, "code": code, "state": state])
    }

    /// POST /api/login/failed → {loginSuccess:false, reason, next}
    func failed(loginId: String, error: String) async throws -> LoginAnswer {
        try await post("/api/login/failed", ["loginId": loginId, "error": error])
    }

    private func post<T: Decodable>(_ path: String, _ body: [String: String]) async throws -> T {
        var request = URLRequest(url: baseURL.appendingPathComponent(path))
        request.httpMethod = "POST"
        request.timeoutInterval = 20
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(body)
        let (data, response) = try await URLSession.shared.data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
        return try JSONDecoder().decode(T.self, from: data)
    }
}
```

### Step 4: the bank answers true or false, the app acts on it

| Backend answer | App does |
|---|---|
| `{"loginSuccess":true,"session":"…"}` | store the session in the Keychain, show the signed-in screen |
| `{"loginSuccess":false,"reason":"SIM_SWAPPED","next":"OTP"}` | "Your SIM card changed recently…" + OTP |
| `{"loginSuccess":false,"reason":"NUMBER_NOT_VERIFIED","next":"OTP"}` | "We could not confirm your mobile line." + OTP |
| HTTP error / timeout | treat as false |

That is the `switch` in `LoginModel.signIn()`. Only `loginSuccess == true` with a session signs the
user in; `LoginAnswer` decodes anything else as false.

### Step 5: when it fails, and the QR sign-in of a computer

**On the phone, a failure goes to OTP.** `LoginFlow` reports the SDK's code to the backend
(`/api/login/failed`) and the screen offers the OTP button:

| Code | Meaning | Text for the user |
|---|---|---|
| `cellular_unavailable` | mobile data off, no SIM, airplane mode | "Turn on mobile data, or sign in with a code instead." |
| `access_denied`, `login_required` | the operator did not recognise the line (iCloud Private Relay, VPN, other SIM) | "We could not confirm your mobile line." |
| `invalid_state`, `invalid_issuer`, `invalid_response` | the redirect was not this login's answer | same; log it |
| `network_error` | timeout within the 15 s budget | same |

A phone cannot scan its own screen, so QR is how a **computer** signs in. The bank's web page shows
a QR code and two digits ([Web guide](../ue-web/README.md#build-a-bank-login-app-step-by-step)), and
the user confirms on this app:

1. `QRScanner` reads `silentauth://qr-session/<id>`.
2. `LoginFlow.initiation` → `QrSessionClient.initiation`: "Someone is signing in … on Chrome on
   Windows near Addis Ababa at … — is it you?". **"No" sends nothing.**
3. The user types the two digits shown on the computer; `LoginFlow.confirm` →
   `QrSessionClient.claim(…, bindingCode:)` over the cellular interface. The operator checks that this
   phone's line is the number the computer asked for.
4. `approved` drives the phone's own message only. **The computer is signed in only by the bank
   backend's poll** (`/api/login/qr/status` → `loginSuccess` true), never by anything the phone says.
5. A wrong or missing code burns the session (`BINDING_CODE_MISMATCH`): start again on the computer.

The QR calls carry the app's tenant key (`appTenantKey`). Give the mobile app its own tenant entry,
so that it can be rotated without touching the bank's server key.

### Step 6: test it

1. Lab: run the reference backend against the packaged Restlink servers (`docs/BUILD.md`).
2. On an iPhone with the operator's SIM: Wi-Fi on and mobile data on → silent login succeeds. Mobile
   data off → OTP. Another number → OTP. iCloud Private Relay or a VPN on → OTP (by design).
3. With the operator's App Clip: Wi-Fi only → the App Clip opens, comes back, v2 signs in
   (`path simBased`). Close the App Clip without finishing → after 60 s, v1 (`tokenSourceTimeout`).
4. QR: the bank's web login on a computer, scan, type the two digits, "Yes" → the computer is signed
   in. Wrong code → refused. "No" → nothing is sent.
5. Production values: the real gateway URL and issuer, the app tenant key, `expectedIssuer` set,
   `allowInsecureHTTPForLab` off.

## SIM-based first, network fallback (SilentLogin, App Clip)

`SilentLogin` runs one login that tries CAMARA Number Verification **SIM-based (v2)** first and
**network-based (v1)** second. SIM-based means a GSMA TS.43 temporary token ("operator token"): the
app gets it, hands it to the **bank backend**, and the backend presents it to the gateway (JWT bearer
`sub=operatortoken:<token>` or CIBA `login_hint=operatortoken:<token>`). The token never goes into a
URL the device sends. Network-based is the silent `/authorize` over mobile data from the guide above.

```
 mode SIM_THEN_NETWORK (default)
   token source set? ─► fetchOperatorToken() within simBudget (60 s) ─► non-blank?
     ─► backend.withOperatorToken(token) ─► answer ........................... path SIM_BASED
   no source / no token / source threw / budget over / backend says "unusable"
     ─► backend.startNetworkLogin() ─► NumberVerification.authorize(url) over cellular
     ─► backend.completeNetworkLogin(code, state) ─► answer ........ path NETWORK (+ simReason)
   network path failed ─► SilentLogin.Failure(simReason, networkError) ─► OTP / passkey
 NETWORK_ONLY: the source is never asked.   SIM_ONLY: the network path never runs.
```

```swift
import UESDK

let tokens = try AppClipOperatorTokenSource(
    operatorURL: URL(string: "https://clip.operator.example/nv?channel=bank")!,   // from the operator
    returnURL: URL(string: "https://bank.example/silent-auth/return")!)          // the bank app's universal link

var configuration = SilentLogin.Configuration()          // mode .simThenNetwork, simBudget 60 s
configuration.operatorTokens = tokens
configuration.network.requirement = .cellular
configuration.network.expectedIssuer = "https://sas.example.et"

let backend = SilentLogin.Backend<LoginAnswer>(
    withOperatorToken: { token in try await bankAPI.loginWithOperatorToken(token) },  // nil = unusable
    startNetworkLogin: { try await bankAPI.startLogin(phone: phone).authorizationUrl },
    completeNetworkLogin: { code, state in try await bankAPI.completeLogin(code: code, state: state) })

do {
    let result = try await SilentLogin(configuration: configuration).run(backend)
    show(result.answer)                       // the bank's loginSuccess; result.path says which way
} catch let failed as SilentLogin.Failure {
    offerOTP(sim: failed.simReason?.rawValue, network: failed.networkError)
} catch {
    offerOTP(sim: nil, network: "bank_unreachable")   // the bank backend threw: no fallback
}
```

And in the SwiftUI app, hand every incoming URL to the source:

```swift
WindowGroup { LoginView() }
    .onOpenURL { _ = tokens.handle($0) }
    .onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { activity in
        if let url = activity.webpageURL { _ = tokens.handle(url) }
    }
```

**The backend adapter.** `Backend` is a struct of three closures, generic in the bank's answer, so the
app wires the client it already has without declaring a conforming type. `withOperatorToken` returns
the bank's answer — a `false` verdict ("not this number") is an answer and ends the call on the
SIM-based path — or **nil when the token could not be redeemed** (expired, already used, refused by the
gateway); only nil starts the network path. On the reference backend this is
`NumberVerificationBackend.verifyWithOperatorToken(token, phone)` (`sdk/bank-backend`), which answers
`null` for an unusable token. A thrown error from any of the three closures ends the call with that
error, unchanged: the network path would need the same backend. `Answer` must not be optional.

**Reason codes.** `result.simReason` / `Failure.simReason` (same strings in every SDK):

| Code | Meaning |
|---|---|
| `no_token_source` | no `operatorTokens` configured |
| `no_token` | the source returned nil or a blank token (on iOS: the App Clip answered `error`, or iOS could not open the operator URL) |
| `token_source_failed` | the source threw |
| `token_source_timeout` | no answer within `simBudget` (on iOS also: the user came back without the App Clip returning); the source is cancelled and a late token dropped, even if it ignores cancellation |
| `token_unusable` | the bank backend could not redeem the token |

`Failure.networkError` is the network path's code, the same strings as the Android SDK:
`cellular_unavailable`, `timeout` (the network path's 15 s budget ran out), `invalid_authorize_url`
(the backend's URL breaks a request rule), `network_error` (any other transport failure), or the
authorization server's code unchanged (`access_denied`, `login_required`, `invalid_state`,
`invalid_issuer`, `invalid_response`, …); nil in `SIM_ONLY`. Android's `no_answer` (the backend's
completion returned nothing) cannot happen here: `completeNetworkLogin` returns a non-optional
`Answer`. The token reaches `withOperatorToken` exactly as the source returned it (blank means
`no_token`; it is not trimmed).
`simReason` is nil in `NETWORK_ONLY`. Cancelling the task ends the call with `CancellationError`, never
with the other path. `configuration.network.operatorTokens` is ignored: the network path never sends a
token of its own. Nothing is logged; `description` and `Mirror` of `Result` and `Failure` carry the path
and the codes only — no token, code, state or answer.

### The operator's App Clip (`AppClipOperatorTokenSource`)

On iOS the token can only come from the **operator**:

- **Who ships it.** The operator, as an App Clip inside its own app, with Apple carrier entitlements
  that let it ask the operator's entitlement server for a token (iOS 18.6 or later in the one published
  implementation). The bank ships nothing of it; nothing in this package obtains a token by itself.
- **What it must return.** A **bare** TS.43 temporary token issued by the operator's entitlement
  server, which the bank backend presents as `operatortoken:<token>`. Not a token encrypted for an
  aggregator: the gateway cannot redeem that one and the call ends `token_unusable`.
- **The exchange.** The source opens `operatorURL` with `return_uri=<returnURL>&state=<random>`
  appended (the operator URL's own query is kept, everything percent-encoded; `state` is 32 random
  bytes, base64url, new per call). The App Clip returns to `returnURL` with the same `state` and
  `token=<token>`, or with `error=<code>`. Agree the four names with the operator; the defaults are
  `return_uri`, `state`, `token`, `error` (`ParameterNames`).
- **What is accepted.** `handle(_:)` takes only a URL with `returnURL`'s scheme, host and path whose
  `state` equals the pending one (compared in constant time) and whose token is non-blank and at most
  4096 bytes. An `error` parameter ends the request with nil. A repeated `state` or `token`, a wrong
  state, host or path, or a missing token returns false and changes nothing. One request at a time: a
  new fetch ends the previous one with nil, and a cancelled one takes no late callback.
- **Not silent.** The user leaves the bank app for the App Clip card and comes back through the
  universal link. That is why `simBudget` is 60 s on iOS. Both URLs must be https; `returnURL` must be
  a universal link of the bank app (its AASA file must list the path).
- **Not proven.** No operator App Clip exists for this project yet, and the `UIApplication.open`
  default and the round trip have not run on a device. The logic is tested on Linux with an injected
  `open`.

### The operator's App Clip: `AppClipTokenResponder`

The other half of the exchange, for the **operator's** App Clip. It reads the invocation the bank
app's `AppClipOperatorTokenSource` opened, asks the operator's own token client, and opens the bank's
return URL with the answer.

```
 iOS ──NSUserActivity (browsing web, webpageURL)──► App Clip
       https://clip.operator.example/nv?channel=bank&return_uri=<bank return URL>&state=<bank state>
 responder.invocation(from:)  ─► refused? open NOTHING, ask for no token
 token closure (operator's carrier-token / TS.43 client)
   token      ─► open <return URL>?state=<same>&token=<token>
   nil/blank  ─► open <return URL>?state=<same>&error=access_denied
   throws / longer than 4096 bytes ─► open <return URL>?state=<same>&error=server_error
```

What the operator wires:

1. **The App Clip experience.** An App Clip experience (App Store Connect) for the invocation URL
   prefix the banks are given (`https://clip.operator.example/nv`), and the `appclips` entry for the
   App Clip in the Associated Domains (AASA) file on that host, with the App Clip's
   `com.apple.developer.associated-domains` entitlement listing `appclips:clip.operator.example`.
2. **The allow-list.** Every bank's registered return URL (https, a host, no userinfo, no fragment).
   `return_uri` must equal one entry: scheme and host without case, the port with 443 filled in, path
   and query byte for byte — `/sa/return/x`, `/sa/returnx`, `bank.example.evil.example` or an extra
   query are refused (RFC 9700 §2.1, exact matching). Each bank's return URL must itself be a
   universal link of the bank app, or iOS opens it in Safari and the bank app never sees the token.
3. **The token closure.** The operator's own client of its entitlement server; it returns the
   **bare** temporary token the bank backend presents as `operatortoken:<token>`, nil when there is
   none, or throws. The responder never logs it and sends it only to an allowed URL.
4. **The parameter names**, the same `ParameterNames` the banks use (defaults `return_uri`, `state`,
   `token`, `error`).

```swift
import SwiftUI
import UESDK

@main
struct OperatorClip: App {
    let responder = try! AppClipTokenResponder(
        allowedReturnURLs: [URL(string: "https://bank.example/silent-auth/return")!],
        open: { url in await UIApplication.shared.open(url) })

    var body: some Scene {
        WindowGroup { ClipView() }
            .onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { activity in
                Task {
                    let outcome = await responder.respond(to: activity,
                                                          token: { try await carrierTokens.temporaryToken() })   // the operator's own client
                    // outcome.kind: token / access_denied / server_error / refused (nothing opened)
                }
            }
    }
}
```

Refused, with nothing opened: `return_uri` missing, not https, not on the list, with userinfo or a
fragment; `state` missing, not base64url (RFC 4648 §5 alphabet, no padding) or longer than 128
characters; **any** query parameter given twice; an invocation URL that is not https; an
`NSUserActivity` that is not `NSUserActivityTypeBrowsingWeb` or has no URL. Redirecting anywhere else
would turn the App Clip into an open redirector carrying a subscriber's token (RFC 9700 §4.11.1). The
error codes are the OAuth 2.0 ones (`access_denied`, `server_error`); the bank's source treats every
error as "no token" and `SilentLogin` goes on with the network path at once (`no_token`). `state` is
echoed unchanged; the bank checks it. `Invocation` and `Outcome` print the return host and the
outcome only, never the state or the token.

**Tested here.** `AppClipTokenResponderTests` (every rule), `AppClipRoundTripTests` (source ↔
responder ↔ `SilentLogin`: the token reaches the bank; wrong allow-list → nothing sent →
`token_source_timeout` → v1; `access_denied` / `server_error` → `no_token` → v1 at once; a forged
`state` on the way back is ignored by the bank app; an unredeemable token → `token_unusable` → v1),
and end to end against the packaged servers with `scripts/ios-appclip-e2e.sh` (the token closure
fetches a lab operator token from sas-ecs, the reference bank backend presents it to sas-camara):
path `SIM_BASED`, `loginSuccess` true; an unusable token → the bank answers `tokenUnusable` → v1,
which on Linux stops at `cellular_unavailable`.

**Device test list** (only real hardware proves these):

1. The App Clip card appears when the bank app opens the operator URL (App Clip experience + AASA
   `appclips` entry live), on iOS 18.6 or later with the carrier entitlement.
2. `onContinueUserActivity(NSUserActivityTypeBrowsingWeb)` delivers `webpageURL` with the bank's
   `return_uri` and `state` intact (percent-encoding preserved) on first launch and on a warm launch.
3. The operator's carrier-token client returns a bare temporary token that the gateway redeems
   (`SIM_BASED`, `loginSuccess` true on the bank's real backend).
4. `UIApplication.shared.open(<return URL>)` from the App Clip lands in the bank app's `onOpenURL` /
   universal-link handler, not in Safari (the bank's AASA lists the return path); `outcome.opened` true.
5. With the bank app not installed, the return URL opens in Safari: nothing is consumed and the token
   sits only in that Safari history entry — confirm the operator accepts that, or require the bank
   app's presence before invoking.
6. A return URL that is not on the allow-list (edit the invocation by hand from Notes/Messages):
   the App Clip opens nothing and does not call the operator's token client.
7. The user dismisses the App Clip card, or leaves the App Clip before it answers: the bank app's
   `SilentLogin` ends `token_source_timeout` after `simBudget` and runs v1.
8. The operator's client fails (airplane mode inside the App Clip): `error=server_error` returns at
   once and the bank app goes on with v1 (`no_token`) without waiting out the budget.
9. Relaunching the App Clip from the App Library re-delivers the previous invocation URL: the bank
   app's source has no pending request with that state and ignores the callback.

## CAMARA Number Verification v2 (reference)

The device half of NV v2: carry the bank backend's OIDC authorization request
(`prompt=none`, PKCE S256) over the **cellular interface** and hand the code back.
The backend redeems it and calls `POST /number-verification/v2/verify`, and that
answer is the verdict. Design and evidence:
[`../../docs/design/camara-nv2-device-sdk.md`](../../docs/design/camara-nv2-device-sdk.md).

```swift
var configuration = NumberVerification.Configuration()
configuration.requirement = .cellular              // or .cellular4GPlus
configuration.expectedIssuer = "https://sas.example.et"   // optional: RFC 9207 iss check
do {
    let result = try await NumberVerification(configuration: configuration)
        .authorize(authorizeURLFromBackend)
    try await backend.send(code: result.code, state: result.state)   // never log it
} catch {
    // CellularBearer.Unavailable / AuthorizationError / transport: OTP or passkey
}
```

**How the request is pinned.** `URLSession` cannot pin an interface:
`URLSessionConfiguration` has no `requiredInterfaceType`. A BSD `bind()` to a fixed
local address cannot work either, because the cellular address comes from the PGW
and changes. `CellularHTTPClient` sends each hop over **`NWConnection`** with
`NWParameters.requiredInterfaceType = .cellular` and
`prohibitedInterfaceTypes = [.wifi, .wiredEthernet]`. TLS uses Network.framework
defaults (system trust, SNI) with a TLS 1.2 floor. If there is no cellular path the
connection goes `.waiting` and the SDK stops at once (`TransportError.cellularUnavailable`).
It then uses the operator token if one is configured, and otherwise throws
`CellularBearer.Unavailable`.

The request is validated first (https, `response_type=code`, PKCE `S256`,
`prompt=none`, `state`, `scope`, `client_id`, absolute `redirect_uri`, no repeated
parameter). Redirects are followed on the same interface (max 10), the
`redirect_uri` is caught and never loaded, and `state` is checked in constant time.
Timeouts: 5 s per hop, one retry on a transport error, 15 s total.

Cancelling the `Task` that runs `authorize` stops it: no further hop or retry is
sent and the connection in flight is cancelled.

Privacy: nothing is logged. Descriptions are safe to log: `AuthorizationResult`
redacts the code, `AuthorizeURL` prints scheme, host and port only, `HTTPHead`
prints the status, `TupleSnapshot` says which fields are set, and
`AuthorizationError.error` is always a short code (a redirect whose `error` is free
text is reported as `invalid_response`). `AuthorizationError.serverDescription` is
the server's own text; log it only if you mean to.

Audit of this SDK against CAMARA r4.2 and against the Android SDK, with the list of
tests still to run on a handset:
[`../../docs/design/ios-sdk-audit-2026-12.md`](../../docs/design/ios-sdk-audit-2026-12.md).

### SIM-based verification on iOS: what an app can and cannot do

CAMARA Number Verification r4.2 lets the *backend* present a GSMA TS.43 temporary
token (CIBA `login_hint=operatortoken:…` or a JWT-bearer assertion) and says that
how the app gets that token is out of scope of the API. On iOS, today:

| | |
|---|---|
| **A third-party app cannot get the token by itself.** | Apple's CoreTelephony reference lists no call that runs EAP-AKA against the SIM, talks to an entitlement server, or returns a TS.43 / operator token. CAMARA's own guide for obtaining the token is scoped to Android. |
| **What exists is an operator deliverable.** | The one published iOS implementation (Aduna) needs iOS 18.6 or later, an **operator** app holding Apple carrier entitlements, and an App Clip inside that app; the bank's app opens the operator's link, the user leaves the app, and control comes back through a deep link. It is not silent. |
| **What this SDK offers (2026-12-09).** | `AppClipOperatorTokenSource`: opens the operator's App Clip URL with a return URI and a random `state`, and takes the token back from the bank app's universal link (`handle(_:)`). `SilentLogin` gives that token to the **bank backend**, which presents it to the gateway (JWT bearer or CIBA); the device never puts it in a URL. The operator must build the App Clip and return a bare TS.43 temporary token; until one does, the source has nothing to open. The older seam (`NumberVerification.Configuration.operatorTokens`, `login_hint=operatortoken:` on `/authorize`) stays deprecated. See "SIM-based first, network fallback" above. |
| **What to build on meanwhile.** | `SilentLogin` with mode `.networkOnly`, or `.simThenNetwork` with no token source (it falls back at once, `no_token_source`), and OTP / passkey as the fallback. The network path is expected to fail, by design, on Wi-Fi-only devices, with mobile data off, behind iCloud Private Relay or a VPN, and when the number typed belongs to the other SIM. |

Sources and the exact wording of each claim are in section 6 of the audit; what was added on
2026-12-09 is in its last section.

### Hardening of the authorization path (2026-12-10)

- **No downgrade.** `allowInsecureHTTPForLab` admits an `http` first URL and `http` →
  `http` hops only; once a chain is on https a hop to `http` is refused
  (`invalid_response`) and not loaded.
- **Request shape.** Userinfo and a fragment in the authorization URL or in
  `redirect_uri` throw `AuthorizeURL.Invalid` before anything is sent; a redirect hop
  with userinfo is `invalid_response`.
- **Callback matching.** Scheme and host (letter case ignored), effective port and path
  must match `redirect_uri`: `https://bank/cb` and `https://bank:443/cb` are the same
  callback; another path, host or port is not.
- **Issuer.** `Configuration.expectedIssuer`: the callback, success and error, must carry
  `iss` equal to it (RFC 9207 §2.4, simple string comparison); missing or different is
  `AuthorizationError.invalidIssuer` and the code is never returned. Not set: ignored.
- **State on errors.** An error redirect without this request's `state` is
  `invalid_state`.
- **Clock and budget.** The budget runs on `DispatchTime` (system uptime), so a
  wall-clock step neither ends nor stretches a call. The `OperatorTokenSource` is raced
  against what is left of the budget: on expiry its task is cancelled, nothing is sent,
  and the call ends with `TransportError.timedOut`. The default-route probe (up to
  0.25 s) runs on a global queue, raced against the budget, so it no longer blocks the
  caller's task; when the budget ends first the bearer is reported as `.unknown`.
- **Operator token (deprecated).** `Configuration.operatorTokens` and
  `AuthorizeURL.withOperatorToken(_:)` are deprecated: the token belongs on the bank
  backend (CIBA `login_hint` or the JWT bearer grant, `sdk/bank-backend`). Behaviour is
  unchanged, except that a gateway answering that path with `invalid_request` is
  reported as `AuthorizationError.operatorTokenNotAccepted`: fall back.
- **One Location.** An answer with two different `Location` headers is refused
  (`invalid_response`; `HTTPHead.ambiguousLocation`).
- **Reflection.** `AuthorizationResult` is `CustomReflectable`: `Mirror` and `dump()`
  show `<redacted>` for the code, as `description` already did.
- **Host allow-list.** `Configuration.allowedRedirectHosts` (no default): every redirect
  hop must go to a listed host (exact, letter case ignored), or `invalid_response` and
  the hop is not loaded. Not set: any host, as before.

## SPM usage (session tuple, pre-v2)

```swift
// Package.swift
.package(name: "UESDK", path: "../sdk/ue-ios")   // path to this directory
// target dependency: .product(name: "UESDK", package: "UESDK")
```

```swift
import UESDK

let client = SessionTupleClient(
    baseUrl: "https://sas.example.et", // HTTPS in production
    apiKey: "bank-tenant-key")         // X-Api-Key, optional
let status = try await client.send(msisdn: "+251911111111")
if status != 200 {
    // non-fatal for login: SAS falls back to OTP/TOTP path
}
```

Request produced:

```
POST /session-tuple
Content-Type: application/json
X-Api-Key: <key>

{"ts":1724200000000,"msisdn":"+251911111111"}
```

## Logging in over the mobile network (4G/5G)

**The part the CAMARA blog posts get wrong.** `URLSessionConfiguration` has **no**
`requiredInterfaceType` — its only interface-related properties are
`allowsCellularAccess`, `allowsExpensiveNetworkAccess`,
`allowsConstrainedNetworkAccess` and `allowsUltraConstrainedNetworkAccess`, and
those *permit* cellular rather than *prefer* it. The
`requiredInterfaceType` / `prohibitedInterfaceTypes` API is on **`NWParameters`**
(Network.framework) and binds `NWConnection` sockets, not `URLSession` tasks. So
this SDK does the two things iOS actually allows:

```swift
// 1) Observe the bearer and fail closed when it is not cellular.
let bearer = CellularBearer()                     // NWPathMonitor + CoreTelephony
guard (try? bearer.check(.cellular4GPlus)) != nil else {
    return loginWithOtp()                          // never send a Wi-Fi tuple
}

// 2) Post the tuple with a configuration that will not stall on cellular.
let client = SessionTupleClient(
    baseUrl: sasBaseUrl, apiKey: apiKey, timeout: 3,
    configuration: CellularBearer.cellularSessionConfiguration(timeout: 3),
    bearer: bearer, requirement: .cellular4GPlus)

let status = try await client.send(msisdn: claimedMsisdn)   // throws .Unavailable
```

`allowsExpensiveNetworkAccess` / `allowsConstrainedNetworkAccess` matter: iOS
counts the radio as an expensive/constrained interface, so under Low Data Mode a
plain session can *defer* the call and the 3 s SAS budget becomes a timeout.

**If you truly must pin the socket** (iOS 14+), open it yourself:

```swift
let params = NWParameters.tcp
params.requiredInterfaceType = .cellular          // NWParameters, NOT URLSession
params.prohibitedInterfaceTypes = [.wifi]
let conn = NWConnection(to: .hostPort(host: host, port: portNumber), using: params)
```

…then speak HTTP/1.1 over it (TLS via `NWParameters(tls:)`) — which is why it is
not the default here: hand-rolled HTTP on a login path is a worse risk than the
Wi-Fi it avoids. Two further iOS realities to design around:

- **Redirect flow**: `ASWebAuthenticationSession` / a `SFSafariViewController`
  tab is another process; nothing in your app can force its route. Use the
  one-shot / direct-API flow when you need the bearer to be yours.
- **iCloud Private Relay** rewrites the egress address to an Apple relay IP,
  which the PGW cannot map to a subscriber; enterprise configs disable the
  relay for the app. Wi-Fi Assist can also silently move you *off* cellular.
- **Dual SIM**: the request leaves on the line that carries data. If the user
  typed the other line's number the verdict is a correct `false`. The SDK
  declares the radio of the data line (`dataServiceIdentifier`), not the best
  radio of the two; it cannot choose the line.
- **VPN**: a default path that runs through a tunnel over mobile data is not
  declared as a cellular bearer (`CellularBearer.accessTech()` answers
  `UNKNOWN`), and a path that may also use Wi-Fi is named `WIFI`.

`NETWORK_TYPE_IWLAN` / Wi-Fi calling is reported as `WIFI`, and an unread radio
stays `GS_2G3G` (MAP-verifiable) — the SDK never guesses `LTE`/`NR`.

## Test


```bash
swift test   # requires the Swift toolchain (macOS/Linux)

# Linux CI without a local toolchain (verified 2026-12-10: 199 run, 5 skipped, 0 failures):
docker run --rm --user $(id -u):$(id -g) -e HOME=/tmp -v "$PWD":/w -w /w swift:5.10-jammy swift test
```

What the Linux run does and does not prove:

- `URLSession` comes from `FoundationNetworking`; the unpinned exchanges
  (`BoundedSession`) are the same code on both platforms. 3 tests that pin Apple's
  `JSONEncoder` key order are skipped.
- The request/response logic of the pinned client (`HTTPExchange`: timeout, answer
  limit, release of the connection, cancellation) runs against a scripted
  connection.
- **`CellularHTTPClient`, its `NWConnection` adapter, the `NWPathMonitor` probe and
  the CoreTelephony read are compiled out** (`#if canImport`). They have never been
  built with Apple's SDK from this repository. Run `swift build` and `swift test` on
  macOS and the device list in the audit before relying on them.

## Notes

- **ATS/HTTPS:** App Transport Security blocks cleartext HTTP for `URLSession`
  only. Apple's documentation states that it does not apply to the Network
  framework, so the cellular-pinned QR claim (`CellularHTTPClient`) would send
  an `http://` base URL in clear, API key included. Since 2026-12-10
  `NumberVerification`, `QrSessionClient` and `SessionTupleClient` all refuse
  `http` unless `allowInsecureHTTPForLab` is set (audit, P8; see "Transport
  rules" below).
- `QrSessionClient.claim` / `status` accept only a UUID as `sessionId`
  (`InvalidPayload` otherwise), keep at most 64 KiB of an answer - a longer one
  reads as "no verdict" - and honour `QrSessionClient(timeout:)` on every path.
- `SessionTupleClient` with a base URL that is not a URL throws
  `URLError(.badURL)` from `send`, and one the transport rules refuse throws
  `QrSessionClient.UnusableBaseURL`; it does not stop the app.
- A failed/missing tuple is expected on Wi-Fi/no-binding devices; treat as
  "fall back", never retry-storm the endpoint.
- Privacy: pass `msisdn` only if your app owns it; keep it off any UI per
  project privacy rule.


## Desktop → phone QR hand-off (CAMARA NV v2)

A desktop login has no SIM, so the IP-match path cannot help the person sitting
at it. The bank renders a QR code; the phone scans it and claims the session.

```swift
// The claim blocks; call it from a Task, not the main actor's synchronous path.
let qr = QrSessionClient()
let sessionId = try QrSessionClient.parsePayload(scanned)   // refuses anything not a UUID

let verdict = try await qr.claim(
    sasBaseUrl: "https://sas.example.et",
    sessionId: sessionId,
    bearer: CellularBearer(),          // observed bearer, reported on refusal
    requirement: .cellular,
    operatorToken: nil                 // GSMA TS.43 temporary token, Wi-Fi variant
)

if verdict.approved {
    // the bank may complete the desktop login
} else {
    // verdict.fallbackReason is set — fall back to OTP / passkey / push
}
```

iOS cannot pin a `URLSession` to an interface: `requiredInterfaceType` lives on
`NWParameters`, not `URLSessionConfiguration`. Since 2026-10-14 the claim is
therefore sent through `CellularHTTPClient` (`NWConnection`,
`requiredInterfaceType = .cellular`). It leaves on cellular **even while Wi-Fi is
the default route**, or it throws `CellularBearer.Unavailable`. Pass
`QrSessionClient(transport: nil)` to get the old observe-and-fail-closed gate.

### Before the claim: "was this you?" (2026-12-10)

A QR code can be relayed: an attacker opens the session on their own desktop
and gets the victim to scan it (RFC 10027 §4). Two checks close most of that
gap, and both need the app:

```swift
let started: QrSessionClient.Initiation
do {
    // No API key: the id is enough. Nothing changes on the server.
    started = try await qr.initiation(sasBaseUrl: "https://sas.example.et", sessionId: sessionId)
} catch is QrSessionClient.NoSuchSession {
    return showExpired()           // unknown, expired or already claimed: do not claim
}                                  // any other error: do not claim either

// Ask the user, as plain text:
//   "Sign-in to <your service> on <started.initiatorDevice ?? …>
//    near <started.initiatorLocation ?? …> at <started.createdAt> — was this you?"
// "No" means: do not claim. Offer "report this" instead.
guard userConfirmed else { return }

let typed = started.bindingCodeRequired ? await askForTheTwoDigits() : nil
let verdict = try await qr.claim(sasBaseUrl: "https://sas.example.et", sessionId: sessionId,
                                 bearer: CellularBearer(), bindingCode: typed)
```

- `initiation` reads only a 200 answer about this very session, as strict JSON
  (no member twice); `createdAt` must be RFC 3339, `expiresInSeconds` a whole
  number, `bindingCodeRequired` a boolean; `initiatorDevice` /
  `initiatorLocation` are nil or 1-64 characters with no control,
  line-separator or bidirectional-formatting character and no `<` `>`. A 404 is
  `NoSuchSession`; every other answer is `UnusableInitiation`, never a default.
- The binding code is **typed by the user** from the desktop screen. Never read
  it from the QR (it is not there). `claim` throws `InvalidBindingCode` for
  anything but exactly two ASCII digits, before sending. A wrong or missing code
  consumes the session; the verdict is `verified == false`, reason
  `BINDING_CODE_MISMATCH` — start a new sign-in.

### Transport rules of `QrSessionClient` and `SessionTupleClient` (2026-12-10)

- The base URL must be `https://`; plain `http://` only with
  `allowInsecureHTTPForLab: true` (both initialisers; lab only). A base URL with
  a query, a fragment or userinfo is refused in every mode
  (`QrSessionClient.UnusableBaseURL`, before any request). ATS does not cover the
  pinned claim, so this check is the only one.
- Redirects are never followed: the `URLSession` delegate answers nil to
  `willPerformHTTPRedirection`, and a 3xx answer is an error, never a verdict or
  a status. The pinned path writes HTTP/1.1 itself and follows nothing.

## App Clip (no bank app installed)

An App Clip runs the native, cellular-pinned code above without the user
installing the bank app. App Clip rules checked against Apple's documentation:

- Network.framework and `URLSession` are allowed, but BSD/POSIX sockets are not.
- CoreTelephony is allowed, except eSIM provisioning.
- There is no background work.
- `identifierForVendor` is empty.
- Face ID is not available; Touch ID via LocalAuthentication is.
- Size limit: 10 MB (iOS 15), 15 MB (iOS 16), 100 MB (iOS 17+, digital invocations only).
  This SDK is a few hundred KB with no dependencies.

How the session reaches the App Clip:

| User is on | The bank shows | iOS hands the App Clip |
|---|---|---|
| a desktop | a QR code of `https://clip.bank.example/s/<session id>` | that URL, after the camera scan + one tap on the card |
| the iPhone itself (cannot scan its own screen) | the same link as a button / Safari App Clip card (`appClipBannerTag()` in `ue-sdk-web`) | that URL, after one tap on the card |

```swift
// SwiftUI App Clip
.onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { activity in
    Task {
        do {
            let invocation = try AppClipInvocation.parse(activity, allowedHosts: ["clip.bank.example"])
            let verdict = try await QrSessionClient().claim(
                sasBaseUrl: "https://sas.example.et", sessionId: invocation.sessionId,
                bearer: CellularBearer())
            // show done / fallback; the bank page polls the verdict
        } catch {
            // AppClipInvocation.Refused, CellularBearer.Unavailable, …: fallback
        }
    }
}
```

`AppClipInvocation` accepts only `https` on the bank's listed hosts, with the session
UUID in the last path segment or `?session=` / `?s=`. A look-alike domain or an
ambiguous URL is refused.

Two iOS behaviours to plan for:

- From the App Library or Spotlight, iOS relaunches with the **previous** URL. That
  session is already claimed or expired, so the claim comes back not approved.
- From a notification or the App Switcher there is no URL at all. Start again from
  the bank's page.

iOS never opens an App Clip silently: one tap on the card is always required.

Not yet proven: an App Clip build on a real device. Still to do on the bank side:
App Clip target, `appclips:` Associated Domains, AASA file, App Clip experience in
App Store Connect. Still to do on the server: show who is asking before the claim
(anti-hijack).

Design and verification: `docs/design/camara-qr-handoff.md`.

## License

Dual-licensed — **pick exactly one** (full terms: [`LICENSE.md`](../../LICENSE.md)).

`SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Silent-Auth-Operator-1.0`

| Edition | Terms |
|---|---|
| **Community** | **AGPL-3.0-or-later** — free to use, modify and redistribute; copyleft, and AGPL §13 also bites when you host it as a service. No SLA, no support, no warranty, no trademark rights in Restlink. |
| **Operator** | **Proprietary, owner-held.** Production rights without copyleft, private builds, **a permissive (Apache-2.0/MIT) SDK option** for apps that cannot carry AGPL, L1/L2 SLA and integration engineering. Terms per deployment via Restlink. |

The lab / dev profile of this component accepts plain HTTP and mock transports on purpose. Neither license changes that: **do not ship it** — see `harness/preflight_prod.py`.

Copyright © 2026 Tran Nhan.
