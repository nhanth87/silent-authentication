/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * Desktop → phone QR hand-off. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking   // URLSession lives here on Linux
#endif
#if canImport(Network)
import Network
#endif

/// Device side of the desktop → phone QR hand-off for CAMARA Number
/// Verification v2.
///
/// **The flow.** A customer signs in to internet banking on a desktop. That
/// machine has no SIM, so the cellular IP-match path cannot help them — the
/// address it sees is a LAN or VPN address no PGW ever assigned. The bank
/// renders a QR code, the phone scans it and calls ``claim(sasBaseUrl:sessionId:bearer:requirement:msisdn:operatorToken:apiKey:)``,
/// and the desktop polls ``status(sasBaseUrl:sessionId:apiKey:)``. From that
/// moment the phone is the device proving the number.
///
/// **Why the phone and not the browser.** Android can bind a socket to the
/// cellular `Network`; a browser cannot bind anything, and neither can the
/// desktop. That asymmetry is the entire reason this hand-off exists.
///
/// **What this SDK does not do.** It moves three things — the session id from
/// the QR image, the bearer it observed, and optionally a GSMA TS.43 temporary
/// token or a number for the discovery variant. It makes no trust decision:
/// ``ClaimResult/approved()`` is the server's verdict, reported as it arrived.
/// A pending or unparseable answer reads as *not* approved, because silence is
/// not consent.
///
/// **How the claim reaches the operator over cellular.** `requiredInterfaceType`
/// lives on `NWParameters`, not on `URLSessionConfiguration`, so a `URLSession`
/// cannot pin the claim. Where Network.framework exists (iOS, and so an App
/// Clip) the claim is sent through ``CellularHTTPClient`` with
/// `requiredInterfaceType = .cellular`. It leaves on the cellular interface
/// **even while Wi-Fi is the default route**, or it does not leave at all
/// (``CellularBearer/Unavailable``). Without Network.framework (Linux CI), or
/// when the caller passes `transport: nil`, the old behaviour stays: observe the
/// default path and fail closed on Wi-Fi.
///
/// **Same device vs. desktop.** The session id can arrive in a scanned QR code
/// (desktop → phone) or in a link the user taps on the iPhone itself (Safari App
/// Clip card, Messages). ``AppClipInvocation`` reads either form.
///
/// **Before the claim.** ``initiation(sasBaseUrl:sessionId:)`` tells the user
/// where and when the sign-in was started; the app asks "was this you?" and
/// claims only on a yes. When the desktop shows a two-digit binding code, the
/// user types it and the app passes it as `bindingCode`.
///
/// **Transport rules.** The base URL must be `https` (plain `http` only with
/// `allowInsecureHTTPForLab`, lab only) and carry no query, fragment or
/// userinfo. ATS does not cover the pinned claim, so this is the only check.
/// A redirect is never followed: a 3xx answer is an error, never a verdict.
public final class QrSessionClient {

    /// Scheme the bank puts in the QR image.
    public static let payloadScheme = "silentauth://qr-session/"

    /// Most bytes of an answer the unpinned exchanges keep - the Android SDK's
    /// limit. The verdict is a five-field object; anything longer is not one.
    static let maxAnswerBytes = 64 * 1024

    /// Lifecycle as the server sees it.
    public enum QrState: String, Sendable {
        case pending = "PENDING"
        case resolved = "RESOLVED"
        case expired = "EXPIRED"
        case unknown = "UNKNOWN"
    }

    /// The scanned QR payload - or the `sessionId` handed to `claim` / `status` -
    /// is not a session reference.
    public struct InvalidPayload: Error, CustomStringConvertible, Equatable {
        /// What was refused, for the app's own use. Never printed: a camera
        /// reads whatever is in front of it - another app's link, a Wi-Fi
        /// password.
        public let payload: String?
        public var description: String {
            "not a silent-auth QR payload" + (payload == nil ? " (empty)" : "")
        }
    }

    /// The verdict of one hand-off.
    public struct ClaimResult: Sendable {
        public let sessionId: String?
        public let state: QrState
        /// `nil` while still pending — deliberately distinct from `false`.
        public let verified: Bool?
        public let fallbackReason: String?

        /// True only for an explicit approval on a resolved session.
        public var approved: Bool { verified == true && state == .resolved }
    }

    /// Status as the bank polls it.
    public struct StatusResult: Sendable {
        public let sessionId: String?
        public let state: QrState
        public let verified: Bool?
        public let fallbackReason: String?
        public let decision: String?
        public let expiresInSeconds: Int

        public var approved: Bool { verified == true && state == .resolved }
    }

    private let timeout: TimeInterval
    private let transport: AuthorizeTransport?
    private let radio: () -> AccessTech
    private let sessionConfiguration: (TimeInterval) -> URLSessionConfiguration
    private let allowInsecureHTTP: Bool

    /// - Parameters:
    ///   - transport: pins the claim to cellular. Defaults to ``CellularHTTPClient``
    ///     where Network.framework exists; `nil` keeps the observe-and-fail-closed
    ///     behaviour.
    ///   - radio: radio generation of the cellular interface (tests inject it).
    public init(timeout: TimeInterval = 5.0,
                transport: AuthorizeTransport? = QrSessionClient.defaultTransport(),
                radio: (() -> AccessTech)? = nil,
                allowInsecureHTTPForLab: Bool = false) {
        self.timeout = timeout
        self.transport = transport
        self.radio = radio ?? { CellularBearer.radioTech() }
        self.allowInsecureHTTP = allowInsecureHTTPForLab
        self.sessionConfiguration = { CellularBearer.cellularSessionConfiguration(timeout: $0) }
    }

    /// Tests only: `sessionConfiguration` builds the `URLSession` configuration
    /// of the unpinned exchanges from the timeout, so a `URLProtocol` stub can
    /// stand in for the network.
    init(timeout: TimeInterval, transport: AuthorizeTransport?, radio: (() -> AccessTech)?,
         allowInsecureHTTPForLab: Bool = false,
         sessionConfiguration: @escaping (TimeInterval) -> URLSessionConfiguration) {
        self.timeout = timeout
        self.transport = transport
        self.radio = radio ?? { CellularBearer.radioTech() }
        self.allowInsecureHTTP = allowInsecureHTTPForLab
        self.sessionConfiguration = sessionConfiguration
    }

    // MARK: - relay mitigations: initiation context and binding code

    /// Where and when the hand-off was started, as the bank described the
    /// desktop request it saw (`GET /qr-session/v1/{id}/initiation`).
    ///
    /// The phone shows this to the user **before** it claims: "Sign-in on
    /// <device> near <location> at <time> — was this you?" A "no" means: do not
    /// claim (RFC 10027 section 6.1.16, request initiation verification). The
    /// text is the bank's description, not proof: render it as plain text.
    public struct Initiation: Sendable, Equatable {
        /// The session asked about, as the server echoed it.
        public let sessionId: String
        /// RFC 3339 date-time at which the desktop opened the session.
        public let createdAt: String
        /// Remaining lifetime in whole seconds, 0 or more.
        public let expiresInSeconds: Int
        /// True when the desktop shows a two-digit code the user must type.
        public let bindingCodeRequired: Bool
        /// The desktop as the bank describes it (e.g. "Chrome on Windows"), or nil.
        public let initiatorDevice: String?
        /// Where the bank places the desktop (e.g. "Addis Ababa"), or nil.
        public let initiatorLocation: String?
    }

    /// The server does not know the session (HTTP 404): it never existed, it
    /// expired, or it was already claimed. Tell the user the code is no longer
    /// valid; claim nothing.
    public struct NoSuchSession: Error, Equatable, CustomStringConvertible {
        public var description: String { "no such QR session (unknown, expired or already claimed)" }
    }

    /// The initiation answer is not one this SDK shows to a person: not 200,
    /// not strict JSON, about another session, or a member out of its rules.
    public struct UnusableInitiation: Error, Equatable, CustomStringConvertible {
        /// HTTP status of the answer.
        public let status: Int
        public let reason: String
        public var description: String { "unusable initiation answer (HTTP \(status)): \(reason)" }
    }

    /// The binding code handed to `claim` is not exactly two ASCII digits.
    /// Nothing was sent. The typed text is not kept: it is user input.
    public struct InvalidBindingCode: Error, Equatable, CustomStringConvertible {
        public var description: String { "the binding code must be exactly two digits" }
    }

    /// The SAS base URL breaks the transport rules: it must be `https` (plain
    /// `http` only with `allowInsecureHTTPForLab`), name a host, and carry no
    /// query, fragment or userinfo. The URL itself is not repeated: a remote
    /// configuration may have put a password in it.
    public struct UnusableBaseURL: Error, Equatable, CustomStringConvertible {
        public let rule: String
        public var description: String { rule }
    }

    /// Longest initiator text accepted: the gateway's own limit (1...64 characters).
    static let maxInitiatorCharacters = 64

    /// Reads where and when the hand-off was started, so the user can refuse a
    /// sign-in they did not start before the phone claims it.
    ///
    /// No API key and no authorization: like the claim, this needs only the id
    /// the phone scanned. The request changes nothing on the server. It goes
    /// over `URLSession` (no pinning needed: it proves nothing).
    ///
    /// Strict, unlike the verdict reader: a context is shown to a person who
    /// decides on it, so nothing is defaulted. Only a 200 answer about this very
    /// session is read: one JSON object, no member named twice, `sessionId`
    /// equal to the one asked for, an RFC 3339 `createdAt`, a whole
    /// `expiresInSeconds` of 0 or more, a boolean `bindingCodeRequired`.
    /// `initiator`, when present, is an object whose `device` and `location`,
    /// when present, are 1 to 64 characters with no control, line-separator or
    /// bidirectional-formatting character and no `<` or `>`.
    ///
    /// - Throws: ``NoSuchSession`` for a 404; ``UnusableInitiation`` for every
    ///   other answer; ``InvalidPayload`` or ``UnusableBaseURL`` before any
    ///   request; the transport error otherwise (a redirect is one: it is
    ///   never followed).
    ///
    /// - Parameter apiKey: the tenant's `X-Api-Key`, or nil to send none. The
    ///   gateway gates this read with the same tenant gate as the claim
    ///   (docs/design/camara-qr-handoff.md §10): an app that claims with a key
    ///   reads with it.
    public func initiation(sasBaseUrl: String, sessionId: String,
                           apiKey: String? = nil) async throws -> Initiation {
        guard Self.isSessionId(sessionId) else { throw InvalidPayload(payload: nil) }
        let url = try url(sasBaseUrl, path: "/qr-session/v1/\(sessionId)/initiation")
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let apiKey = apiKey, !apiKey.isEmpty {
            request.setValue(apiKey, forHTTPHeaderField: "X-Api-Key")
        }
        let (status, body) = try await fetch(request)
        if status == 404 { throw NoSuchSession() }
        guard status == 200, let text = body else {
            throw UnusableInitiation(status: status, reason: "not a 200 answer")
        }
        return try Self.readInitiation(text, sessionId: sessionId, status: status)
    }

    static func readInitiation(_ text: String, sessionId: String, status: Int = 200) throws -> Initiation {
        func refuse(_ reason: String) -> UnusableInitiation {
            UnusableInitiation(status: status, reason: reason)
        }
        guard let fields = FlatJSON.object(text, nesting: 1) else { throw refuse("not one strict JSON object") }
        guard case .string(let echoed)? = fields["sessionId"],
              echoed.lowercased() == sessionId.lowercased() else {
            throw refuse("not about this session")
        }
        guard case .string(let created)? = fields["createdAt"], isRFC3339DateTime(created) else {
            throw refuse("no usable createdAt")
        }
        guard case .number(let digits)? = fields["expiresInSeconds"],
              digits.utf8.allSatisfy({ $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }),
              let expires = Int(digits) else {
            throw refuse("no usable expiresInSeconds")
        }
        guard case .bool(let required)? = fields["bindingCodeRequired"] else {
            throw refuse("no usable bindingCodeRequired")
        }
        var device: String?
        var location: String?
        switch fields["initiator"] {
        case nil, .null?:
            break
        case .object(let described)?:
            device = try initiatorText(described["device"], refuse)
            location = try initiatorText(described["location"], refuse)
        default:
            throw refuse("unusable initiator")
        }
        return Initiation(sessionId: echoed, createdAt: created, expiresInSeconds: expires,
                          bindingCodeRequired: required, initiatorDevice: device, initiatorLocation: location)
    }

    private static func initiatorText(_ value: Flat.Value?,
                                      _ refuse: (String) -> UnusableInitiation) throws -> String? {
        switch value {
        case nil, .null?:
            return nil
        case .string(let text)? where isDisplayable(text):
            return text
        default:
            throw refuse("unusable initiator text")
        }
    }

    /// 1 to 64 Unicode scalars, none of them a control character (general
    /// category Cc), a line or paragraph separator, a bidirectional formatting
    /// character (it can make the text read as something else), `<` or `>`.
    /// The gateway refuses control characters and angle brackets on input; this
    /// is the same rule read back, plus what could reorder or break the line.
    static func isDisplayable(_ text: String) -> Bool {
        let scalars = text.unicodeScalars
        guard (1...maxInitiatorCharacters).contains(scalars.count) else { return false }
        for scalar in scalars {
            switch scalar.properties.generalCategory {
            case .control, .lineSeparator, .paragraphSeparator: return false
            default: break
            }
            let value = scalar.value
            if scalar == "<" || scalar == ">" || value == 0x061C || value == 0x200E || value == 0x200F
                || (0x202A...0x202E).contains(value) || (0x2066...0x2069).contains(value) {
                return false
            }
        }
        return true
    }

    /// RFC 3339 section 5.6 `date-time`: full-date "T" partial-time time-offset,
    /// optional fractional seconds, "Z" or a numeric offset; "T" and "Z" may be
    /// lower case (section 5.6, note). Field ranges per section 5.6 (second 60
    /// for a leap second). At most 64 characters. The same reader as Android.
    static func isRFC3339DateTime(_ text: String) -> Bool {
        let s = Array(text.utf8)
        guard s.count >= 20, s.count <= 64 else { return false }
        func digits(_ from: Int, _ count: Int) -> Int? {
            guard from + count <= s.count else { return nil }
            var value = 0
            for byte in s[from..<(from + count)] {
                guard byte >= UInt8(ascii: "0"), byte <= UInt8(ascii: "9") else { return nil }
                value = value * 10 + Int(byte - UInt8(ascii: "0"))
            }
            return value
        }
        guard digits(0, 4) != nil, s[4] == UInt8(ascii: "-"), let month = digits(5, 2),
              s[7] == UInt8(ascii: "-"), let day = digits(8, 2),
              s[10] == UInt8(ascii: "T") || s[10] == UInt8(ascii: "t"),
              let hour = digits(11, 2), s[13] == UInt8(ascii: ":"), let minute = digits(14, 2),
              s[16] == UInt8(ascii: ":"), let second = digits(17, 2),
              (1...12).contains(month), (1...31).contains(day), hour <= 23, minute <= 59, second <= 60 else {
            return false
        }
        var at = 19
        if s[at] == UInt8(ascii: ".") {
            at += 1
            let from = at
            while at < s.count, s[at] >= UInt8(ascii: "0"), s[at] <= UInt8(ascii: "9") { at += 1 }
            guard at > from else { return false }
        }
        let offset = Array(s[at...])
        if offset == [UInt8(ascii: "Z")] || offset == [UInt8(ascii: "z")] { return true }
        guard offset.count == 6, offset[0] == UInt8(ascii: "+") || offset[0] == UInt8(ascii: "-"),
              offset[3] == UInt8(ascii: ":"),
              let hours = digits(at + 1, 2), let minutes = digits(at + 4, 2) else { return false }
        return hours <= 23 && minutes <= 59
    }

    /// Exactly two ASCII digits, 00-99: the gateway's binding code format.
    static func isBindingCode(_ code: String) -> Bool {
        let bytes = Array(code.utf8)
        return bytes.count == 2 && bytes.allSatisfy { $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }
    }

    /// ``CellularHTTPClient`` where Network.framework exists, else nil.
    public static func defaultTransport() -> AuthorizeTransport? {
        #if canImport(Network)
        return CellularHTTPClient()
        #else
        return nil
        #endif
    }

    // MARK: - payload

    /// Extracts the session id from a scanned QR payload.
    ///
    /// Accepts the canonical `silentauth://qr-session/<id>` form and a bare
    /// UUID, because a bank may render either. This string authorises the
    /// claim, so anything else throws rather than being parsed hopefully.
    public static func parsePayload(_ scanned: String?) throws -> String {
        guard var value = scanned?.trimmingCharacters(in: .whitespacesAndNewlines),
              !value.isEmpty else {
            throw InvalidPayload(payload: scanned)
        }
        if value.lowercased().hasPrefix(payloadScheme) {
            value = String(value.dropFirst(payloadScheme.count))
        } else if let slash = value.lastIndex(of: "/"), value.index(after: slash) < value.endIndex {
            value = String(value[value.index(after: slash)...])
        }
        if let query = value.firstIndex(of: "?") {
            value = String(value[..<query])
        }
        guard isSessionId(value) else { throw InvalidPayload(payload: scanned) }
        return value
    }

    /// A session id is a UUID; nothing else may be claimed.
    static func isSessionId(_ value: String) -> Bool {
        let characters = Array(value.utf8)
        guard characters.count == 36 else { return false }
        let dashPositions: Set<Int> = [8, 13, 18, 23]
        for (index, byte) in characters.enumerated() {
            let isDash = byte == UInt8(ascii: "-")
            if dashPositions.contains(index) {
                guard isDash else { return false }
            } else {
                let isHex = (byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9"))
                    || (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "f"))
                    || (byte >= UInt8(ascii: "A") && byte <= UInt8(ascii: "F"))
                guard isHex else { return false }
            }
        }
        return true
    }

    // MARK: - claim

    /// Claims the hand-off from this device.
    ///
    /// The result is a verdict only for a 200 answer that is one flat JSON
    /// object about this session. A 4xx or 5xx answer, an unreadable one, or
    /// one that names another session comes back with `state` `.unknown`,
    /// `verified` nil and no reason.
    ///
    /// `bindingCode`: when the gateway runs with binding codes, the desktop shows
    /// two digits next to the QR image (never inside it). The user types them on
    /// the phone and they travel as the claim member `bindingCode` (RFC 10027
    /// section 6.1.17, request binding with out-of-band data). A missing or
    /// wrong code consumes the session on the server and yields
    /// `devicePhoneNumberVerified: false`, reason `BINDING_CODE_MISMATCH`.
    ///
    /// - Throws: ``CellularBearer/Unavailable`` when the bearer cannot satisfy
    ///   `requirement` and no operator token was supplied — the app must then
    ///   fall back to OTP, not retry over Wi-Fi. ``InvalidBindingCode`` when
    ///   `bindingCode` is not two ASCII digits, and ``UnusableBaseURL`` for a
    ///   base URL the transport rules refuse — both before any request. A
    ///   redirect is never followed and is an error, never a verdict.
    public func claim(sasBaseUrl: String,
                      sessionId: String,
                      bearer: CellularBearer,
                      requirement: CellularBearer.Requirement = .cellular,
                      msisdn: String? = nil,
                      operatorToken: String? = nil,
                      apiKey: String? = nil,
                      bindingCode: String? = nil) async throws -> ClaimResult {
        // The id becomes a path segment of a request that carries the tenant
        // API key: only a UUID may be put there, as parsePayload already demands.
        guard Self.isSessionId(sessionId) else { throw InvalidPayload(payload: nil) }
        if let code = bindingCode, !Self.isBindingCode(code) { throw InvalidBindingCode() }
        let url = try url(sasBaseUrl, path: "/qr-session/v1/\(sessionId)/claim")
        let tokenPath = !(operatorToken?.isEmpty ?? true)
        if !tokenPath, requirement != .any, let transport = transport {
            return try await claimOverCellular(transport, url: url, sessionId: sessionId,
                                               bearer: bearer, requirement: requirement,
                                               msisdn: msisdn, apiKey: apiKey, bindingCode: bindingCode)
        }
        let tech = bearer.accessTech()
        if !tokenPath {
            try bearer.check(requirement)
        }
        let body = Self.claimBody(msisdn: msisdn,
                                  accessTech: tokenPath ? AccessTech.wifi : tech,
                                  operatorToken: operatorToken,
                                  bindingCode: bindingCode)
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let declared = tokenPath ? AccessTech.wifi : tech
        if declared != .unknown {
            request.setValue(declared.rawValue, forHTTPHeaderField: "X-Sas-Access-Tech")
        }
        if let apiKey = apiKey, !apiKey.isEmpty {
            request.setValue(apiKey, forHTTPHeaderField: "X-Api-Key")
        }
        request.httpBody = Data(body.utf8)

        let payload = try await send(request, bearer: bearer)
        let flat = Flat(payload).about(sessionId)
        return ClaimResult(sessionId: flat.string("sessionId"),
                           state: flat.state("state"),
                           verified: flat.bool("devicePhoneNumberVerified"),
                           fallbackReason: flat.string("fallbackReason"))
    }

    /// The pinned claim: the radio is checked first (a 4G+ demand on a 3G radio
    /// never sends), then the POST goes out on the cellular interface only.
    private func claimOverCellular(_ transport: AuthorizeTransport, url: URL,
                                   sessionId: String, bearer: CellularBearer,
                                   requirement: CellularBearer.Requirement,
                                   msisdn: String?, apiKey: String?,
                                   bindingCode: String?) async throws -> ClaimResult {
        let observed = bearer.accessTech()
        let tech = observed.isCellular ? observed : radio()
        if requirement == .cellular4GPlus && tech != .lte && tech != .nr {
            throw CellularBearer.Unavailable(requirement, tech)
        }
        let declared: AccessTech = tech.isCellular ? tech : .gs2g3g
        var headers: [(String, String)] = [("Content-Type", "application/json"),
                                           ("Accept", "application/json"),
                                           ("X-Sas-Access-Tech", declared.rawValue)]
        if let apiKey = apiKey, !apiKey.isEmpty {
            headers.append(("X-Api-Key", apiKey))
        }
        let body = Data(Self.claimBody(msisdn: msisdn, accessTech: declared, operatorToken: nil,
                                       bindingCode: bindingCode).utf8)
        let answer: HTTPHead
        do {
            answer = try await transport.send("POST", url, headers: headers, body: body,
                                              cellularOnly: true, timeout: timeout)
        } catch TransportError.cellularUnavailable {
            throw CellularBearer.Unavailable(requirement, observed)
        }
        guard answer.status == 200 || (400..<600).contains(answer.status) else {
            throw TransportError.malformedResponse
        }
        // Only a 200 answer is read. The gateway answers a verdict with 200 and
        // an error with an error object; a 401, a 404 or a proxy's 5xx page is
        // not parsed for a verdict or for a reason.
        let flat = answer.status == 200 ? Flat(answer.body).about(sessionId) : Flat.none
        return ClaimResult(sessionId: flat.string("sessionId"),
                           state: flat.state("state"),
                           verified: flat.bool("devicePhoneNumberVerified"),
                           fallbackReason: flat.string("fallbackReason"))
    }

    // MARK: - status

    /// Reads the verdict the bank is polling for.
    ///
    /// No verdict (`state` `.unknown`, `verified` nil, no reason) when the
    /// answer is not 200, is not one flat JSON object, is longer than 64 KiB,
    /// or names another session.
    public func status(sasBaseUrl: String,
                       sessionId: String,
                       bearer: CellularBearer = CellularBearer(assumed: .lte),
                       apiKey: String? = nil) async throws -> StatusResult {
        guard Self.isSessionId(sessionId) else { throw InvalidPayload(payload: nil) }
        let url = try url(sasBaseUrl, path: "/qr-session/v1/\(sessionId)")
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let apiKey = apiKey, !apiKey.isEmpty {
            request.setValue(apiKey, forHTTPHeaderField: "X-Api-Key")
        }
        let payload = try await send(request, bearer: bearer)
        let flat = Flat(payload).about(sessionId)
        return StatusResult(sessionId: flat.string("sessionId"),
                            state: flat.state("state"),
                            verified: flat.bool("devicePhoneNumberVerified"),
                            fallbackReason: flat.string("fallbackReason"),
                            decision: flat.string("decision"),
                            expiresInSeconds: flat.number("expiresInSeconds"))
    }

    // MARK: - transport

    private func send(_ request: URLRequest, bearer: CellularBearer) async throws -> String {
        // The bearer is consulted here for its gate only; URLSession cannot pin a
        // socket to an interface, which is why claim() fails closed on a Wi-Fi path
        // instead of pretending otherwise.
        _ = bearer
        // Only a 200 answer is read. A 4xx or 5xx body is "no verdict", whatever
        // it says: it is not parsed for a verdict or for a reason. An answer past
        // the limit is "no verdict" too: neither buffered whole nor parsed cut off.
        return try await fetch(request).body ?? ""
    }

    /// One unpinned exchange: the status, and the body of a 200 answer that fits
    /// the limit and is UTF-8 (else nil).
    ///
    /// Anything but 200 or 4xx/5xx is an error - a 3xx included. The session
    /// does not follow redirects (see `BoundedSession`), so a
    /// `Location` never receives the API key, the number or the token.
    private func fetch(_ request: URLRequest) async throws -> (status: Int, body: String?) {
        // The caller's timeout, not a constant: QrSessionClient(timeout:) bounds
        // every exchange, pinned or not.
        let session = BoundedSession(configuration: sessionConfiguration(timeout),
                                     limit: Self.maxAnswerBytes)
        defer { session.invalidate() }
        let answer = try await session.fetch(request)
        guard answer.status == 200 || (400..<600).contains(answer.status) else {
            throw URLError(.badServerResponse)
        }
        guard answer.status == 200, !answer.overflow else { return (answer.status, nil) }
        return (answer.status, String(data: answer.body, encoding: .utf8))
    }

    private func url(_ base: String, path: String) throws -> URL {
        let trimmed = try Self.checkedBaseURL(base, allowInsecureHTTP: allowInsecureHTTP)
        guard let url = URL(string: trimmed + path) else {
            throw URLError(.badURL)
        }
        return url
    }

    /// The base URL without one trailing slash, when the transport rules allow
    /// it: an absolute `https` URL with a host (RFC 3986 section 3), or `http`
    /// with the lab switch; never userinfo, a query or a fragment, which could
    /// carry a credential or change the request the SDK builds.
    ///
    /// - Throws: `URLError(.badURL)` for text that is not a URL,
    ///   ``UnusableBaseURL`` for one the rules refuse.
    static func checkedBaseURL(_ base: String, allowInsecureHTTP: Bool) throws -> String {
        guard !base.isEmpty, let parts = URLComponents(string: base) else { throw URLError(.badURL) }
        switch parts.scheme?.lowercased() {
        case "https"?: break
        case "http"? where allowInsecureHTTP: break
        case "http"?:
            throw UnusableBaseURL(rule: "the SAS base URL must use https (http only with allowInsecureHTTPForLab)")
        default:
            throw UnusableBaseURL(rule: "the SAS base URL must use https")
        }
        guard let host = parts.host, !host.isEmpty else {
            throw UnusableBaseURL(rule: "the SAS base URL has no host")
        }
        guard parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil,
              !base.contains("?"), !base.contains("#"), !base.contains("@") else {
            throw UnusableBaseURL(rule: "the SAS base URL must not carry userinfo, a query or a fragment")
        }
        var trimmed = base
        if trimmed.hasSuffix("/") { trimmed.removeLast() }
        return trimmed
    }

    // MARK: - bodies

    static func claimBody(msisdn: String?, accessTech: AccessTech,
                          operatorToken: String?, bindingCode: String? = nil) -> String {
        var parts: [String] = []
        if let msisdn = msisdn, !msisdn.trimmingCharacters(in: .whitespaces).isEmpty {
            parts.append("\"msisdn\":\(quote(msisdn))")
        }
        if accessTech != .unknown {
            parts.append("\"accessTech\":\(quote(accessTech.rawValue))")
        }
        if let token = operatorToken, !token.trimmingCharacters(in: .whitespaces).isEmpty {
            parts.append("\"operatorToken\":\(quote(token))")
        }
        if let code = bindingCode {
            parts.append("\"bindingCode\":\(quote(code))")
        }
        return "{" + parts.joined(separator: ",") + "}"
    }

    private static func quote(_ value: String) -> String {
        var out = "\""
        for character in value.unicodeScalars {
            switch character {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            default:
                if character.value < 0x20 {
                    out += String(format: "\\u%04x", character.value)
                } else {
                    out.unicodeScalars.append(character)
                }
            }
        }
        return out + "\""
    }
}

/// Flat scalar fields of a JSON object, with their JSON types.
///
/// Deliberately unforgiving: anything that is not exactly one single-level
/// object of scalars comes back empty, so an unreadable answer reads as "no
/// verdict" rather than as a half-parsed approval.
///
/// The text is read by ``FlatJSON``, not by `JSONSerialization`: that one keeps
/// one of two members of the same name, so `{"devicePhoneNumberVerified":false,
/// "devicePhoneNumberVerified":true}` read as an approval, and it hands a
/// boolean back as a number, which differs between Darwin and corelibs.
///
/// Values keep their type. ``bool(_:)`` answers for the JSON literals `true`
/// and `false` only, ``string(_:)`` for a JSON string only, ``number(_:)`` for
/// a JSON number only: the string `"true"` is not an approval, whatever its
/// letter case.
struct Flat {

    /// One scalar member, as it was written.
    enum Value: Equatable {
        case string(String)
        case bool(Bool)
        /// The digits as written: the SDK compares none and re-encodes none.
        case number(String)
        case null
        /// Only from `FlatJSON.object(_:nesting:)` with a nesting above 0 (the
        /// initiation answer); a `Flat` never holds one.
        indirect case object([String: Value])
    }

    private let fields: [String: Value]

    /// No answer: every field reads as absent, so nothing is approved.
    static let none = Flat(fields: [:])

    private init(fields: [String: Value]) {
        self.fields = fields
    }

    init(_ payload: String) {
        self.fields = FlatJSON.object(payload) ?? [:]
    }

    /// The answer, when it is about the session that was asked for.
    ///
    /// An answer that names another session - a mixed-up or cached one - is no
    /// answer about this one, so none of it is read: not the verdict, not the
    /// reason. An id that is not a string names no session. An answer that
    /// carries no id, or JSON null, is read as before. A UUID is compared
    /// without regard to letter case.
    func about(_ sessionId: String) -> Flat {
        guard has("sessionId") else { return self }
        guard let echoed = string("sessionId"),
              echoed.lowercased() == sessionId.lowercased() else { return .none }
        return self
    }

    /// True when the member is there with a value; JSON null is an absent value.
    func has(_ field: String) -> Bool {
        guard let value = fields[field] else { return false }
        return value != .null
    }

    /// The member when it is a JSON string, else nil.
    func string(_ field: String) -> String? {
        guard case .string(let value)? = fields[field] else { return nil }
        return value
    }

    /// The member when it is the JSON literal true or false, else nil.
    func bool(_ field: String) -> Bool? {
        guard case .bool(let value)? = fields[field] else { return nil }
        return value
    }

    /// The member when it is a whole JSON number, 0 or more, that fits an Int; else -1.
    func number(_ field: String) -> Int {
        guard case .number(let text)? = fields[field], let value = Int(text), value >= 0 else { return -1 }
        return value
    }

    func state(_ field: String) -> QrSessionClient.QrState {
        guard let raw = string(field),
              let state = QrSessionClient.QrState(rawValue: raw) else { return .unknown }
        return state
    }
}

/// Strict reader (RFC 8259) for one flat JSON object.
///
/// It reads; it does not repair. The same rules as the Android SDK's
/// `JsonTree` and the Web SDK's `strict-json.js`, for the one shape the QR
/// answers have. Refused, as `nil`:
///
/// - a member name used twice (RFC 8259 section 4 leaves the outcome to the
///   reader, so two readers can disagree about what the text says);
/// - text before or after the object, a trailing or a stray comma, a word that
///   is not `true`, `false` or `null` in lower case (section 3);
/// - a number that is not `[-] int [frac] [exp]` (section 6);
/// - in a string, a raw control character, an unknown escape, a `\u` escape
///   that is not four hex digits (section 7), and a surrogate without its pair
///   (section 8.2: what a reader does with one is not defined either);
/// - an object or an array as a member value: nested answers are out of scope;
/// - more than ``maxBytes`` bytes.
enum FlatJSON {

    /// Largest text read: the limit of the Android and Web readers. The
    /// exchanges already stop at 64 KiB.
    static let maxBytes = 256 * 1024

    static func object(_ text: String) -> [String: Flat.Value]? {
        object(text, nesting: 0)
    }

    /// The same reader, letting objects nest `nesting` levels below the top
    /// one (each under the same rules); arrays stay refused.
    static func object(_ text: String, nesting: Int) -> [String: Flat.Value]? {
        var reader = Reader(bytes: Array(text.utf8))
        guard reader.bytes.count <= maxBytes else { return nil }
        reader.blanks()
        guard let members = reader.members(nesting: nesting) else { return nil }
        reader.blanks()
        return reader.at == reader.bytes.count ? members : nil
    }

    private struct Reader {
        let bytes: [UInt8]
        var at = 0

        init(bytes: [UInt8]) {
            self.bytes = bytes
        }

        /// The current byte, or NUL at the end (NUL is never valid JSON here).
        var peek: UInt8 { at < bytes.count ? bytes[at] : 0 }

        /// The four JSON whitespace characters, nothing else (section 2).
        mutating func blanks() {
            while at < bytes.count, [0x20, 0x09, 0x0A, 0x0D].contains(bytes[at]) {
                at += 1
            }
        }

        mutating func members(nesting: Int = 0) -> [String: Flat.Value]? {
            guard peek == UInt8(ascii: "{") else { return nil }
            at += 1
            var out: [String: Flat.Value] = [:]
            blanks()
            if peek == UInt8(ascii: "}") {
                at += 1
                return out
            }
            while true {
                guard let name = string() else { return nil }
                blanks()
                guard peek == UInt8(ascii: ":") else { return nil }
                at += 1
                blanks()
                let value: Flat.Value
                if peek == UInt8(ascii: "{") && nesting > 0 {
                    guard let inner = members(nesting: nesting - 1) else { return nil }
                    value = .object(inner)
                } else {
                    guard let read = scalar() else { return nil }
                    value = read
                }
                guard out[name] == nil else { return nil }       // named twice
                out[name] = value
                blanks()
                if peek == UInt8(ascii: "}") {
                    at += 1
                    return out
                }
                guard peek == UInt8(ascii: ",") else { return nil }
                at += 1
                blanks()
            }
        }

        mutating func scalar() -> Flat.Value? {
            switch peek {
            case UInt8(ascii: "\""):
                return string().map { .string($0) }
            case UInt8(ascii: "t"):
                return literal("true") ? .bool(true) : nil
            case UInt8(ascii: "f"):
                return literal("false") ? .bool(false) : nil
            case UInt8(ascii: "n"):
                return literal("null") ? .null : nil
            default:
                // An object or an array ends here too: neither starts a number.
                return number().map { .number($0) }
            }
        }

        mutating func literal(_ word: String) -> Bool {
            let wanted = Array(word.utf8)
            guard at + wanted.count <= bytes.count,
                  Array(bytes[at..<(at + wanted.count)]) == wanted else { return false }
            at += wanted.count
            return true
        }

        /// Section 6: [-] int [frac] [exp], no leading zero, no bare sign.
        mutating func number() -> String? {
            let start = at
            if peek == UInt8(ascii: "-") { at += 1 }
            if peek == UInt8(ascii: "0") {
                at += 1
            } else if digits() == 0 {
                return nil
            }
            if peek == UInt8(ascii: ".") {
                at += 1
                if digits() == 0 { return nil }
            }
            if peek == UInt8(ascii: "e") || peek == UInt8(ascii: "E") {
                at += 1
                if peek == UInt8(ascii: "+") || peek == UInt8(ascii: "-") { at += 1 }
                if digits() == 0 { return nil }
            }
            return String(decoding: bytes[start..<at], as: UTF8.self)
        }

        mutating func digits() -> Int {
            let from = at
            while at < bytes.count, bytes[at] >= UInt8(ascii: "0"), bytes[at] <= UInt8(ascii: "9") {
                at += 1
            }
            return at - from
        }

        /// Section 7. The input is the UTF-8 of a Swift string, so every byte
        /// run between two escapes is already well-formed.
        mutating func string() -> String? {
            guard peek == UInt8(ascii: "\"") else { return nil }
            at += 1
            var out: [UInt8] = []
            while at < bytes.count {
                let byte = bytes[at]
                at += 1
                if byte == UInt8(ascii: "\"") {
                    return String(decoding: out, as: UTF8.self)
                }
                if byte < 0x20 { return nil }                    // raw control character
                if byte != UInt8(ascii: "\\") {
                    out.append(byte)
                    continue
                }
                guard at < bytes.count else { return nil }
                let escape = bytes[at]
                at += 1
                switch escape {
                case UInt8(ascii: "\""), UInt8(ascii: "\\"), UInt8(ascii: "/"):
                    out.append(escape)
                case UInt8(ascii: "b"): out.append(0x08)
                case UInt8(ascii: "f"): out.append(0x0C)
                case UInt8(ascii: "n"): out.append(0x0A)
                case UInt8(ascii: "r"): out.append(0x0D)
                case UInt8(ascii: "t"): out.append(0x09)
                case UInt8(ascii: "u"):
                    guard let scalar = escapedScalar() else { return nil }
                    out.append(contentsOf: Array(String(scalar).utf8))
                default:
                    return nil                                   // unknown escape
                }
            }
            return nil                                           // not closed
        }

        /// The character after `\u`: four hex digits, and for a character
        /// outside the Basic Multilingual Plane the second `\u` escape of its
        /// UTF-16 surrogate pair (section 7). A surrogate on its own is no
        /// character (section 8.2) and a Swift string cannot hold one.
        mutating func escapedScalar() -> Unicode.Scalar? {
            guard let first = hex4() else { return nil }
            if (0xD800...0xDBFF).contains(first) {
                guard at + 1 < bytes.count, bytes[at] == UInt8(ascii: "\\"),
                      bytes[at + 1] == UInt8(ascii: "u") else { return nil }
                at += 2
                guard let second = hex4(), (0xDC00...0xDFFF).contains(second) else { return nil }
                return Unicode.Scalar(0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00))
            }
            return Unicode.Scalar(first)                         // nil for a lone low surrogate
        }

        mutating func hex4() -> UInt32? {
            guard at + 4 <= bytes.count else { return nil }
            var code: UInt32 = 0
            for _ in 0..<4 {
                let byte = bytes[at]
                at += 1
                let digit: UInt32
                switch byte {
                case UInt8(ascii: "0")...UInt8(ascii: "9"): digit = UInt32(byte - UInt8(ascii: "0"))
                case UInt8(ascii: "a")...UInt8(ascii: "f"): digit = UInt32(byte - UInt8(ascii: "a")) + 10
                case UInt8(ascii: "A")...UInt8(ascii: "F"): digit = UInt32(byte - UInt8(ascii: "A")) + 10
                default: return nil
                }
                code = (code << 4) | digit
            }
            return code
        }
    }
}
