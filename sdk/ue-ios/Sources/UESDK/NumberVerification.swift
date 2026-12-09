/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * CAMARA Number Verification v2, device side. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import Foundation

/// Device side of CAMARA Number Verification v2: carries the bank's OIDC
/// authorization request (`prompt=none`) over the operator's network and returns
/// the authorization code — no page, no SMS, no OTP.
///
/// ```
///  app ──► bank backend: start; backend builds /authorize?…&code_challenge(S256)&prompt=none
///  app ──► NumberVerification.authorize(url)
///          ├─ GET over NWConnection with requiredInterfaceType = .cellular
///          │     operator sees the cellular source address ─► subscriber
///          └─ no cellular path ─► OperatorTokenSource ─► GET &login_hint=operatortoken:…
///                                  over any interface (SIM-based, GSMA TS.43)
///          ◄── 302 redirect_uri?code&state  (caught, never loaded; state checked)
///  app ──► bank backend: code ─► /token (private_key_jwt + verifier) ─► POST /verify
/// ```
///
/// Outcomes:
/// - `AuthorizationResult` — a code for the backend; not a verdict.
/// - `AuthorizeURL.Invalid` — the backend built a request the device refuses.
/// - `CellularBearer.Unavailable` — no cellular path and no operator token.
/// - `AuthorizationError` — the authorization server refused.
/// - `TransportError` / other errors — transport failure after retries.
/// Every throw is a fallback signal: OTP / passkey, never "verified".
///
/// Timeouts: 5 s per hop, one retry on a transport error, 10 redirect hops, 15 s
/// for the whole call. OAuth errors are answers and are never retried.
///
/// Privacy: no logging; error descriptions carry rule names and OAuth codes only.
public final class NumberVerification {

    public struct Configuration {
        /// `.cellular` (default) or `.cellular4GPlus`; `.any` sends the network
        /// request without pinning (lab only).
        public var requirement: CellularBearer.Requirement = .cellular
        /// Source of the SIM-based token for the Wi-Fi path; nil disables it.
        /// Bounded by `budget`: a source still working when the budget ends is
        /// cancelled and the call ends with `TransportError.timedOut`.
        @available(*, deprecated, message: "The device-carried operator token (login_hint=operatortoken: on /authorize) puts a credential into a URL and is not a CAMARA NV r4.2 form. Have the bank backend present it (CIBA login_hint or the JWT bearer grant, sdk/bank-backend). A gateway that refuses it is reported as AuthorizationError.operatorTokenNotAccepted.")
        public var operatorTokens: OperatorTokenSource?
        public var perHopTimeout: TimeInterval = 5
        public var maxRedirects = 10
        public var transportRetries = 1
        public var budget: TimeInterval = 15
        /// Accept an `http://` first URL and `http://` → `http://` hops. Lab only —
        /// never in a release build. A chain that reached https never steps down.
        public var allowInsecureHTTPForLab = false
        /// The authorization server's issuer identifier, byte for byte the
        /// `issuer` of its discovery document. When set, the callback (success
        /// and error) must carry `iss` equal to it (RFC 9207 §2.4, simple string
        /// comparison); missing or different → `AuthorizationError.invalidIssuer`,
        /// and the code is never returned. When nil, an `iss` is ignored.
        public var expectedIssuer: String?
        /// Hosts a redirect hop may go to; no default. When set, every
        /// `Location` the SDK would load must name one of them (exact host,
        /// letter case ignored), else `invalid_response` and the hop is not
        /// loaded. The callback is never loaded, so it need not be listed.
        public var allowedRedirectHosts: [String]?

        public init() {}
    }

    private let configuration: Configuration
    private let transport: AuthorizeTransport
    private let radio: () -> AccessTech
    private let observed: () -> AccessTech
    private let clock: SdkClock

    /// - Parameters:
    ///   - transport: defaults to `CellularHTTPClient` (Network.framework)
    ///   - radio: radio generation of the cellular interface (tests inject it)
    ///   - observed: the default-route bearer, reported on refusals (tests inject it)
    public convenience init(configuration: Configuration = Configuration(),
                transport: AuthorizeTransport? = nil,
                radio: (() -> AccessTech)? = nil,
                observed: (() -> AccessTech)? = nil) {
        self.init(configuration: configuration, transport: transport, radio: radio, observed: observed,
                  clock: .system)
    }

    /// Test seam: the clocks the budget is measured on.
    init(configuration: Configuration, transport: AuthorizeTransport?,
         radio: (() -> AccessTech)?, observed: (() -> AccessTech)?, clock: SdkClock) {
        self.clock = clock
        self.configuration = configuration
        #if canImport(Network)
        self.transport = transport ?? CellularHTTPClient()
        #else
        guard let transport = transport else {
            preconditionFailure("no Network.framework: pass a transport")
        }
        self.transport = transport
        #endif
        self.radio = radio ?? { CellularBearer.radioTech() }
        self.observed = observed ?? { CellularBearer().accessTech() }
    }

    /// Runs the authorization request the backend built and returns the code.
    public func authorize(_ authorizeURL: String) async throws -> AuthorizationResult {
        let deadline = clock.monotonicSeconds() + configuration.budget
        let request = try AuthorizeURL(authorizeURL,
                                       allowInsecureHTTP: configuration.allowInsecureHTTPForLab)
        let need = configuration.requirement
        var unavailable: CellularBearer.Unavailable?

        let tech = radio()
        if need == .cellular4GPlus && tech != .lte && tech != .nr {
            unavailable = CellularBearer.Unavailable(need, tech)
        }
        if unavailable == nil {
            do {
                return try await follow(request, start: request.url, cellularOnly: need != .any,
                                        method: .network, accessTech: tech.isCellular ? tech : .gs2g3g,
                                        deadline: deadline)
            } catch TransportError.cellularUnavailable {
                unavailable = CellularBearer.Unavailable(need, await observedWithin(deadline))
            } catch let denied as AuthorizationError
                        where denied.error == "access_denied"
                        && configuration.operatorTokens != nil && !request.hasLoginHint {
                // The network could not name the subscriber; the SIM still can.
            }
        }

        guard let source = configuration.operatorTokens, !request.hasLoginHint else {
            if let unavailable = unavailable { throw unavailable }
            throw CellularBearer.Unavailable(need, await observedWithin(deadline))
        }
        // The app's source is raced against what is left of the budget: on
        // expiry it is cancelled and nothing is sent (audit P17).
        let token: String?
        do {
            token = try await NumberVerification.race(deadline - clock.monotonicSeconds(),
                                                      onTimeout: .failure(TransportError.timedOut)) {
                try await source.fetchOperatorToken()
            }
        } catch TransportError.timedOut {
            throw TransportError.timedOut
        } catch {
            token = nil
        }
        guard deadline - clock.monotonicSeconds() > 0 else { throw TransportError.timedOut }
        guard let bare = token, AuthorizeURL.nonBlank(bare) else {
            if let unavailable = unavailable { throw unavailable }
            throw AuthorizationError("access_denied",
                                     "network authentication failed and no operator token is available")
        }
        let routeTech = await observedWithin(deadline)
        do {
            return try await follow(request, start: try request.withOperatorToken(bare), cellularOnly: false,
                                    method: .operatorToken, accessTech: routeTech, deadline: deadline)
        } catch let refused as AuthorizationError where refused.error == "invalid_request" {
            // Contract C2: a gateway that no longer takes the device-carried
            // token answers invalid_request. Named apart so the app knows the
            // path is closed rather than its request malformed.
            throw AuthorizationError(AuthorizationError.operatorTokenNotAccepted, refused.serverDescription,
                                     httpStatus: refused.httpStatus)
        }
    }

    /// The default-route bearer, read off the caller's task and inside the
    /// budget (audit P21). The probe blocks a thread for up to its own window,
    /// so it runs on a global queue; when the budget ends first the answer is
    /// `.unknown` - advisory only, never an assurance input.
    private func observedWithin(_ deadline: TimeInterval) async -> AccessTech {
        let probe = observed
        let left = deadline - clock.monotonicSeconds()
        return (try? await NumberVerification.race(left, onTimeout: .success(AccessTech.unknown)) {
            await withCheckedContinuation { (done: CheckedContinuation<AccessTech, Never>) in
                DispatchQueue.global(qos: .userInitiated).async { done.resume(returning: probe()) }
            }
        }) ?? .unknown
    }

    /// Runs `operation` for at most `seconds`; then answers `onTimeout` and
    /// cancels the operation. Also answers `CancellationError` at once when the
    /// caller's task is cancelled. The timer is a task, cancelled as soon as
    /// there is an answer.
    static func race<T>(_ seconds: TimeInterval, onTimeout: Result<T, Error>,
                        _ operation: @escaping () async throws -> T) async throws -> T {
        guard seconds > 0 else { return try onTimeout.get() }
        let once = OneShot<T>()
        let work = Task {
            do {
                once.resume(.success(try await operation()))
            } catch {
                once.resume(.failure(error))
            }
        }
        let timer = Task {
            try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            if !Task.isCancelled { once.resume(onTimeout) }
        }
        defer {
            work.cancel()
            timer.cancel()
        }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { once.install($0) }
        } onCancel: {
            once.resume(.failure(CancellationError()))
        }
    }

    // MARK: - redirects

    private func follow(_ request: AuthorizeURL, start: URL, cellularOnly: Bool,
                        method: AuthorizationResult.Method, accessTech: AccessTech,
                        deadline: TimeInterval) async throws -> AuthorizationResult {
        var current = start
        for _ in 0...max(0, configuration.maxRedirects) {
            try AuthorizeURL.requireTransport(current, allowInsecureHTTP: configuration.allowInsecureHTTPForLab,
                                              what: "authorization hop")
            let answer = try await get(current, cellularOnly: cellularOnly, deadline: deadline)
            if [301, 302, 303, 307, 308].contains(answer.status) {
                guard !answer.ambiguousLocation else {
                    throw AuthorizationError("invalid_response", "two different Location headers",
                                             httpStatus: answer.status)
                }
                guard let location = answer.location, !location.isEmpty else {
                    throw AuthorizationError("invalid_response", "redirect without a Location",
                                             httpStatus: answer.status)
                }
                guard let next = URL(string: location, relativeTo: current)?.absoluteURL else {
                    throw AuthorizationError("invalid_response", "redirect Location is not a URI",
                                             httpStatus: answer.status)
                }
                if request.isRedirect(next) {
                    return try request.complete(next, method: method, accessTech: accessTech,
                                                expectedIssuer: configuration.expectedIssuer)
                }
                // The server chose this hop. A target the SDK will not load
                // (http outside the lab, another scheme, no host) is the
                // server's answer being unusable - not `AuthorizeURL.Invalid`,
                // which tells the app its backend built a bad request.
                // The lab switch admits an http first URL and http -> http hops
                // only: once a chain is on https it never steps down.
                let stayHTTP = configuration.allowInsecureHTTPForLab && current.scheme?.lowercased() == "http"
                guard AuthorizeURL.isLoadable(next, allowInsecureHTTP: stayHTTP) else {
                    throw AuthorizationError("invalid_response", "redirect to a URL the SDK will not load",
                                             httpStatus: answer.status)
                }
                // RFC 9110 §4.2.4: userinfo in an http(s) URI from an untrusted
                // source is an error.
                let parts = URLComponents(url: next, resolvingAgainstBaseURL: false)
                guard parts?.percentEncodedUser == nil, parts?.percentEncodedPassword == nil else {
                    throw AuthorizationError("invalid_response", "redirect to a URL with userinfo",
                                             httpStatus: answer.status)
                }
                if let allowed = configuration.allowedRedirectHosts, !allowed.isEmpty,
                   !allowed.contains(where: { $0.lowercased() == next.host?.lowercased() }) {
                    throw AuthorizationError("invalid_response", "redirect to a host that is not allowed",
                                             httpStatus: answer.status)
                }
                current = next
                continue
            }
            throw NumberVerification.direct(answer)
        }
        throw AuthorizationError("too_many_redirects", "more than \(configuration.maxRedirects) redirects")
    }

    static func direct(_ answer: HTTPHead) -> AuthorizationError {
        if (200..<300).contains(answer.status) {
            return AuthorizationError("interaction_required",
                                      "the authorization server answered with a page instead of a redirect",
                                      httpStatus: answer.status)
        }
        let pattern = "\"error\"\\s*:\\s*\"([A-Za-z0-9_.-]{1,64})\""
        if let regex = try? NSRegularExpression(pattern: pattern),
           let match = regex.firstMatch(in: answer.body, range: NSRange(answer.body.startIndex..., in: answer.body)),
           let range = Range(match.range(at: 1), in: answer.body) {
            return AuthorizationError(String(answer.body[range]), nil, httpStatus: answer.status)
        }
        return AuthorizationError(answer.status >= 500 ? "server_error" : "invalid_request", nil,
                                  httpStatus: answer.status)
    }

    // MARK: - transport

    private func get(_ url: URL, cellularOnly: Bool, deadline: TimeInterval) async throws -> HTTPHead {
        var last: Error = TransportError.timedOut
        for attempt in 0...max(0, configuration.transportRetries) {
            // Cancelling the task is the only way an app can stop this call:
            // no hop and no retry starts after it.
            try Task.checkCancellation()
            let left = deadline - clock.monotonicSeconds()
            guard left > 0 else { throw TransportError.timedOut }
            if attempt > 0 {
                let pause = min(0.25 * Double(attempt), left)
                try await Task.sleep(nanoseconds: UInt64(pause * 1_000_000_000))
            }
            do {
                return try await transport.get(url, cellularOnly: cellularOnly,
                                               timeout: min(configuration.perHopTimeout,
                                                            max(0.001, deadline - clock.monotonicSeconds())))
            } catch TransportError.cellularUnavailable {
                // Not a blip: there is no cellular path. Retrying cannot help.
                throw TransportError.cellularUnavailable
            } catch let cancelled as CancellationError {
                throw cancelled
            } catch {
                last = error
            }
        }
        throw last
    }
}

/// Delivers the first of several outcomes to one continuation, exactly once,
/// whichever arrives first: the outcome or the continuation.
final class OneShot<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Error>?
    private var outcome: Result<T, Error>?
    private var delivered = false

    func install(_ continuation: CheckedContinuation<T, Error>) {
        settle { $0.continuation = continuation }
    }

    func resume(_ result: Result<T, Error>) {
        settle { if $0.outcome == nil { $0.outcome = result } }
    }

    private func settle(_ change: (OneShot<T>) -> Void) {
        lock.lock()
        change(self)
        guard !delivered, let continuation = continuation, let outcome = outcome else {
            lock.unlock()
            return
        }
        delivered = true
        lock.unlock()
        continuation.resume(with: outcome)
    }
}

/// The two clocks the SDK can read, behind one seam so a test can step one
/// without the other. Budgets use `monotonicSeconds` only: the wall clock can
/// step when the network sets the time or the user changes it.
struct SdkClock {
    /// Seconds on a clock that only moves forward (`DispatchTime`, system uptime).
    let monotonicSeconds: () -> TimeInterval
    /// Seconds since 1970; may step in either direction.
    let wallSeconds: () -> TimeInterval

    static let system = SdkClock(
        monotonicSeconds: { TimeInterval(DispatchTime.now().uptimeNanoseconds) / 1_000_000_000 },
        wallSeconds: { Date().timeIntervalSince1970 })
}
