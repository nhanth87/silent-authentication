/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * SilentLogin: SIM-based (TS.43 operator token) first, network-based fallback.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import Foundation

/// One login call that tries CAMARA Number Verification the SIM-based way first
/// and the network-based way second.
///
/// ```
///  SIM-based (v2)   source configured? ─► fetch a GSMA TS.43 temporary token (simBudget)
///                   ─► bank backend presents it to the gateway (JWT bearer
///                      sub=operatortoken:… or CIBA login_hint=operatortoken:…)
///                   ─► the bank's answer ............................ path SIM_BASED
///      │ no source / no token / source failed / budget over / token unusable
///      ▼ (the reason is kept)
///  Network (v1)     bank backend builds /authorize (PKCE, state, prompt=none)
///                   ─► NumberVerification.authorize over the cellular interface
///                   ─► bank backend redeems code + state ─► the bank's answer . path NETWORK
///      │ v1 failed
///      ▼
///  SilentLogin.Failure(simReason, networkError) — fall back to OTP / passkey
/// ```
///
/// The device never puts the token in a URL: it hands it to the bank backend,
/// which presents it itself (CAMARA NV r4.2 operator-token forms). A token the
/// gateway could redeem and whose verification says "not this number" is the
/// bank's answer, never a reason to try the network path.
///
/// Errors thrown by the bank backend (its transport) end the call unchanged: the
/// network path would need the same backend. Cancelling the caller's task ends
/// the call with `CancellationError`, never with a fallback.
///
/// Privacy: nothing is logged; `description` of every type here names the path
/// and the reason codes only — never the token, the code, the state or the answer.
public final class SilentLogin {

    /// Which paths to try.
    public enum Mode: String, Sendable {
        /// SIM-based first; network-based when the SIM-based path cannot be used.
        case simThenNetwork = "SIM_THEN_NETWORK"
        /// Network-based only; the token source is never asked.
        case networkOnly = "NETWORK_ONLY"
        /// SIM-based only; the network path never runs.
        case simOnly = "SIM_ONLY"
    }

    /// The path that produced the answer.
    public enum Path: String, Sendable {
        case simBased = "SIM_BASED"
        case network = "NETWORK"
    }

    /// Why the SIM-based path was not used. The raw values are the codes every
    /// SDK reports for the same condition.
    public enum SimReason: String, Sendable {
        /// No `OperatorTokenSource` configured.
        case noTokenSource = "no_token_source"
        /// The source returned nil or a blank token.
        case noToken = "no_token"
        /// The source threw.
        case tokenSourceFailed = "token_source_failed"
        /// The source did not answer within `simBudget`.
        case tokenSourceTimeout = "token_source_timeout"
        /// The bank backend could not redeem the token (expired, already used,
        /// refused by the gateway).
        case tokenUnusable = "token_unusable"
    }

    public struct Configuration {
        /// Default: SIM-based first.
        public var mode: Mode = .simThenNetwork
        /// Source of the GSMA TS.43 temporary token; nil means the SIM-based path
        /// is unavailable (`no_token_source`). On iOS this is normally an
        /// ``AppClipOperatorTokenSource``.
        public var operatorTokens: OperatorTokenSource?
        /// Time the source may take, in seconds. Separate from the network
        /// path's own budget. 60 s by default because on iOS the user leaves the
        /// app for the operator's App Clip and comes back. A source still busy
        /// at the end is cancelled and its late answer dropped, even if it
        /// ignores cancellation.
        public var simBudget: TimeInterval = 60
        /// The network path's settings (requirement, expectedIssuer,
        /// allowedRedirectHosts, …). Its `operatorTokens` is ignored: inside
        /// SilentLogin the network path never uses a token source of its own.
        public var network = NumberVerification.Configuration()

        public init() {}
    }

    /// The app's link to its bank backend, generic in the bank's answer.
    ///
    /// A struct of closures rather than a protocol with an associated type:
    /// the app passes three calls on the client it already has, with no
    /// conforming type to declare, and `run` needs no generic constraint at the
    /// call site. Do not use an optional `Answer`: nil from `withOperatorToken`
    /// means "unusable token".
    public struct Backend<Answer> {
        /// The backend presented the token to the gateway. Return the bank's
        /// answer (a false verdict is an answer), or nil when the token could
        /// not be redeemed — only then does the SDK try the network path.
        /// Throw on a transport error: the call ends with that error.
        public var withOperatorToken: (_ token: String) async throws -> Answer?
        /// The authorization URL the backend built (PKCE S256, `state`,
        /// `prompt=none`).
        public var startNetworkLogin: () async throws -> String
        /// The backend redeems the code and calls `/verify`.
        public var completeNetworkLogin: (_ code: String, _ state: String) async throws -> Answer

        public init(withOperatorToken: @escaping (_ token: String) async throws -> Answer?,
                    startNetworkLogin: @escaping () async throws -> String,
                    completeNetworkLogin: @escaping (_ code: String, _ state: String) async throws -> Answer) {
            self.withOperatorToken = withOperatorToken
            self.startNetworkLogin = startNetworkLogin
            self.completeNetworkLogin = completeNetworkLogin
        }
    }

    /// The bank's answer and the path that produced it.
    public struct Result<Answer>: CustomStringConvertible, CustomReflectable {
        public let path: Path
        public let answer: Answer
        /// Why the SIM-based path was not used; nil when it was used or skipped
        /// (`networkOnly`).
        public let simReason: SimReason?

        /// Path and reason only: the answer is the bank's and stays off logs.
        public var description: String {
            "SilentLogin.Result(path: \(path.rawValue), simReason: \(simReason?.rawValue ?? "none"))"
        }

        public var customMirror: Mirror {
            Mirror(self, children: ["path": path.rawValue, "simReason": simReason?.rawValue ?? "none"],
                   displayStyle: .struct)
        }
    }

    /// Every path tried failed. Fall back to OTP / passkey, never proceed.
    public struct Failure: Error, Equatable, CustomStringConvertible {
        /// The SIM-based reason; nil when that path was skipped (`networkOnly`).
        public let simReason: SimReason?
        /// The network path's error code: `cellular_unavailable`, `timeout`,
        /// `invalid_authorize_url`, `network_error`, or the OAuth / SDK code of
        /// the authorization server's refusal unchanged (`access_denied`,
        /// `login_required`, `invalid_state`, `invalid_issuer`, …); nil when
        /// that path was skipped (`simOnly`). The codes match the other SDKs'.
        /// A cancelled task is `CancellationError`, not a code.
        public let networkError: String?

        public init(simReason: SimReason?, networkError: String?) {
            self.simReason = simReason
            self.networkError = networkError
        }

        public var description: String {
            "silent login failed (sim: \(simReason?.rawValue ?? "skipped"), network: \(networkError ?? "skipped"))"
                + " - fall back to OTP, never proceed"
        }
    }

    private let configuration: Configuration
    private let verifier: NumberVerification

    /// - Parameter transport: defaults to `CellularHTTPClient` (Network.framework).
    public convenience init(configuration: Configuration = Configuration(),
                            transport: AuthorizeTransport? = nil) {
        self.init(configuration: configuration, transport: transport, radio: nil, observed: nil)
    }

    /// Test seam: the radio and the observed bearer of the network path.
    init(configuration: Configuration, transport: AuthorizeTransport?,
         radio: (() -> AccessTech)?, observed: (() -> AccessTech)?) {
        self.configuration = configuration
        var network = configuration.network
        // Contract S6: the network path is v1 only. A token source left on its
        // configuration would put the token into the /authorize URL.
        network.operatorTokens = nil
        self.verifier = NumberVerification(configuration: network, transport: transport,
                                           radio: radio, observed: observed)
    }

    /// Runs the login. See the type's documentation for the order.
    public func run<Answer>(_ backend: Backend<Answer>) async throws -> Result<Answer> {
        var simReason: SimReason?
        if configuration.mode != .networkOnly {
            switch try await simBased(backend) {
            case .answered(let answer):
                return Result(path: .simBased, answer: answer, simReason: nil)
            case .unavailable(let reason):
                simReason = reason
            }
            if configuration.mode == .simOnly {
                throw Failure(simReason: simReason, networkError: nil)
            }
        }
        try Task.checkCancellation()
        let authorizeURL = try await backend.startNetworkLogin()
        let authorization: AuthorizationResult
        do {
            authorization = try await verifier.authorize(authorizeURL)
        } catch let cancelled as CancellationError {
            throw cancelled
        } catch {
            throw Failure(simReason: simReason, networkError: SilentLogin.networkCode(error))
        }
        let answer = try await backend.completeNetworkLogin(authorization.code, authorization.state)
        return Result(path: .network, answer: answer, simReason: simReason)
    }

    // MARK: - SIM-based path

    private enum SimOutcome<Answer> {
        case answered(Answer)
        case unavailable(SimReason)
    }

    private struct SourceTimedOut: Error {}

    private func simBased<Answer>(_ backend: Backend<Answer>) async throws -> SimOutcome<Answer> {
        guard let source = configuration.operatorTokens else { return .unavailable(.noTokenSource) }
        let token: String?
        do {
            // The resume-once race of NumberVerification: on expiry the source
            // is cancelled and the call goes on at once, even if the source
            // never returns; a late token is dropped.
            token = try await NumberVerification.race(configuration.simBudget,
                                                      onTimeout: .failure(SourceTimedOut())) {
                try await source.fetchOperatorToken()
            }
        } catch is SourceTimedOut {
            return .unavailable(.tokenSourceTimeout)
        } catch {
            // The caller's cancellation is not a source failure.
            if Task.isCancelled { throw CancellationError() }
            return .unavailable(.tokenSourceFailed)
        }
        try Task.checkCancellation()
        guard let bare = token, AuthorizeURL.nonBlank(bare) else { return .unavailable(.noToken) }
        guard let answer = try await backend.withOperatorToken(bare) else { return .unavailable(.tokenUnusable) }
        return .answered(answer)
    }

    // MARK: - network-path error codes

    /// The network path's error as a short code, the strings the Android
    /// SilentLogin sets. Never a URL, a code or a number.
    static func networkCode(_ error: Error) -> String {
        switch error {
        case is CellularBearer.Unavailable:
            return "cellular_unavailable"
        case let transport as TransportError where transport == .cellularUnavailable:
            return "cellular_unavailable"
        case let transport as TransportError where transport == .timedOut:
            // The network path's own budget (15 s) ran out.
            return "timeout"
        case let refused as AuthorizationError:
            // OAuth and SDK codes pass through unchanged.
            return refused.error
        case is AuthorizeURL.Invalid:
            // The backend built a request the device refuses (no prompt=none,
            // no S256, …). The rule itself stays off the code.
            return "invalid_authorize_url"
        default:
            return "network_error"
        }
    }
}
