/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * Operator-token source through the operator's App Clip.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// Gets a GSMA TS.43 temporary token (operator token) on iOS through the
/// **operator's** App Clip, for ``SilentLogin``'s SIM-based path.
///
/// A third-party iOS app cannot obtain the token itself (no API runs EAP-AKA
/// against the SIM; see the README, "SIM-based verification on iOS"). The
/// operator can: its App Clip, shipped with Apple carrier entitlements, asks the
/// operator's entitlement server for a token and hands it back to the bank app.
///
/// ```
///  bank app ──open──► https://<operator App Clip URL>?…&return_uri=<returnURL>&state=<random>
///                     (the user leaves the bank app; the App Clip card appears)
///  App Clip ──► operator entitlement server ──► temporary token
///  App Clip ──open──► <returnURL>?state=<same>&token=<token>      (or &error=<code>)
///  bank app: .onOpenURL { _ = source.handle($0) }  ──► fetchOperatorToken() returns the token
/// ```
///
/// Not silent: the user leaves the app and comes back. Give ``SilentLogin`` a
/// budget that allows for it (60 s by default on iOS).
///
/// The token must be the **bare** temporary token issued by the operator's
/// entitlement server, which the bank backend presents as `operatortoken:<token>`
/// — not a token encrypted for an aggregator. Parameter names are agreed with
/// the operator (``ParameterNames``).
///
/// Rules:
/// - `state` is 32 random bytes, base64url, fresh per call (the size RFC 7636
///   §7.1 recommends for the PKCE verifier; RFC 9700 §2.1 asks for one-time
///   CSRF tokens bound to the request). A callback is taken only when its
///   scheme, host and path are those of `returnURL` and its `state` equals the
///   pending one (constant time). Everything else is ignored and changes nothing.
/// - One pending request: a new fetch ends the previous one with nil.
/// - nil on an error callback, on cancellation, or when iOS could not open the
///   operator URL. Never throws.
/// - Nothing is logged; the type prints no state and no token.
public final class AppClipOperatorTokenSource: OperatorTokenSource, @unchecked Sendable {

    /// Query parameter names agreed with the operator.
    public struct ParameterNames: Equatable, Sendable {
        /// Carries `returnURL` on the operator URL.
        public var returnURI: String
        /// Carries the state, both ways.
        public var state: String
        /// Carries the token on the callback.
        public var token: String
        /// Present on the callback when the App Clip could not get a token.
        public var error: String

        public init(returnURI: String = "return_uri", state: String = "state", token: String = "token",
                    error: String = "error") {
            self.returnURI = returnURI
            self.state = state
            self.token = token
            self.error = error
        }
    }

    /// The configuration cannot be used.
    public struct InvalidURL: Error, Equatable, CustomStringConvertible {
        public let rule: String
        public var description: String { "App Clip token source refused: \(rule)" }
    }

    /// Longest token accepted on the callback, in UTF-8 bytes.
    public static let maxTokenLength = 4096

    public let operatorURL: URL
    public let returnURL: URL
    public let parameterNames: ParameterNames

    private let open: @Sendable (URL) async -> Bool
    private let lock = NSLock()
    private var pending: Request?

    /// - Parameters:
    ///   - operatorURL: the operator's App Clip invocation URL (https). Its own
    ///     query is kept; it must not already carry the return URI or the state.
    ///   - returnURL: the bank app's universal link the App Clip returns to (https).
    ///   - parameterNames: as agreed with the operator.
    ///   - open: opens a URL and says whether iOS could; inject it in tests.
    public init(operatorURL: URL, returnURL: URL, parameterNames: ParameterNames = ParameterNames(),
                open: @escaping @Sendable (URL) async -> Bool) throws {
        try Self.requireHTTPS(operatorURL, "operator URL")
        try Self.requireHTTPS(returnURL, "return URL")
        let names = [parameterNames.returnURI, parameterNames.state, parameterNames.token, parameterNames.error]
        guard names.allSatisfy({ !$0.isEmpty }), Set(names).count == names.count else {
            throw InvalidURL(rule: "parameter names must be non-empty and distinct")
        }
        let existing = URLComponents(url: operatorURL, resolvingAgainstBaseURL: false)?.queryItems ?? []
        guard !existing.contains(where: { $0.name == parameterNames.returnURI || $0.name == parameterNames.state })
        else {
            throw InvalidURL(rule: "operator URL already carries the return URI or the state")
        }
        self.operatorURL = operatorURL
        self.returnURL = returnURL
        self.parameterNames = parameterNames
        self.open = open
    }

    #if canImport(UIKit)
    /// Same, opening the operator URL with `UIApplication.shared.open`.
    @available(iOSApplicationExtension, unavailable)
    public convenience init(operatorURL: URL, returnURL: URL,
                            parameterNames: ParameterNames = ParameterNames()) throws {
        try self.init(operatorURL: operatorURL, returnURL: returnURL, parameterNames: parameterNames,
                      open: { url in await AppClipOperatorTokenSource.openWithApplication(url) })
    }

    @available(iOSApplicationExtension, unavailable)
    @MainActor
    private static func openWithApplication(_ url: URL) async -> Bool {
        await UIApplication.shared.open(url)
    }
    #endif

    // MARK: - fetch

    public func fetchOperatorToken() async throws -> String? {
        let state = Self.freshState()
        guard let target = invocationURL(state: state) else { return nil }
        let request = Request(state: state)
        lock.lock()
        let previous = pending
        pending = request
        lock.unlock()
        previous?.finish(nil)

        return await withTaskCancellationHandler {
            // Cancelled before the operator was even asked: do not send the user away.
            if Task.isCancelled {
                end(request)
            } else if !(await open(target)) {
                end(request)
            }
            return await request.wait()
        } onCancel: {
            end(request)
        }
    }

    // MARK: - callback

    /// Offers a URL the app received (`onOpenURL`, a universal-link
    /// `NSUserActivity`). Returns true when it was this source's callback and was
    /// consumed; false otherwise, with nothing changed.
    public func handle(_ url: URL) -> Bool {
        guard matchesReturnURL(url),
              let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems else { return false }
        let names = parameterNames
        func single(_ name: String) -> (present: Bool, value: String?, repeated: Bool) {
            let found = items.filter { $0.name == name }
            return (!found.isEmpty, found.first?.value, found.count > 1)
        }
        let state = single(names.state), token = single(names.token), error = single(names.error)
        guard !state.repeated, !token.repeated, !error.repeated, let offered = state.value else { return false }

        let value: String?
        if error.present {
            value = nil                                     // fail closed, even with a token beside it
        } else if let bare = token.value, AuthorizeURL.nonBlank(bare),
                  bare.utf8.count <= Self.maxTokenLength {
            value = bare
        } else {
            return false
        }

        lock.lock()
        guard let request = pending, AuthorizeURL.constantTimeEquals(request.state, offered) else {
            lock.unlock()
            return false
        }
        pending = nil
        lock.unlock()
        request.finish(value)
        return true
    }

    // MARK: - internals

    /// One outstanding fetch, answered exactly once.
    private final class Request: @unchecked Sendable {
        let state: String
        private let once = OneShot<String?>()

        init(state: String) { self.state = state }

        func finish(_ token: String?) { once.resume(.success(token)) }

        func wait() async -> String? {
            (try? await withCheckedThrowingContinuation { once.install($0) }) ?? nil
        }
    }

    private func end(_ request: Request) {
        lock.lock()
        if pending === request { pending = nil }
        lock.unlock()
        request.finish(nil)
    }

    private func invocationURL(state: String) -> URL? {
        guard var components = URLComponents(url: operatorURL, resolvingAgainstBaseURL: false) else { return nil }
        let added = "\(AuthorizeURL.encode(parameterNames.returnURI))=\(AuthorizeURL.encode(returnURL.absoluteString))"
            + "&\(AuthorizeURL.encode(parameterNames.state))=\(AuthorizeURL.encode(state))"
        if let existing = components.percentEncodedQuery, !existing.isEmpty {
            components.percentEncodedQuery = existing + "&" + added
        } else {
            components.percentEncodedQuery = added
        }
        return components.url
    }

    private func matchesReturnURL(_ url: URL) -> Bool {
        guard let got = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let want = URLComponents(url: returnURL, resolvingAgainstBaseURL: false) else { return false }
        func path(_ c: URLComponents) -> String { c.percentEncodedPath.isEmpty ? "/" : c.percentEncodedPath }
        return got.scheme?.lowercased() == want.scheme?.lowercased()
            && got.host?.lowercased() == want.host?.lowercased()
            && path(got) == path(want)
    }

    /// 32 bytes from the system's cryptographically secure generator,
    /// base64url without padding (43 characters).
    static func freshState() -> String {
        var generator = SystemRandomNumberGenerator()
        let bytes = (0..<32).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
        return Data(bytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func requireHTTPS(_ url: URL, _ what: String) throws {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme?.lowercased() == "https",
              let host = components.host, !host.isEmpty else {
            throw InvalidURL(rule: "\(what) must be https with a host")
        }
        guard components.user == nil, components.password == nil else {
            throw InvalidURL(rule: "\(what) must not carry credentials")
        }
    }
}
