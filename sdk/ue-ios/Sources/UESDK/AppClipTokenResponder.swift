/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * The operator's App Clip side of AppClipOperatorTokenSource.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import Foundation

/// Answers, inside the **operator's** App Clip, the invocation a bank app's
/// ``AppClipOperatorTokenSource`` opens, and sends the GSMA TS.43 temporary
/// token (operator token) back to the bank app.
///
/// ```
///  iOS ──NSUserActivity(browsing web)──► App Clip: responder.invocation(from:)
///        https://<operator clip URL>?…&return_uri=<bank return URL>&state=<bank state>
///  App Clip ──token closure──► operator carrier-token / TS.43 client ──► temporary token
///  App Clip ──open──► <bank return URL>?state=<same>&token=<token>
///                     (or &error=access_denied when there is no token,
///                         &error=server_error when the client failed)
/// ```
///
/// The operator wires: the App Clip experience for its invocation URL (and the
/// `appclips:` entry of the Associated Domains file on that host), the list of
/// registered bank return URLs, and the token closure — its own client of its
/// entitlement server. Parameter names are those agreed with the banks
/// (``AppClipOperatorTokenSource/ParameterNames``, the same defaults).
///
/// Rules:
/// - `return_uri` must equal one registered return URL: scheme and host
///   compared without case, the port with the scheme's default filled in,
///   path and query byte for byte — no prefix, suffix or normalisation (RFC
///   9700 §2.1: exact string matching of redirection URIs). It must be https
///   with a host and carry no userinfo (RFC 9110 §4.2.4) and no fragment.
/// - `state` must be present, base64url without padding (the alphabet of RFC
///   4648 §5, as RFC 7636 §2 uses it) and at most 128 characters. It is echoed
///   unchanged; the bank checks it.
/// - Any query parameter given twice refuses the whole invocation.
/// - A refused invocation opens **nothing** and asks for no token: a redirect
///   to a URL that is not registered would make the App Clip an open
///   redirector carrying a subscriber's token (RFC 9700 §4.11.1).
/// - The token goes back only when it is non-blank and at most
///   ``AppClipOperatorTokenSource/maxTokenLength`` UTF-8 bytes (what the bank
///   accepts); otherwise `error=server_error`. The error codes are OAuth 2.0
///   authorization error codes (RFC 6749 §4.1.2.1, the response RFC 9700
///   §4.11.2 refers to); the bank's source maps every error to "no token".
/// - Nothing is logged; no type here prints the state or the token.
public final class AppClipTokenResponder: @unchecked Sendable {

    /// The names agreed with the banks; the bank's source uses the same type.
    public typealias ParameterNames = AppClipOperatorTokenSource.ParameterNames

    /// The responder cannot be built with this configuration.
    public struct InvalidConfiguration: Error, Equatable, CustomStringConvertible {
        public let rule: String
        public var description: String { "App Clip token responder refused its configuration: \(rule)" }
    }

    /// The invocation cannot be answered. Nothing was opened. The rule names a
    /// parameter by its role and never echoes a value from the URL.
    public struct Refused: Error, Equatable, CustomStringConvertible {
        public let rule: String
        public var description: String { "App Clip token request refused: \(rule)" }
    }

    /// An invocation that may be answered. Built only by
    /// ``AppClipTokenResponder/invocation(from:)``.
    public struct Invocation: Equatable, Sendable, CustomStringConvertible, CustomReflectable {
        /// The registered bank return URL the answer goes to.
        public let returnURL: URL
        /// The bank's state, echoed unchanged.
        public let state: String

        fileprivate init(returnURL: URL, state: String) {
            self.returnURL = returnURL
            self.state = state
        }

        /// The return URL's host only: the state stays off logs.
        public var description: String { "AppClipTokenResponder.Invocation(returnHost: \(returnURL.host ?? "?"))" }

        public var customMirror: Mirror {
            Mirror(self, children: ["returnHost": returnURL.host ?? "?"], displayStyle: .struct)
        }
    }

    /// What the responder did.
    public struct Outcome: Equatable, Sendable, CustomStringConvertible {
        public enum Kind: String, Sendable {
            /// The token went back to the bank.
            case token = "token"
            /// No token from the operator's client: `error=access_denied`.
            case accessDenied = "access_denied"
            /// The operator's client failed or its token is unusable: `error=server_error`.
            case serverError = "server_error"
            /// The invocation was refused; nothing was opened.
            case refused = "refused"
        }

        public let kind: Kind
        /// Whether iOS could open the bank's return URL; always false for `refused`.
        public let opened: Bool
        /// The refusal rule, for `refused` only.
        public let rule: String?

        public var description: String {
            "AppClipTokenResponder.Outcome(\(kind.rawValue), opened: \(opened)"
                + (rule.map { ", rule: \($0)" } ?? "") + ")"
        }
    }

    /// Longest `state` accepted, in characters. The bank's source sends 43.
    public static let maxStateLength = 128

    public let allowedReturnURLs: [URL]
    public let parameterNames: ParameterNames

    private let allowed: [Target]
    private let open: @Sendable (URL) async -> Bool

    /// - Parameters:
    ///   - allowedReturnURLs: the registered return URLs of the banks this App
    ///     Clip answers (https, a host, no userinfo, no fragment; a query of
    ///     their own is allowed but must not use the agreed parameter names).
    ///   - parameterNames: as agreed with the banks.
    ///   - open: opens a URL and says whether iOS could (in the App Clip:
    ///     `UIApplication.shared.open`, or SwiftUI's `openURL`).
    public init(allowedReturnURLs: [URL], parameterNames: ParameterNames = ParameterNames(),
                open: @escaping @Sendable (URL) async -> Bool) throws {
        let names = [parameterNames.returnURI, parameterNames.state, parameterNames.token, parameterNames.error]
        guard names.allSatisfy({ !$0.isEmpty }), Set(names).count == names.count else {
            throw InvalidConfiguration(rule: "parameter names must be non-empty and distinct")
        }
        guard !allowedReturnURLs.isEmpty else {
            throw InvalidConfiguration(rule: "no allowed return URL")
        }
        var targets: [Target] = []
        for url in allowedReturnURLs {
            let target: Target
            do {
                target = try Target(url)
            } catch let refused as Refused {
                throw InvalidConfiguration(rule: "allowed " + refused.rule.replacingOccurrences(
                    of: "return_uri", with: "return URL"))
            }
            let own = (try? AuthorizeURL.query(url)) ?? [:]
            guard own[parameterNames.state] == nil, own[parameterNames.token] == nil,
                  own[parameterNames.error] == nil else {
                throw InvalidConfiguration(rule: "an allowed return URL already carries the state, token or error")
            }
            targets.append(target)
        }
        self.allowedReturnURLs = allowedReturnURLs
        self.parameterNames = parameterNames
        self.allowed = targets
        self.open = open
    }

    // MARK: - reading the invocation

    /// Reads the URL the App Clip was invoked with. Throws ``Refused``.
    public func invocation(from url: URL) throws -> Invocation {
        guard url.scheme?.lowercased() == "https" else {
            throw Refused(rule: "invocation URL must be https")
        }
        let query: [String: String]
        do {
            query = try AuthorizeURL.query(url)
        } catch let invalid as AuthorizeURL.Invalid where invalid.rule == "parameter repeated" {
            // Any name, not only the agreed ones: a second value is never resolved.
            throw Refused(rule: "a parameter is repeated")
        } catch {
            throw Refused(rule: "query is not valid percent-encoding")
        }

        guard let rawReturn = query[parameterNames.returnURI], !rawReturn.isEmpty else {
            throw Refused(rule: "return_uri missing")
        }
        guard let returnURL = URL(string: rawReturn) else {
            throw Refused(rule: "return_uri must be https with a host")
        }
        let target = try Target(returnURL)
        guard allowed.contains(target) else {
            throw Refused(rule: "return_uri is not an allowed return URL")
        }

        guard let state = query[parameterNames.state], !state.isEmpty else {
            throw Refused(rule: "state missing")
        }
        guard Self.isBase64url(state) else { throw Refused(rule: "state is not base64url") }
        guard state.utf8.count <= Self.maxStateLength else {
            throw Refused(rule: "state is longer than \(Self.maxStateLength) characters")
        }
        return Invocation(returnURL: returnURL, state: state)
    }

    #if canImport(Darwin)
    /// Same, from the activity iOS passes to the App Clip
    /// (`onContinueUserActivity(NSUserActivityTypeBrowsingWeb)` in SwiftUI,
    /// `scene(_:willConnectTo:options:)` / `scene(_:continue:)` in UIKit). An
    /// activity of another type or without a URL is refused, as in
    /// ``AppClipInvocation``.
    public func invocation(from activity: NSUserActivity) throws -> Invocation {
        guard activity.activityType == NSUserActivityTypeBrowsingWeb else {
            throw Refused(rule: "not a web-browsing invocation")
        }
        guard let url = activity.webpageURL else {
            throw Refused(rule: "no invocation URL (relaunched from a notification or the App Switcher)")
        }
        return try invocation(from: url)
    }

    /// Reads the activity and answers it, as `respond(to: URL, token:)` does.
    public func respond(to activity: NSUserActivity, token: () async throws -> String?) async -> Outcome {
        do {
            return await respond(to: try invocation(from: activity), token: token)
        } catch let refused as Refused {
            return Outcome(kind: .refused, opened: false, rule: refused.rule)
        } catch {
            return Outcome(kind: .refused, opened: false, rule: "invocation unreadable")
        }
    }
    #endif

    // MARK: - answering

    /// Reads the invocation URL and answers it: a refused invocation opens
    /// nothing and the token closure is not called.
    ///
    /// - Parameter token: the operator's client; returns the bare temporary
    ///   token, nil when there is none, or throws when it failed.
    public func respond(to url: URL, token: () async throws -> String?) async -> Outcome {
        let invocation: Invocation
        do {
            invocation = try self.invocation(from: url)
        } catch let refused as Refused {
            return Outcome(kind: .refused, opened: false, rule: refused.rule)
        } catch {
            return Outcome(kind: .refused, opened: false, rule: "invocation unreadable")
        }
        return await respond(to: invocation, token: token)
    }

    /// Answers an invocation. Its return URL is checked against this
    /// responder's list again, so an invocation read by another responder
    /// cannot widen the list.
    public func respond(to invocation: Invocation, token: () async throws -> String?) async -> Outcome {
        guard let target = try? Target(invocation.returnURL), allowed.contains(target),
              Self.isBase64url(invocation.state), invocation.state.utf8.count <= Self.maxStateLength else {
            return Outcome(kind: .refused, opened: false, rule: "return_uri is not an allowed return URL")
        }
        let kind: Outcome.Kind
        var value: String?
        do {
            if let bare = try await token(), AuthorizeURL.nonBlank(bare) {
                if bare.utf8.count <= AppClipOperatorTokenSource.maxTokenLength {
                    kind = .token
                    value = bare
                } else {
                    kind = .serverError            // the bank would ignore it and wait out its budget
                }
            } else {
                kind = .accessDenied
            }
        } catch {
            kind = .serverError                    // cancellation included: the bank is told at once
        }
        guard let answer = answerURL(invocation, kind: kind, token: value) else {
            return Outcome(kind: .refused, opened: false, rule: "return URL cannot carry the answer")
        }
        return Outcome(kind: kind, opened: await open(answer), rule: nil)
    }

    // MARK: - internals

    private func answerURL(_ invocation: Invocation, kind: Outcome.Kind, token: String?) -> URL? {
        guard var components = URLComponents(url: invocation.returnURL, resolvingAgainstBaseURL: false) else {
            return nil
        }
        var added = "\(AuthorizeURL.encode(parameterNames.state))=\(AuthorizeURL.encode(invocation.state))"
        if kind == .token, let token = token {
            added += "&\(AuthorizeURL.encode(parameterNames.token))=\(AuthorizeURL.encode(token))"
        } else {
            added += "&\(AuthorizeURL.encode(parameterNames.error))=\(kind.rawValue)"
        }
        if let existing = components.percentEncodedQuery, !existing.isEmpty {
            components.percentEncodedQuery = existing + "&" + added
        } else {
            components.percentEncodedQuery = added
        }
        return components.url
    }

    /// A return URL reduced to what is compared.
    private struct Target: Equatable {
        let scheme: String
        let host: String
        let port: Int?
        let path: String
        let query: String?

        init(_ url: URL) throws {
            guard let c = URLComponents(url: url, resolvingAgainstBaseURL: false),
                  c.scheme?.lowercased() == "https", let host = c.host, !host.isEmpty else {
                throw Refused(rule: "return_uri must be https with a host")
            }
            // RFC 9110 §4.2.4: no userinfo in an http(s) URI.
            guard c.percentEncodedUser == nil, c.percentEncodedPassword == nil else {
                throw Refused(rule: "return_uri must not carry userinfo")
            }
            guard c.percentEncodedFragment == nil else {
                throw Refused(rule: "return_uri must not carry a fragment")
            }
            scheme = "https"
            self.host = host.lowercased()
            // RFC 9110 §4.2.2: https defaults to 443.
            port = AuthorizeURL.effectivePort(c)
            path = c.percentEncodedPath.isEmpty ? "/" : c.percentEncodedPath
            query = c.percentEncodedQuery.flatMap { $0.isEmpty ? nil : $0 }
        }
    }

    /// RFC 4648 §5 alphabet (`A-Z a-z 0-9 - _`), no padding, non-empty.
    static func isBase64url(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.allSatisfy { byte in
            (byte >= UInt8(ascii: "A") && byte <= UInt8(ascii: "Z"))
                || (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "z"))
                || (byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9"))
                || byte == UInt8(ascii: "-") || byte == UInt8(ascii: "_")
        }
    }
}
