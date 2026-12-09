/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * Device-side session-tuple poster. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking   // URLSession lives here on Linux
#endif

/// Posts a `TupleSnapshot` to the SAS `POST /session-tuple` endpoint over
/// `URLSession`.
///
/// Body shape mirrors the server DTO (`srcIp`, `srcPort`, `ts`, `msisdn`,
/// `imsi`); null fields are omitted. Contains no authentication logic;
/// approval always happens server-side (fail-closed FSM in the SAS).
///
/// **Transport rules.** The request carries the tenant API key and may carry
/// the number, so the base URL must be `https` (plain `http` only with
/// `allowInsecureHTTPForLab`, lab only) and carry no query, fragment or
/// userinfo. A redirect is never followed: a 3xx answer is an error, not a
/// status, and the key and the number are not sent on to the `Location`.
public final class SessionTupleClient {

    /// nil when `baseUrl` was not usable: `send` then throws `baseError`, the
    /// app does not crash.
    private let baseURL: URL?
    private let baseError: Error?
    private let apiKey: String?
    private let session: BoundedSession
    private let bearer: CellularBearer?
    private let requirement: CellularBearer.Requirement

    /// - Parameters:
    ///   - baseUrl: SAS base URL; a single trailing slash is trimmed.
    ///   - apiKey: sent as `X-Api-Key` only when non-nil and non-empty.
    ///   - timeout: request/resource timeout in seconds (SAS contract: 3).
    ///   - configuration: injectable for tests (URLProtocol stubbing). For a
    ///     real cellular attempt pass
    ///     `CellularBearer.cellularSessionConfiguration(timeout:)`.
    ///   - bearer: observed-bearer gate; nil means "do not check" (lab only).
    ///   - requirement: how strictly cellular is demanded.
    ///   - allowInsecureHTTPForLab: accept an `http://` base URL — lab only,
    ///     never in a release build.
    public init(baseUrl: String,
                apiKey: String? = nil,
                timeout: TimeInterval = 3.0,
                configuration: URLSessionConfiguration = .default,
                bearer: CellularBearer? = nil,
                requirement: CellularBearer.Requirement = .any,
                allowInsecureHTTPForLab: Bool = false) {
        // Not a precondition: a base URL from remote configuration must not be
        // able to crash the login screen. `send` reports it: `URLError(.badURL)`
        // for text that is not a URL, `QrSessionClient.UnusableBaseURL` for one
        // the transport rules refuse.
        do {
            let trimmed = try QrSessionClient.checkedBaseURL(baseUrl, allowInsecureHTTP: allowInsecureHTTPForLab)
            guard let url = URL(string: trimmed) else { throw URLError(.badURL) }
            self.baseURL = url
            self.baseError = nil
        } catch {
            self.baseURL = nil
            self.baseError = error
        }
        self.apiKey = apiKey
        self.bearer = bearer
        self.requirement = requirement
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = timeout
        // Only the status is returned, so no byte of the body is kept.
        self.session = BoundedSession(configuration: configuration, limit: 0)
    }

    deinit {
        session.invalidate()
    }

    /// Sends the snapshot; returns the HTTP status code.
    ///
    /// - Throws: `CellularBearer.Unavailable` when the gate cannot confirm the
    ///   demanded bearer — before any request leaves the device, so the SAS
    ///   never sees a Wi-Fi address presented as cellular. `URLError(.badURL)`
    ///   or `QrSessionClient.UnusableBaseURL` when the base URL given to `init`
    ///   cannot be used. `URLError(.badServerResponse)` for a redirect, which
    ///   is never followed.
    @discardableResult
    public func send(msisdn: String? = nil) async throws -> Int {
        guard let baseURL = baseURL else { throw baseError ?? URLError(.badURL) }
        var declared: AccessTech?
        if let bearer = bearer {
            try bearer.check(requirement)
            let observed = bearer.accessTech()
            declared = observed == .unknown ? nil : observed
        }

        var request = URLRequest(url: baseURL.appendingPathComponent("session-tuple"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let declared = declared {
            request.setValue(declared.rawValue, forHTTPHeaderField: "X-Sas-Access-Tech")
        }
        if let apiKey = apiKey, !apiKey.isEmpty {
            request.setValue(apiKey, forHTTPHeaderField: "X-Api-Key")
        }
        request.httpBody = try JSONEncoder().encode(
            TupleSnapshot(msisdn: msisdn, accessTech: declared))

        let answer = try await session.fetch(request)
        // 3xx: the session did not follow it (BoundedSession's redirect
        // delegate); it is no answer from the SAS either.
        guard answer.status > 0, !(300..<400).contains(answer.status) else {
            throw URLError(.badServerResponse)
        }
        return answer.status
    }
}

