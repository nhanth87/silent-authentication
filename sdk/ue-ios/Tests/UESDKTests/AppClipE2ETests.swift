/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * End to end: SilentLogin v2 through the App Clip round trip, against the
 * packaged sas-ecs (lab operator token) and the reference bank login backend
 * (which presents the token to the packaged sas-camara). Skipped unless
 * UESDK_E2E_BANK and UESDK_E2E_ECS are set; run by scripts/ios-appclip-e2e.sh.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import XCTest
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import UESDK

final class AppClipE2ETests: XCTestCase {

    /// The lab line the ECS issues tokens for (scripts/sdk-e2e/Nv2Conformance.java).
    private static let phone = "+251911111111"
    private static let imsi = "636010000000001"

    private var bank: URL!
    private var ecs: URL!

    override func setUpWithError() throws {
        let env = ProcessInfo.processInfo.environment
        guard let bank = env["UESDK_E2E_BANK"].flatMap(URL.init(string:)),
              let ecs = env["UESDK_E2E_ECS"].flatMap(URL.init(string:)) else {
            throw XCTSkip("set UESDK_E2E_BANK and UESDK_E2E_ECS (scripts/ios-appclip-e2e.sh)")
        }
        self.bank = bank
        self.ecs = ecs
    }

    // MARK: - plain HTTP to the lab services

    private struct HTTPFailure: Error, CustomStringConvertible {
        let description: String
    }

    private static func post(_ url: URL, _ body: [String: String]) async throws -> [String: Any] {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        request.timeoutInterval = 20
        let (data, status): (Data, Int) = try await withCheckedThrowingContinuation { done in
            URLSession.shared.dataTask(with: request) { data, response, error in
                if let error = error {
                    done.resume(throwing: error)
                } else {
                    done.resume(returning: (data ?? Data(), (response as? HTTPURLResponse)?.statusCode ?? 0))
                }
            }.resume()
        }
        guard status == 200, let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw HTTPFailure(description: "\(url.path) answered \(status)")
        }
        return json
    }

    /// A lab operator token from sas-ecs: the call Nv2Conformance.operatorToken() makes.
    private static func labOperatorToken(_ ecs: URL) async throws -> String? {
        let json = try await post(ecs.appendingPathComponent("entitlement/issue"),
                                       ["msisdn": Self.phone, "imsi": Self.imsi, "eapMethod": "EAP-AKA"])
        return json["token"] as? String
    }

    /// The bank's answer to the app, as the reference backend serialises it.
    struct Answer {
        let loginSuccess: Bool
        let hasSession: Bool
    }

    /// The app's link to the reference backend's HTTP endpoints (LoginHttp).
    private final class BankLink: @unchecked Sendable {
        let base: URL
        var loginId: String?
        var startedURL: String?
        init(_ base: URL) { self.base = base }

        var backend: SilentLogin.Backend<Answer> {
            SilentLogin.Backend<Answer>(
                withOperatorToken: { token in
                    let json = try await AppClipE2ETests.post(self.base.appendingPathComponent("api/login/operator-token"),
                                                              ["phone": AppClipE2ETests.phone, "operatorToken": token])
                    if json["tokenUnusable"] as? Bool == true { return nil }
                    return Answer(loginSuccess: json["loginSuccess"] as? Bool == true, hasSession: json["session"] is String)
                },
                startNetworkLogin: {
                    let json = try await AppClipE2ETests.post(self.base.appendingPathComponent("api/login/start"),
                                                              ["phone": AppClipE2ETests.phone])
                    self.loginId = json["loginId"] as? String
                    let url = json["authorizeUrl"] as? String ?? ""
                    self.startedURL = url
                    return url
                },
                completeNetworkLogin: { code, state in
                    let json = try await AppClipE2ETests.post(self.base.appendingPathComponent("api/login/complete"),
                                                              ["loginId": self.loginId ?? "", "code": code, "state": state])
                    return Answer(loginSuccess: json["loginSuccess"] as? Bool == true, hasSession: json["session"] is String)
                })
        }
    }

    /// The network path's transport on a host with no cellular interface: what
    /// CellularHTTPClient reports when no cellular path exists (TransportError.cellularUnavailable).
    private final class NoCellularInterface: AuthorizeTransport, @unchecked Sendable {
        private let lock = NSLock()
        private var _asked: [(URL, Bool)] = []
        var asked: [(URL, Bool)] { lock.lock(); defer { lock.unlock() }; return _asked }

        func get(_ url: URL, cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead {
            lock.lock(); _asked.append((url, cellularOnly)); lock.unlock()
            throw TransportError.cellularUnavailable
        }
    }

    private func silentLogin(_ source: OperatorTokenSource, transport: AuthorizeTransport) -> SilentLogin {
        var configuration = SilentLogin.Configuration()
        configuration.operatorTokens = source
        configuration.simBudget = 30
        configuration.network.allowInsecureHTTPForLab = true      // the packaged lab gateway is plain http
        return SilentLogin(configuration: configuration, transport: transport, radio: nil, observed: nil)
    }

    // MARK: - the two runs

    func testSimBasedLoginThroughTheAppClipRoundTrip() async throws {
        let wire = AppClipRoundTripTests.Wire()
        let ecs: URL = self.ecs
        let source = try AppClipRoundTripTests.wired(wire: wire, answer: { try await Self.labOperatorToken(ecs) })
        let link = BankLink(bank)
        let transport = NoCellularInterface()
        let result = try await silentLogin(source, transport: transport).run(link.backend)
        XCTAssertEqual(result.path, .simBased)
        XCTAssertNil(result.simReason)
        XCTAssertTrue(result.answer.loginSuccess, "the bank did not log the user in with the operator token")
        XCTAssertTrue(result.answer.hasSession)
        XCTAssertEqual(wire.outcomes.map(\.kind), [.token])
        XCTAssertEqual(wire.consumed, [true])
        XCTAssertNil(link.startedURL, "the network path started after a SIM-based answer")
        XCTAssertTrue(transport.asked.isEmpty)
        print("APP CLIP E2E: v2 -> \(result)")
    }

    func testAnUnusableTokenFallsBackToTheNetworkPath() async throws {
        let wire = AppClipRoundTripTests.Wire()
        let source = try AppClipRoundTripTests.wired(wire: wire, answer: { "not-a-real-token" })
        let link = BankLink(bank)
        let transport = NoCellularInterface()
        do {
            let result = try await silentLogin(source, transport: transport).run(link.backend)
            XCTFail("expected SilentLogin.Failure, got \(result)")
        } catch let failure as SilentLogin.Failure {
            XCTAssertEqual(failure.simReason, .tokenUnusable)
            XCTAssertEqual(failure.networkError, "cellular_unavailable")
            print("APP CLIP E2E: v2 unusable -> \(failure)")
        }
        XCTAssertEqual(wire.outcomes.map(\.kind), [.token])
        // v1 ran with the gateway's own authorization request, cellular only.
        let started = try XCTUnwrap(link.startedURL, "the bank backend was not asked for the network login")
        XCTAssertTrue(started.contains("/authorize?") && started.contains("prompt=none"), started)
        XCTAssertEqual(transport.asked.count, 1)
        XCTAssertEqual(transport.asked.first?.0.path, "/authorize")
        XCTAssertEqual(transport.asked.first?.1, true, "the network path did not ask for the cellular interface")
    }
}
