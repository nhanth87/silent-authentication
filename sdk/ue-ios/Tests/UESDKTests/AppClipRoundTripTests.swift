/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * Tests: the App Clip round trip — the bank app's AppClipOperatorTokenSource,
 * the operator App Clip's AppClipTokenResponder, and SilentLogin on top.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import XCTest
@testable import UESDK

final class AppClipRoundTripTests: XCTestCase {

    static let operatorURL = URL(string: "https://clip.operator.example/nv?channel=bank")!
    static let returnURL = URL(string: "https://bank.example/sa/return")!
    static let authorizeURL = "https://sas.example.et/authorize?response_type=code&client_id=bank"
        + "&redirect_uri=https%3A%2F%2Fbank.example%2Fcb&scope=openid%20number-verification%3Averify"
        + "&state=s-net-1&nonce=n1&code_challenge=Q2hhbGxlbmdl&code_challenge_method=S256&prompt=none"

    /// What the operator's client answers inside the App Clip.
    enum OperatorAnswer: Sendable { case token(String), none, failure }

    private struct OperatorDown: Error {}

    /// Records what crossed the two halves; thread-safe.
    final class Wire: @unchecked Sendable {
        private let lock = NSLock()
        private var _invocations: [URL] = []
        private var _callbacks: [URL] = []
        private var _consumed: [Bool] = []
        private var _outcomes: [AppClipTokenResponder.Outcome] = []

        func invoked(_ url: URL) { lock.lock(); _invocations.append(url); lock.unlock() }
        func calledBack(_ url: URL, consumed: Bool) {
            lock.lock(); _callbacks.append(url); _consumed.append(consumed); lock.unlock()
        }
        func answered(_ outcome: AppClipTokenResponder.Outcome) { lock.lock(); _outcomes.append(outcome); lock.unlock() }

        var invocations: [URL] { lock.lock(); defer { lock.unlock() }; return _invocations }
        var callbacks: [URL] { lock.lock(); defer { lock.unlock() }; return _callbacks }
        var consumed: [Bool] { lock.lock(); defer { lock.unlock() }; return _consumed }
        var outcomes: [AppClipTokenResponder.Outcome] { lock.lock(); defer { lock.unlock() }; return _outcomes }
    }

    /// Lets the source reach the responder before both exist.
    final class Late<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var _value: T?
        var value: T? {
            get { lock.lock(); defer { lock.unlock() }; return _value }
            set { lock.lock(); _value = newValue; lock.unlock() }
        }
    }

    /// The two halves wired the way iOS wires them: the bank app opens the
    /// operator URL → iOS launches the App Clip with it; the App Clip opens the
    /// bank's return URL → iOS hands it to the bank app's `onOpenURL`.
    ///
    /// - Parameters:
    ///   - allowed: the App Clip's registered bank return URLs.
    ///   - tamper: rewrites the callback on its way back (an attacker's page).
    ///   - answer: the operator's client inside the App Clip.
    static func wired(allowed: [URL] = [returnURL], wire: Wire,
                      tamper: (@Sendable (URL) -> URL)? = nil,
                      answer: @escaping @Sendable () async throws -> String?) throws -> AppClipOperatorTokenSource {
        let bankApp = Late<AppClipOperatorTokenSource>()
        let responder = try AppClipTokenResponder(allowedReturnURLs: allowed, open: { url in
            let delivered = tamper?(url) ?? url
            let consumed = bankApp.value?.handle(delivered) ?? false
            wire.calledBack(delivered, consumed: consumed)
            return true
        })
        let source = try AppClipOperatorTokenSource(operatorURL: operatorURL, returnURL: returnURL, open: { url in
            wire.invoked(url)
            // The App Clip runs on its own; the bank app is suspended meanwhile.
            Task.detached {
                wire.answered(await responder.respond(to: url, token: { try await answer() }))
            }
            return true
        })
        bankApp.value = source
        return source
    }

    static func answer(_ value: OperatorAnswer) -> @Sendable () async throws -> String? {
        {
            switch value {
            case .token(let token): return token
            case .none: return nil
            case .failure: throw OperatorDown()
            }
        }
    }

    /// The bank backend: what it received and how it answers.
    final class Bank: @unchecked Sendable {
        var redeemable = true
        var tokens: [String] = []
        var starts = 0

        var backend: SilentLogin.Backend<String> {
            SilentLogin.Backend<String>(
                withOperatorToken: { token in
                    self.tokens.append(token)
                    return self.redeemable ? "sim-ok" : nil
                },
                startNetworkLogin: {
                    self.starts += 1
                    return AppClipRoundTripTests.authorizeURL
                },
                completeNetworkLogin: { _, _ in "network-ok" })
        }
    }

    /// The operator's authorization server over a (fake) cellular interface.
    final class CellularAuthorize: AuthorizeTransport {
        func get(_ url: URL, cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead {
            let state = URLComponents(url: url, resolvingAgainstBaseURL: false)?
                .queryItems?.first { $0.name == "state" }?.value ?? ""
            return HTTPHead(status: 302, location: "https://bank.example/cb?code=c-net-1&state=\(state)", body: "")
        }
    }

    private func login(_ source: OperatorTokenSource, simBudget: TimeInterval = 5) -> SilentLogin {
        var configuration = SilentLogin.Configuration()
        configuration.operatorTokens = source
        configuration.simBudget = simBudget
        return SilentLogin(configuration: configuration, transport: CellularAuthorize(),
                           radio: { .lte }, observed: { .lte })
    }

    // MARK: - the token crosses both halves

    func testTheOperatorTokenReachesTheBankThroughBothHalves() async throws {
        let wire = Wire()
        let token = "eyJ.tk-1+x/=&y"
        let source = try Self.wired(wire: wire, answer: Self.answer(.token(token)))
        let bank = Bank()
        let result = try await login(source).run(bank.backend)
        XCTAssertEqual(result.path, .simBased)
        XCTAssertEqual(result.answer, "sim-ok")
        XCTAssertNil(result.simReason)
        XCTAssertEqual(bank.tokens, [token], "the bank did not get the operator's token unchanged")
        XCTAssertEqual(bank.starts, 0, "the network path ran after a SIM-based answer")
        XCTAssertEqual(wire.invocations.count, 1)
        XCTAssertEqual(wire.consumed, [true])
        XCTAssertEqual(wire.outcomes.map(\.kind), [.token])
    }

    // MARK: - no token: SilentLogin goes on with the network path

    func testAWrongAllowListSendsNothingBackAndTheNetworkPathRuns() async throws {
        let wire = Wire()
        let source = try Self.wired(allowed: [URL(string: "https://other-bank.example/sa/return")!], wire: wire,
                                    answer: Self.answer(.token("never-sent")))
        let bank = Bank()
        let result = try await login(source, simBudget: 0.5).run(bank.backend)
        XCTAssertEqual(result.path, .network)
        XCTAssertEqual(result.simReason, .tokenSourceTimeout)
        XCTAssertTrue(bank.tokens.isEmpty)
        XCTAssertTrue(wire.callbacks.isEmpty, "the App Clip opened a URL it does not have registered")
        XCTAssertEqual(wire.outcomes.map(\.kind), [.refused])
    }

    func testNoTokenFromTheOperatorEndsTheSimPathAtOnce() async throws {
        for (answer, kind) in [(OperatorAnswer.none, AppClipTokenResponder.Outcome.Kind.accessDenied),
                               (.failure, .serverError)] {
            let wire = Wire()
            let source = try Self.wired(wire: wire, answer: Self.answer(answer))
            let bank = Bank()
            let started = Date()
            let result = try await login(source, simBudget: 5).run(bank.backend)
            XCTAssertEqual(result.path, .network, "\(answer)")
            XCTAssertEqual(result.simReason, .noToken, "\(answer)")
            XCTAssertLessThan(Date().timeIntervalSince(started), 4, "the bank waited out its budget on \(kind)")
            XCTAssertEqual(wire.consumed, [true])
            XCTAssertEqual(wire.outcomes.map(\.kind), [kind])
            XCTAssertTrue(bank.tokens.isEmpty)
        }
    }

    func testATamperedStateIsIgnoredByTheBankApp() async throws {
        let wire = Wire()
        let source = try Self.wired(wire: wire, tamper: { url in
            var c = URLComponents(url: url, resolvingAgainstBaseURL: false)!
            c.queryItems = c.queryItems?.map { $0.name == "state" ? URLQueryItem(name: "state", value: "forged") : $0 }
            return c.url!
        }, answer: Self.answer(.token("stolen-or-replayed")))
        let bank = Bank()
        let result = try await login(source, simBudget: 0.5).run(bank.backend)
        XCTAssertEqual(wire.consumed, [false], "the bank app consumed a callback with a forged state")
        XCTAssertEqual(result.path, .network)
        XCTAssertEqual(result.simReason, .tokenSourceTimeout)
        XCTAssertTrue(bank.tokens.isEmpty)
    }

    func testATokenTheGatewayCannotRedeemFallsBackToTheNetworkPath() async throws {
        let wire = Wire()
        let source = try Self.wired(wire: wire, answer: Self.answer(.token("expired")))
        let bank = Bank()
        bank.redeemable = false
        let result = try await login(source).run(bank.backend)
        XCTAssertEqual(bank.tokens, ["expired"])
        XCTAssertEqual(result.path, .network)
        XCTAssertEqual(result.simReason, .tokenUnusable)
        XCTAssertEqual(result.answer, "network-ok")
    }
}
