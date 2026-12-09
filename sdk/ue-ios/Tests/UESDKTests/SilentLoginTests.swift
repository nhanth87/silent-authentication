/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * Tests: SilentLogin — SIM-based (TS.43 operator token) first, network-based
 * fallback; every row of the shared contract S2-S6.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import XCTest
@testable import UESDK

final class SilentLoginTests: XCTestCase {

    private static let authorizeURL = "https://sas.example.et/authorize?response_type=code&client_id=bank"
        + "&redirect_uri=https%3A%2F%2Fbank.example%2Fcb&scope=openid%20number-verification%3Averify"
        + "&state=s-net-1&nonce=n1&code_challenge=Q2hhbGxlbmdl&code_challenge_method=S256&prompt=none"

    private struct BankDown: Error, Equatable {}

    /// A thread-safe counter / recorder shared with tasks the SDK starts.
    private final class Box<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var value: T
        init(_ value: T) { self.value = value }
        func get() -> T { lock.lock(); defer { lock.unlock() }; return value }
        func update(_ change: (inout T) -> Void) { lock.lock(); change(&value); lock.unlock() }
    }

    /// The app's token source.
    private final class Tokens: OperatorTokenSource {
        enum Behaviour { case value(String?), failure, ignoresCancellation(seconds: Double) }
        let behaviour: Behaviour
        let calls = Box(0)
        init(_ behaviour: Behaviour) { self.behaviour = behaviour }

        func fetchOperatorToken() async throws -> String? {
            calls.update { $0 += 1 }
            switch behaviour {
            case .value(let token):
                return token
            case .failure:
                throw URLError(.cannotConnectToHost)
            case .ignoresCancellation(let seconds):
                // Never looks at Task.isCancelled: only the SDK's race can end the wait.
                return await withCheckedContinuation { (done: CheckedContinuation<String?, Never>) in
                    DispatchQueue.global().asyncAfter(deadline: .now() + seconds) { done.resume(returning: "late") }
                }
            }
        }
    }

    /// The bank backend: records what the SDK asked for.
    private final class Bank {
        var tokenAnswer: Bool?? = .some(true)      // .none = unusable token
        var networkAnswer = true
        var failOn: String?                         // "token", "start" or "complete"
        var tokens: [String] = []
        var starts = 0
        var completions: [(code: String, state: String)] = []

        var backend: SilentLogin.Backend<Bool> {
            SilentLogin.Backend<Bool>(
                withOperatorToken: { token in
                    self.tokens.append(token)
                    if self.failOn == "token" { throw BankDown() }
                    return self.tokenAnswer ?? nil
                },
                startNetworkLogin: {
                    self.starts += 1
                    if self.failOn == "start" { throw BankDown() }
                    return SilentLoginTests.authorizeURL
                },
                completeNetworkLogin: { code, state in
                    self.completions.append((code, state))
                    if self.failOn == "complete" { throw BankDown() }
                    return self.networkAnswer
                })
        }
    }

    /// The operator's authorization server, reached over the (fake) cellular interface.
    private final class Operator: AuthorizeTransport {
        var urls: [URL] = []
        var noCellular = false
        var timesOut = false
        var connectionLost = false
        var refuse: String?

        func get(_ url: URL, cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead {
            urls.append(url)
            if noCellular { throw TransportError.cellularUnavailable }
            if timesOut { throw TransportError.timedOut }
            if connectionLost { throw URLError(.networkConnectionLost) }
            let state = URLComponents(url: url, resolvingAgainstBaseURL: false)?
                .queryItems?.first { $0.name == "state" }?.value ?? ""
            let answer = refuse.map { "error=\($0)" } ?? "code=c-net-1"
            return HTTPHead(status: 302, location: "https://bank.example/cb?\(answer)&state=\(state)", body: "")
        }
    }

    private func login(_ mode: SilentLogin.Mode = .simThenNetwork, tokens: OperatorTokenSource?,
                       transport: Operator, simBudget: TimeInterval = 2,
                       network: NumberVerification.Configuration = NumberVerification.Configuration())
        -> SilentLogin {
        var configuration = SilentLogin.Configuration()
        configuration.mode = mode
        configuration.operatorTokens = tokens
        configuration.simBudget = simBudget
        configuration.network = network
        return SilentLogin(configuration: configuration, transport: transport,
                           radio: { .lte }, observed: { .wifi })
    }

    private func failure(_ call: () async throws -> SilentLogin.Result<Bool>,
                         file: StaticString = #filePath, line: UInt = #line) async -> SilentLogin.Failure? {
        do {
            let result = try await call()
            XCTFail("expected SilentLogin.Failure, got path \(result.path.rawValue)", file: file, line: line)
        } catch let failure as SilentLogin.Failure {
            return failure
        } catch {
            XCTFail("expected SilentLogin.Failure, got \(error)", file: file, line: line)
        }
        return nil
    }

    // MARK: - defaults

    func testDefaultsAreSimFirstWithASixtySecondBudget() {
        let configuration = SilentLogin.Configuration()
        XCTAssertEqual(configuration.mode, .simThenNetwork)
        XCTAssertEqual(configuration.simBudget, 60)
        XCTAssertNil(configuration.operatorTokens)
        XCTAssertEqual(SilentLogin.Mode.simOnly.rawValue, "SIM_ONLY")
        XCTAssertEqual(SilentLogin.Path.simBased.rawValue, "SIM_BASED")
        XCTAssertEqual([SilentLogin.SimReason.noTokenSource, .noToken, .tokenSourceFailed, .tokenSourceTimeout,
                        .tokenUnusable].map(\.rawValue),
                       ["no_token_source", "no_token", "token_source_failed", "token_source_timeout",
                        "token_unusable"])
    }

    // MARK: - S2: SIM-based first

    func testAUsableTokenAnswersWithoutTheNetwork() async throws {
        let bank = Bank(), net = Operator(), source = Tokens(.value("tk-1"))
        let result = try await login(tokens: source, transport: net).run(bank.backend)
        XCTAssertEqual(result.path, .simBased)
        XCTAssertEqual(result.answer, true)
        XCTAssertNil(result.simReason)
        XCTAssertEqual(bank.tokens, ["tk-1"])
        XCTAssertEqual(bank.starts, 0, "v2 succeeded: v1 must not start")
        XCTAssertTrue(net.urls.isEmpty)
    }

    func testNotThisNumberIsTheBanksAnswerNotAFallback() async throws {
        let bank = Bank(), net = Operator()
        bank.tokenAnswer = .some(false)
        let result = try await login(tokens: Tokens(.value("tk-1")), transport: net).run(bank.backend)
        XCTAssertEqual(result.path, .simBased)
        XCTAssertEqual(result.answer, false)
        XCTAssertEqual(bank.starts, 0)
        XCTAssertTrue(net.urls.isEmpty)
    }

    func testNoSourceFallsBackToTheNetwork() async throws {
        let bank = Bank(), net = Operator()
        let result = try await login(tokens: nil, transport: net).run(bank.backend)
        XCTAssertEqual(result.path, .network)
        XCTAssertEqual(result.simReason, .noTokenSource)
        XCTAssertEqual(result.answer, true)
        XCTAssertEqual(bank.starts, 1)
        XCTAssertEqual(bank.completions.map(\.code), ["c-net-1"])
        XCTAssertEqual(bank.completions.map(\.state), ["s-net-1"])
        XCTAssertTrue(bank.tokens.isEmpty)
    }

    func testNoTokenOrABlankTokenFallsBack() async throws {
        for token in [nil, "", "  \n"] as [String?] {
            let bank = Bank(), net = Operator()
            let result = try await login(tokens: Tokens(.value(token)), transport: net).run(bank.backend)
            XCTAssertEqual(result.path, .network)
            XCTAssertEqual(result.simReason, .noToken)
            XCTAssertTrue(bank.tokens.isEmpty, "a blank token reached the bank")
        }
    }

    func testAFailingSourceFallsBack() async throws {
        let bank = Bank(), net = Operator()
        let result = try await login(tokens: Tokens(.failure), transport: net).run(bank.backend)
        XCTAssertEqual(result.path, .network)
        XCTAssertEqual(result.simReason, .tokenSourceFailed)
    }

    func testASourceThatIgnoresCancellationIsCutAtTheBudget() async throws {
        let bank = Bank(), net = Operator()
        let started = Date()
        let result = try await login(tokens: Tokens(.ignoresCancellation(seconds: 5)), transport: net,
                                     simBudget: 0.3).run(bank.backend)
        XCTAssertLessThan(Date().timeIntervalSince(started), 3, "the source held the call past its budget")
        XCTAssertEqual(result.path, .network)
        XCTAssertEqual(result.simReason, .tokenSourceTimeout)
        XCTAssertTrue(bank.tokens.isEmpty, "a token that came after the budget was used")
    }

    func testAnUnusableTokenFallsBack() async throws {
        let bank = Bank(), net = Operator()
        bank.tokenAnswer = .none
        let result = try await login(tokens: Tokens(.value("tk-1")), transport: net).run(bank.backend)
        XCTAssertEqual(result.path, .network)
        XCTAssertEqual(result.simReason, .tokenUnusable)
        XCTAssertEqual(bank.tokens, ["tk-1"])
        XCTAssertEqual(bank.starts, 1)
    }

    // MARK: - S3: both failed

    func testBothPathsFailedCarriesBothReasons() async {
        let bank = Bank(), net = Operator()
        net.noCellular = true
        let noCell = await failure { try await self.login(tokens: Tokens(.value(nil)), transport: net)
            .run(bank.backend) }
        XCTAssertEqual(noCell, SilentLogin.Failure(simReason: .noToken, networkError: "cellular_unavailable"))
        XCTAssertTrue(bank.completions.isEmpty)

        let refusing = Operator()
        refusing.refuse = "access_denied"
        bank.tokenAnswer = .none
        let denied = await failure { try await self.login(tokens: Tokens(.value("tk-1")), transport: refusing)
            .run(bank.backend) }
        XCTAssertEqual(denied, SilentLogin.Failure(simReason: .tokenUnusable, networkError: "access_denied"))
    }

    func testARequestTheDeviceRefusesIsInvalidAuthorizeUrl() async {
        let net = Operator()
        let broken = SilentLogin.Backend<Bool>(
            withOperatorToken: { _ in nil },
            startNetworkLogin: { SilentLoginTests.authorizeURL.replacingOccurrences(of: "&prompt=none", with: "") },
            completeNetworkLogin: { _, _ in true })
        let refused = await failure { try await self.login(tokens: nil, transport: net).run(broken) }
        XCTAssertEqual(refused, SilentLogin.Failure(simReason: .noTokenSource, networkError: "invalid_authorize_url"))
        XCTAssertTrue(net.urls.isEmpty)
    }

    func testANetworkPathOutOfTimeIsTimeout() async {
        let bank = Bank(), net = Operator()
        net.timesOut = true
        let late = await failure { try await self.login(tokens: nil, transport: net).run(bank.backend) }
        XCTAssertEqual(late, SilentLogin.Failure(simReason: .noTokenSource, networkError: "timeout"))
        XCTAssertTrue(bank.completions.isEmpty)
    }

    func testAnotherTransportFailureIsNetworkError() async {
        let bank = Bank(), net = Operator()
        net.connectionLost = true
        let lost = await failure { try await self.login(tokens: nil, transport: net).run(bank.backend) }
        XCTAssertEqual(lost, SilentLogin.Failure(simReason: .noTokenSource, networkError: "network_error"))
    }

    func testTheTokenReachesTheBankExactlyAsReturned() async throws {
        let bank = Bank(), net = Operator()
        _ = try await login(tokens: Tokens(.value(" tk-1 \n")), transport: net).run(bank.backend)
        XCTAssertEqual(bank.tokens, [" tk-1 \n"])
    }

    // MARK: - modes

    func testNetworkOnlyNeverAsksTheSource() async throws {
        let bank = Bank(), net = Operator(), source = Tokens(.value("tk-1"))
        let result = try await login(.networkOnly, tokens: source, transport: net).run(bank.backend)
        XCTAssertEqual(result.path, .network)
        XCTAssertNil(result.simReason)
        XCTAssertEqual(source.calls.get(), 0)
        XCTAssertTrue(bank.tokens.isEmpty)

        net.noCellular = true
        let failed = await failure { try await self.login(.networkOnly, tokens: source, transport: net)
            .run(bank.backend) }
        XCTAssertEqual(failed, SilentLogin.Failure(simReason: nil, networkError: "cellular_unavailable"))
    }

    func testSimOnlyNeverRunsTheNetwork() async throws {
        let bank = Bank(), net = Operator()
        let ok = try await login(.simOnly, tokens: Tokens(.value("tk-1")), transport: net).run(bank.backend)
        XCTAssertEqual(ok.path, .simBased)

        bank.tokenAnswer = .none
        let unusable = await failure { try await self.login(.simOnly, tokens: Tokens(.value("tk-1")),
                                                            transport: net).run(bank.backend) }
        XCTAssertEqual(unusable, SilentLogin.Failure(simReason: .tokenUnusable, networkError: nil))
        let none = await failure { try await self.login(.simOnly, tokens: nil, transport: net).run(bank.backend) }
        XCTAssertEqual(none, SilentLogin.Failure(simReason: .noTokenSource, networkError: nil))
        XCTAssertEqual(bank.starts, 0)
        XCTAssertTrue(net.urls.isEmpty)
    }

    // MARK: - S4: the bank's transport errors end the call

    func testBackendErrorsAreNotFallbacks() async {
        for step in ["token", "start", "complete"] {
            let bank = Bank(), net = Operator()
            bank.failOn = step
            if step != "token" { bank.tokenAnswer = .none }     // reach the network path
            do {
                _ = try await login(tokens: Tokens(.value("tk-1")), transport: net).run(bank.backend)
                XCTFail("\(step): a bank error was swallowed")
            } catch is BankDown {
                // expected: the bank's own error, unchanged
            } catch {
                XCTFail("\(step): expected the bank's error, got \(error)")
            }
            if step == "token" {
                XCTAssertEqual(bank.starts, 0, "a bank error on the token call fell back to v1")
            }
        }
    }

    func testCancellingTheCallerIsNotAFallback() async {
        let bank = Bank(), net = Operator()
        let sut = login(tokens: Tokens(.ignoresCancellation(seconds: 5)), transport: net, simBudget: 10)
        let task = Task { try await sut.run(bank.backend) }
        try? await Task.sleep(nanoseconds: 200_000_000)
        task.cancel()
        let started = Date()
        do {
            _ = try await task.value
            XCTFail("a cancelled call returned a result")
        } catch is CancellationError {
            // expected
        } catch {
            XCTFail("expected CancellationError, got \(error)")
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 3)
        XCTAssertEqual(bank.starts, 0, "a cancelled call fell back to v1")
    }

    // MARK: - S6: v1 inside SilentLogin has no token source of its own

    func testTheNetworkPathNeverUsesATokenSourceOfItsOwn() async {
        let bank = Bank(), net = Operator(), own = Tokens(.value("tk-own"))
        net.noCellular = true
        var network = NumberVerification.Configuration()
        network.operatorTokens = own
        let failed = await failure { try await self.login(tokens: nil, transport: net, network: network)
            .run(bank.backend) }
        XCTAssertEqual(failed, SilentLogin.Failure(simReason: .noTokenSource, networkError: "cellular_unavailable"))
        XCTAssertEqual(own.calls.get(), 0, "NumberVerification used its own token source")
        XCTAssertFalse(net.urls.contains { $0.absoluteString.contains("login_hint") })
    }

    // MARK: - S5: nothing secret in descriptions

    func testDescriptionsCarryNoTokenCodeOrState() async throws {
        let bank = Bank(), net = Operator()
        bank.tokenAnswer = .none
        let result = try await login(tokens: Tokens(.value("tk-secret")), transport: net).run(bank.backend)
        let failureText = String(describing: SilentLogin.Failure(simReason: .tokenUnusable,
                                                                 networkError: "access_denied"))
        for text in [String(describing: result), String(reflecting: result), failureText] {
            for secret in ["tk-secret", "c-net-1", "s-net-1"] {
                XCTAssertFalse(text.contains(secret), "\(text) contains \(secret)")
            }
        }
        XCTAssertTrue(String(describing: result).contains("NETWORK"))
        XCTAssertTrue(String(describing: result).contains("token_unusable"))
        XCTAssertTrue(failureText.contains("token_unusable") && failureText.contains("access_denied"))
    }
}
