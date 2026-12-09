/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * Tests: hardening of the device authorization path (audit 2026-12 proposals) —
 * transport downgrade, URL shape, callback matching, issuer, error state,
 * monotonic budget, bounded token source, operator-token switch, duplicate
 * Location, code hidden from Mirror, host allow-list, default-route probe.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import Foundation
import XCTest
@testable import UESDK

final class AuthorizationHardeningTests: XCTestCase {

    private static let iss = "https://sas.example.et"

    private static func url(_ base: String = "https://sas.example.et",
                            redirect: String = "https%3A%2F%2Fbank.example%2Fcb") -> String {
        base + "/authorize?response_type=code&client_id=bank"
            + "&redirect_uri=\(redirect)&scope=openid%20number-verification%3Averify"
            + "&state=s1&nonce=n1&code_challenge=Q2hhbGxlbmdl&code_challenge_method=S256&prompt=none"
    }

    /// Records every GET and answers from a closure.
    private final class Scripted: AuthorizeTransport {
        private let lock = NSLock()
        private var seen: [URL] = []
        var noCellular = false
        let answer: (URL) -> HTTPHead

        init(_ answer: @escaping (URL) -> HTTPHead) {
            self.answer = answer
        }

        var calls: [URL] {
            lock.lock()
            defer { lock.unlock() }
            return seen
        }

        func get(_ url: URL, cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead {
            lock.lock()
            seen.append(url)
            lock.unlock()
            if cellularOnly && noCellular { throw TransportError.cellularUnavailable }
            return answer(url)
        }
    }

    private struct Token: OperatorTokenSource {
        let value: String?
        var delay: TimeInterval = 0
        func fetchOperatorToken() async throws -> String? {
            if delay > 0 { try await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000)) }
            return value
        }
    }

    /// Monotonic and wall clocks a test moves independently.
    private final class ManualClock {
        private let lock = NSLock()
        var monotonicOffset: TimeInterval = 0
        var wallOffset: TimeInterval = 0
        var wallStepAfterFirstRead: TimeInterval = 0
        private var wallReads = 0

        func advanceMonotonic(_ seconds: TimeInterval) {
            lock.lock()
            monotonicOffset += seconds
            lock.unlock()
        }

        var clock: SdkClock {
            SdkClock(monotonicSeconds: { [self] in
                lock.lock()
                defer { lock.unlock() }
                return TimeInterval(DispatchTime.now().uptimeNanoseconds) / 1_000_000_000 + monotonicOffset
            }, wallSeconds: { [self] in
                lock.lock()
                defer { lock.unlock() }
                let now = Date().timeIntervalSince1970 + wallOffset
                wallReads += 1
                if wallReads == 1 { wallOffset += wallStepAfterFirstRead }
                return now
            })
        }
    }

    private static func state(_ url: URL) -> String {
        URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == "state" }?.value ?? ""
    }

    private static func callback(_ query: String) -> (URL) -> HTTPHead {
        { _ in HTTPHead(status: 302, location: "https://bank.example/cb?" + query, body: "") }
    }

    private func sdk(_ transport: Scripted, _ edit: (inout NumberVerification.Configuration) -> Void = { _ in },
                     clock: SdkClock = .system, radio: @escaping () -> AccessTech = { .lte },
                     observed: @escaping () -> AccessTech = { .wifi }) -> NumberVerification {
        var configuration = NumberVerification.Configuration()
        edit(&configuration)
        return NumberVerification(configuration: configuration, transport: transport,
                                  radio: radio, observed: observed, clock: clock)
    }

    private func refusal(_ nv: NumberVerification, _ url: String = url(),
                         file: StaticString = #filePath, line: UInt = #line) async -> String? {
        do {
            _ = try await nv.authorize(url)
            XCTFail("expected a refusal", file: file, line: line)
            return nil
        } catch let refused as AuthorizationError {
            return refused.error
        } catch {
            XCTFail("expected an AuthorizationError, got \(error)", file: file, line: line)
            return nil
        }
    }

    // MARK: - H1 (P1): no https -> http hop, even with the lab switch

    func testAnHttpsChainNeverStepsDownToHttpEvenInTheLab() async {
        let transport = Scripted { url in
            url.path == "/authorize"
                ? HTTPHead(status: 302, location: "http://sas.example.et/hop?state=s1", body: "")
                : HTTPHead(status: 302, location: "https://bank.example/cb?code=leaked&state=s1", body: "")
        }
        let error = await refusal(sdk(transport) { $0.allowInsecureHTTPForLab = true })
        XCTAssertEqual(error, "invalid_response")
        XCTAssertEqual(transport.calls.count, 1, "the http hop is never loaded")
    }

    func testHttpToHttpStillWorksInTheLab() async throws {
        // guards unchanged behaviour
        let transport = Scripted { url in
            url.path == "/authorize"
                ? HTTPHead(status: 302, location: "http://sas.example.et/hop?state=s1", body: "")
                : HTTPHead(status: 302, location: "https://bank.example/cb?code=lab&state=s1", body: "")
        }
        let result = try await sdk(transport) { $0.allowInsecureHTTPForLab = true }
            .authorize(Self.url("http://sas.example.et"))
        XCTAssertEqual(result.code, "lab")
    }

    // MARK: - H2 (P4): no userinfo, no fragment

    func testUserinfoAndFragmentAreRefused() {
        let bad = [
            Self.url("https://alice:pw@sas.example.et"),
            Self.url() + "#frag",
            Self.url(redirect: "https%3A%2F%2Falice%40bank.example%2Fcb"),
            Self.url(redirect: "https%3A%2F%2Fbank.example%2Fcb%23frag"),
        ]
        for raw in bad {
            XCTAssertThrowsError(try AuthorizeURL(raw), raw) {
                let rule = ($0 as? AuthorizeURL.Invalid)?.rule ?? ""
                XCTAssertTrue(rule.contains("userinfo") || rule.contains("fragment"), rule)
                XCTAssertFalse(rule.contains("alice"))
            }
        }
    }

    // MARK: - H3 (P5): callback matching

    func testTheCallbackIsRecognisedAfterDefaultPortNormalisation() throws {
        let https = try AuthorizeURL(Self.url())
        XCTAssertTrue(https.isRedirect(URL(string: "https://bank.example:443/cb?code=x")!), "default port")
        XCTAssertTrue(https.isRedirect(URL(string: "HTTPS://Bank.Example/cb?code=x")!), "letter case")
        XCTAssertFalse(https.isRedirect(URL(string: "https://bank.example:8443/cb")!), "other port")
        XCTAssertFalse(https.isRedirect(URL(string: "https://bank.example/cb2")!), "other path")
        XCTAssertFalse(https.isRedirect(URL(string: "https://bank.example/CB")!), "path is exact")
        XCTAssertFalse(https.isRedirect(URL(string: "https://other.example/cb")!), "other host")
        XCTAssertFalse(https.isRedirect(URL(string: "http://bank.example/cb")!), "other scheme")
        XCTAssertFalse(https.isRedirect(URL(string: "http://bank.example:443/cb")!), "http on 443")

        let explicit = try AuthorizeURL(Self.url(redirect: "https%3A%2F%2Fbank.example%3A443%2Fcb"))
        XCTAssertTrue(explicit.isRedirect(URL(string: "https://bank.example/cb")!), "other way round")
        let plain = try AuthorizeURL(Self.url(redirect: "http%3A%2F%2Fbank.example%2Fcb"))
        XCTAssertTrue(plain.isRedirect(URL(string: "http://bank.example:80/cb")!), "http default port")
    }

    func testAPrivateUseSchemeCallbackIsStillRecognised() throws {
        // RFC 8252 §7.1: a private-use URI scheme has no default port; it is compared by
        // authority, as before the port normalisation.
        let app = try AuthorizeURL(Self.url(redirect: "com.bank.app%3A%2F%2Fcallback%2Fdone"))
        XCTAssertTrue(app.isRedirect(URL(string: "com.bank.app://callback/done?code=x")!), "same")
        XCTAssertTrue(app.isRedirect(URL(string: "COM.BANK.APP://CALLBACK/done?code=x")!), "letter case")
        XCTAssertFalse(app.isRedirect(URL(string: "com.bank.app://other/done")!), "other authority")
        XCTAssertFalse(app.isRedirect(URL(string: "com.bank.app://callback/other")!), "other path")
        XCTAssertFalse(app.isRedirect(URL(string: "com.evil.app://callback/done")!), "other scheme")
    }

    // MARK: - H4 (P6): expected issuer

    func testWithAnExpectedIssuerTheCallbackMustCarryIt() async throws {
        let transport = Scripted(Self.callback("code=c1&state=s1&iss=https%3A%2F%2Fsas.example.et"))
        let result = try await sdk(transport) { $0.expectedIssuer = Self.iss }.authorize(Self.url())
        XCTAssertEqual(result.code, "c1")
    }

    func testAMissingOrDifferentIssuerIsRefused() async {
        for query in ["code=c1&state=s1",
                      "code=c1&state=s1&iss=https%3A%2F%2Fsas.example.et%2F",
                      "error=access_denied&state=s1&iss=https%3A%2F%2Fevil.example"] {
            let error = await refusal(sdk(Scripted(Self.callback(query))) { $0.expectedIssuer = Self.iss })
            XCTAssertEqual(error, AuthorizationError.invalidIssuer, query)
        }
    }

    func testWithoutAnExpectedIssuerAnIssIsIgnored() async throws {
        // guards unchanged behaviour
        let transport = Scripted(Self.callback("code=c1&state=s1&iss=https%3A%2F%2Fanything.example"))
        let code = try await sdk(transport).authorize(Self.url()).code
        XCTAssertEqual(code, "c1")
    }

    // MARK: - H5 (Web P9): state on an error callback

    func testAnErrorCallbackWithoutOrWithAnotherStateIsAStateMismatch() async {
        for query in ["error=access_denied", "error=access_denied&state=someone-else"] {
            let error = await refusal(sdk(Scripted(Self.callback(query))))
            XCTAssertEqual(error, "invalid_state", query)
        }
    }

    func testAnErrorCallbackForThisRequestKeepsTheServersCode() async {
        // guards unchanged behaviour
        let error = await refusal(sdk(Scripted(Self.callback("error=login_required&state=s1"))))
        XCTAssertEqual(error, "login_required")
    }

    // MARK: - H6 (P7): monotonic budget

    func testAWallClockStepDoesNotEndTheCall() async throws {
        let manual = ManualClock()
        manual.wallStepAfterFirstRead = 3600
        let transport = Scripted(Self.callback("code=c1&state=s1"))
        let code = try await sdk(transport, clock: manual.clock).authorize(Self.url()).code
        XCTAssertEqual(code, "c1")
    }

    func testTheBudgetRunsOnTheMonotonicClock() async {
        let manual = ManualClock()
        let transport = Scripted(Self.callback("code=c1&state=s1"))
        let nv = sdk(transport, clock: manual.clock, radio: {
            manual.advanceMonotonic(20)          // the radio took 20 s
            return .lte
        })
        do {
            _ = try await nv.authorize(Self.url())
            XCTFail("a spent budget must end the call")
        } catch {
            XCTAssertEqual(error as? TransportError, .timedOut)
        }
        XCTAssertTrue(transport.calls.isEmpty, "no request after the budget")
    }

    // MARK: - H7 (P17): the token source is inside the budget

    func testASlowTokenSourceIsCutAtTheBudgetAndNothingIsSent() async {
        let transport = Scripted(Self.callback("code=c1&state=s1"))
        transport.noCellular = true
        let nv = sdk(transport) {
            $0.budget = 0.3
            $0.operatorTokens = Token(value: "tk-1", delay: 3)
        }
        let started = DispatchTime.now().uptimeNanoseconds
        do {
            _ = try await nv.authorize(Self.url())
            XCTFail("a token after the budget must not be used")
        } catch {
            XCTAssertEqual(error as? TransportError, .timedOut, "\(error)")
        }
        let tookMs = (DispatchTime.now().uptimeNanoseconds - started) / 1_000_000
        XCTAssertLessThan(tookMs, 1500, "waited \(tookMs) ms for a 300 ms budget")
        XCTAssertEqual(transport.calls.count, 1, "only the cellular attempt, no token request")
    }

    // MARK: - H8 (P12): operator token refused by the gateway

    func testAGatewayThatRefusesTheDeviceTokenIsADistinctOutcome() async {
        let transport = Scripted(Self.callback("error=invalid_request&state=s1"))
        transport.noCellular = true
        let error = await refusal(sdk(transport) { $0.operatorTokens = Token(value: "tk-1") })
        XCTAssertEqual(error, AuthorizationError.operatorTokenNotAccepted)
    }

    func testInvalidRequestOnTheNetworkPathIsReportedAsIs() async {
        // guards unchanged behaviour
        let error = await refusal(sdk(Scripted(Self.callback("error=invalid_request&state=s1"))))
        XCTAssertEqual(error, "invalid_request")
    }

    // MARK: - H9 (P23): two different Location headers

    func testTwoDifferentLocationHeadersAreMarked() throws {
        let two = "HTTP/1.1 302 Found\r\nLocation: https://bank.example/cb?code=a&state=s1\r\n"
            + "location: https://bank.example/cb?code=b&state=s1\r\nContent-Length: 0\r\n\r\n"
        XCTAssertTrue(try HTTPWire.parse(Data(two.utf8)).ambiguousLocation)
        let same = "HTTP/1.1 302 Found\r\nLocation: https://bank.example/cb?code=a\r\n"
            + "Location: https://bank.example/cb?code=a\r\nContent-Length: 0\r\n\r\n"
        XCTAssertFalse(try HTTPWire.parse(Data(same.utf8)).ambiguousLocation, "one value twice is one Location")
    }

    func testAnAnswerWithTwoLocationsIsRefused() async {
        let transport = Scripted { _ in
            HTTPHead(status: 302, location: "https://bank.example/cb?code=b&state=s1", body: "",
                     ambiguousLocation: true)
        }
        let error = await refusal(sdk(transport))
        XCTAssertEqual(error, "invalid_response")
        XCTAssertEqual(transport.calls.count, 1)
    }

    // MARK: - H10 (iOS P22): the code is hidden from Mirror and dump

    func testTheCodeIsHiddenFromMirrorAndDump() {
        let result = AuthorizationResult(code: "SECRET-CODE", state: "s1", method: .network, accessTech: .lte)
        let mirrored = Mirror(reflecting: result).children.map { "\($0.label ?? ""): \($0.value)" }
        XCTAssertFalse(mirrored.joined(separator: " ").contains("SECRET-CODE"), mirrored.joined(separator: " "))
        var dumped = ""
        dump(result, to: &dumped)
        XCTAssertFalse(dumped.contains("SECRET-CODE"), dumped)
        XCTAssertEqual(result.code, "SECRET-CODE", "the property itself is unchanged")
    }

    // MARK: - H11 (P2): redirect host allow-list

    private static func hopTo(_ host: String) -> (URL) -> HTTPHead {
        { url in
            url.path == "/authorize"
                ? HTTPHead(status: 302, location: "https://\(host)/hop?state=s1", body: "")
                : HTTPHead(status: 302, location: "https://bank.example/cb?code=hop&state=s1", body: "")
        }
    }

    func testAHopToAHostOutsideTheAllowListIsNotLoaded() async {
        let transport = Scripted(Self.hopTo("operator.example"))
        let error = await refusal(sdk(transport) { $0.allowedRedirectHosts = ["sas.example.et"] })
        XCTAssertEqual(error, "invalid_response")
        XCTAssertEqual(transport.calls.count, 1)
    }

    func testAHopToAListedHostIsFollowedWhateverTheLetterCase() async throws {
        let transport = Scripted(Self.hopTo("operator.example"))
        let result = try await sdk(transport) { $0.allowedRedirectHosts = ["Operator.Example"] }
            .authorize(Self.url())
        XCTAssertEqual(result.code, "hop")
    }

    func testWithoutAnAllowListAnyHostIsFollowed() async throws {
        // guards unchanged behaviour
        let code = try await sdk(Scripted(Self.hopTo("operator.example"))).authorize(Self.url()).code
        XCTAssertEqual(code, "hop")
    }

    // MARK: - H12 (iOS P21): the default-route probe stays inside the budget

    func testASlowDefaultRouteProbeDoesNotHoldTheCallPastTheBudget() async {
        let transport = Scripted(Self.callback("code=c1&state=s1"))
        transport.noCellular = true
        let nv = sdk(transport, { $0.budget = 0.3 }, observed: {
            Thread.sleep(forTimeInterval: 2)     // a probe that never answers in time
            return .wifi
        })
        let started = DispatchTime.now().uptimeNanoseconds
        do {
            _ = try await nv.authorize(Self.url())
            XCTFail("no cellular and no token must refuse")
        } catch {
            XCTAssertTrue(error is CellularBearer.Unavailable, "\(error)")
        }
        let tookMs = (DispatchTime.now().uptimeNanoseconds - started) / 1_000_000
        XCTAssertLessThan(tookMs, 1500, "the probe held the call \(tookMs) ms past a 300 ms budget")
    }
}
