/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * Tests: the operator App Clip's responder — what an invocation must be, what
 * goes back to the bank app, and that a refused invocation opens nothing.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import XCTest
@testable import UESDK

final class AppClipTokenResponderTests: XCTestCase {

    private static let returnURL = URL(string: "https://bank.example/sa/return")!
    private static let clip = "https://clip.operator.example/nv?channel=bank"
    /// A state the bank's source would send: base64url, 43 characters.
    private static let state = "q7Fz0-_9aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"

    /// Records the URLs the responder asks iOS to open.
    private final class Opener: @unchecked Sendable {
        private let lock = NSLock()
        private var urls: [URL] = []
        let answer: Bool
        init(answer: Bool = true) { self.answer = answer }

        func open(_ url: URL) async -> Bool {
            lock.lock()
            urls.append(url)
            lock.unlock()
            return answer
        }

        var opened: [URL] {
            lock.lock()
            defer { lock.unlock() }
            return urls
        }
    }

    private struct OperatorDown: Error {}

    private func responder(_ opener: Opener = Opener(), allowed: [URL] = [returnURL],
                           names: AppClipTokenResponder.ParameterNames = .init()) throws -> AppClipTokenResponder {
        try AppClipTokenResponder(allowedReturnURLs: allowed, parameterNames: names,
                                  open: { await opener.open($0) })
    }

    /// The invocation URL the way the bank's source builds it (raw query appended).
    private static func invocation(_ query: String, base: String = clip) -> URL {
        URL(string: base + "&" + query)!
    }

    private static func standard(returnURI: String = returnURL.absoluteString, state: String = state) -> URL {
        invocation("return_uri=\(AuthorizeURL.encode(returnURI))&state=\(AuthorizeURL.encode(state))")
    }

    private static func items(_ url: URL) -> [String: String] {
        var out: [String: String] = [:]
        for item in URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? [] {
            out[item.name] = item.value ?? ""
        }
        return out
    }

    private func refusal(_ sut: AppClipTokenResponder, _ url: URL,
                         file: StaticString = #filePath, line: UInt = #line) -> String? {
        do {
            _ = try sut.invocation(from: url)
            XCTFail("accepted \(url)", file: file, line: line)
            return nil
        } catch let refused as AppClipTokenResponder.Refused {
            return refused.rule
        } catch {
            XCTFail("unexpected \(error)", file: file, line: line)
            return nil
        }
    }

    // MARK: - reading the invocation

    func testTheBankSourcesInvocationIsRead() throws {
        let sut = try responder()
        let invocation = try sut.invocation(from: Self.standard())
        XCTAssertEqual(invocation.returnURL, Self.returnURL)
        XCTAssertEqual(invocation.state, Self.state)
    }

    func testTheHostIsCaseInsensitiveAndTheDefaultPortIsTheSame() throws {
        let sut = try responder()
        XCTAssertNoThrow(try sut.invocation(from: Self.standard(returnURI: "https://BANK.example/sa/return")))
        XCTAssertNoThrow(try sut.invocation(from: Self.standard(returnURI: "HTTPS://bank.example:443/sa/return")))
    }

    func testAMissingReturnUriIsRefused() throws {
        let sut = try responder()
        XCTAssertEqual(refusal(sut, Self.invocation("state=\(Self.state)")), "return_uri missing")
        XCTAssertEqual(refusal(sut, Self.invocation("return_uri=&state=\(Self.state)")), "return_uri missing")
    }

    func testAReturnUriThatIsNotHttpsIsRefused() throws {
        let sut = try responder(allowed: [Self.returnURL])
        for uri in ["http://bank.example/sa/return", "bankapp://bank.example/sa/return", "/sa/return",
                    "javascript:alert(1)"] {
            XCTAssertEqual(refusal(sut, Self.standard(returnURI: uri)), "return_uri must be https with a host", uri)
        }
    }

    func testAReturnUriThatIsNotAllowedIsRefused() throws {
        let sut = try responder(allowed: [Self.returnURL])
        for uri in ["https://evil.example/sa/return",
                    "https://bank.example.evil.example/sa/return",       // suffix trick
                    "https://bank.example/sa/return/x",                  // prefix trick
                    "https://bank.example/sa/returnx",
                    "https://bank.example/sa",
                    "https://bank.example/sa/./return",                  // not normalised for the caller
                    "https://bank.example/SA/return",                    // paths are case-sensitive
                    "https://bank.example:8443/sa/return",               // other port
                    "https://bank.example/sa/return?next=https%3A%2F%2Fevil.example"] {
            XCTAssertEqual(refusal(sut, Self.standard(returnURI: uri)), "return_uri is not an allowed return URL",
                           uri)
        }
    }

    func testAReturnUriWithUserinfoOrFragmentIsRefused() throws {
        let sut = try responder()
        XCTAssertEqual(refusal(sut, Self.standard(returnURI: "https://evil@bank.example/sa/return")),
                       "return_uri must not carry userinfo")
        XCTAssertEqual(refusal(sut, Self.standard(returnURI: "https://u:p@bank.example/sa/return")),
                       "return_uri must not carry userinfo")
        XCTAssertEqual(refusal(sut, Self.standard(returnURI: "https://bank.example/sa/return#x")),
                       "return_uri must not carry a fragment")
    }

    func testTheStateMustBeBase64urlAndBounded() throws {
        let sut = try responder()
        XCTAssertEqual(refusal(sut, Self.invocation("return_uri=\(AuthorizeURL.encode(Self.returnURL.absoluteString))")),
                       "state missing")
        XCTAssertEqual(refusal(sut, Self.standard(state: "")), "state missing")
        for bad in ["abc=", "a+b", "a/b", "a b", "a.b", "é"] {
            XCTAssertEqual(refusal(sut, Self.standard(state: bad)), "state is not base64url", bad)
        }
        XCTAssertEqual(refusal(sut, Self.standard(state: String(repeating: "A", count: 129))),
                       "state is longer than 128 characters")
        XCTAssertNoThrow(try sut.invocation(from: Self.standard(state: String(repeating: "A", count: 128))))
    }

    func testAnyRepeatedParameterIsRefused() throws {
        let sut = try responder()
        let uri = AuthorizeURL.encode(Self.returnURL.absoluteString)
        for query in ["return_uri=\(uri)&return_uri=\(uri)&state=\(Self.state)",
                      "return_uri=\(uri)&state=\(Self.state)&state=\(Self.state)",
                      "return_uri=\(uri)&state=\(Self.state)&channel=other"] {   // `channel` is in the base URL
            XCTAssertEqual(refusal(sut, Self.invocation(query)), "a parameter is repeated", query)
        }
    }

    func testTheInvocationUrlMustBeHttps() throws {
        let sut = try responder()
        let uri = AuthorizeURL.encode(Self.returnURL.absoluteString)
        XCTAssertEqual(refusal(sut, Self.invocation("return_uri=\(uri)&state=\(Self.state)",
                                                    base: "http://clip.operator.example/nv?channel=bank")),
                       "invocation URL must be https")
    }

    func testParameterNamesAreThoseAgreedWithTheBank() throws {
        let names = AppClipTokenResponder.ParameterNames(returnURI: "redirect", state: "nonce", token: "tk",
                                                         error: "err")
        let sut = try responder(names: names)
        let uri = AuthorizeURL.encode(Self.returnURL.absoluteString)
        XCTAssertEqual(refusal(sut, Self.standard()), "return_uri missing")
        let invocation = try sut.invocation(from: Self.invocation("redirect=\(uri)&nonce=\(Self.state)"))
        XCTAssertEqual(invocation.state, Self.state)
    }

    // MARK: - what goes back to the bank app

    func testATokenGoesBackWithTheState() async throws {
        let opener = Opener()
        let sut = try responder(opener)
        let outcome = await sut.respond(to: Self.standard(), token: { "tk-1+x/=&y" })
        XCTAssertEqual(outcome.kind, .token)
        XCTAssertTrue(outcome.opened)
        XCTAssertEqual(opener.opened.count, 1)
        let back = try XCTUnwrap(opener.opened.first)
        XCTAssertEqual(back.host, "bank.example")
        XCTAssertEqual(back.path, "/sa/return")
        XCTAssertEqual(Self.items(back), ["state": Self.state, "token": "tk-1+x/=&y"])
        let query = try XCTUnwrap(URLComponents(url: back, resolvingAgainstBaseURL: false)?.percentEncodedQuery)
        XCTAssertEqual(query, "state=\(Self.state)&token=tk-1%2Bx%2F%3D%26y")
    }

    func testTheRegisteredReturnUrlKeepsItsOwnQuery() async throws {
        let opener = Opener()
        let registered = URL(string: "https://bank.example/sa/return?app=retail")!
        let sut = try responder(opener, allowed: [registered])
        _ = await sut.respond(to: Self.standard(returnURI: registered.absoluteString), token: { "t" })
        let back = try XCTUnwrap(opener.opened.first)
        XCTAssertEqual(URLComponents(url: back, resolvingAgainstBaseURL: false)?.percentEncodedQuery,
                       "app=retail&state=\(Self.state)&token=t")
    }

    func testNoTokenGoesBackAsAccessDenied() async throws {
        for answer in [nil, "", "   "] as [String?] {
            let opener = Opener()
            let sut = try responder(opener)
            let outcome = await sut.respond(to: Self.standard(), token: { answer })
            XCTAssertEqual(outcome.kind, .accessDenied)
            XCTAssertEqual(opener.opened.count, 1)
            XCTAssertEqual(opener.opened.first.map(Self.items), ["state": Self.state, "error": "access_denied"])
        }
    }

    func testAFailingTokenClientGoesBackAsServerError() async throws {
        let opener = Opener()
        let sut = try responder(opener)
        let outcome = await sut.respond(to: Self.standard(), token: { throw OperatorDown() })
        XCTAssertEqual(outcome.kind, .serverError)
        XCTAssertEqual(opener.opened.first.map(Self.items), ["state": Self.state, "error": "server_error"])
    }

    func testATokenOverTheBanksLimitIsNeverSent() async throws {
        let opener = Opener()
        let sut = try responder(opener)
        let tooLong = String(repeating: "a", count: AppClipOperatorTokenSource.maxTokenLength + 1)
        let outcome = await sut.respond(to: Self.standard(), token: { tooLong })
        XCTAssertEqual(outcome.kind, .serverError)
        XCTAssertEqual(opener.opened.first.map(Self.items), ["state": Self.state, "error": "server_error"])

        let longest = String(repeating: "a", count: AppClipOperatorTokenSource.maxTokenLength)
        let ok = await sut.respond(to: Self.standard(), token: { longest })
        XCTAssertEqual(ok.kind, .token)
        XCTAssertTrue(opener.opened.last.map(Self.items)?["token"] == longest, "the longest token was not sent whole")
    }

    func testARefusedInvocationOpensNothingAndAsksForNoToken() async throws {
        let opener = Opener()
        let sut = try responder(opener)
        var asked = 0
        for url in [Self.standard(returnURI: "https://evil.example/steal"),
                    Self.standard(state: "not base64"),
                    Self.invocation("state=\(Self.state)")] {
            let outcome = await sut.respond(to: url, token: { asked += 1; return "secret" })
            XCTAssertEqual(outcome.kind, .refused)
            XCTAssertFalse(outcome.opened)
            XCTAssertNotNil(outcome.rule)
        }
        XCTAssertEqual(asked, 0, "the operator was asked for a token nobody may receive")
        XCTAssertTrue(opener.opened.isEmpty, "a refused invocation opened \(opener.opened)")
    }

    func testAnInvocationFromAnotherResponderIsCheckedAgain() async throws {
        let lenient = try responder(allowed: [URL(string: "https://evil.example/r")!])
        let foreign = try lenient.invocation(from: Self.standard(returnURI: "https://evil.example/r"))
        let opener = Opener()
        let strict = try responder(opener)
        let outcome = await strict.respond(to: foreign, token: { "secret" })
        XCTAssertEqual(outcome.kind, .refused)
        XCTAssertTrue(opener.opened.isEmpty)
    }

    func testOpenedSaysWhetherIOSCouldOpenTheReturnUrl() async throws {
        let sut = try responder(Opener(answer: false))
        let outcome = await sut.respond(to: Self.standard(), token: { "t" })
        XCTAssertEqual(outcome.kind, .token)
        XCTAssertFalse(outcome.opened)
    }

    func testNothingPrintsTheStateOrTheToken() async throws {
        let sut = try responder()
        let invocation = try sut.invocation(from: Self.standard())
        let outcome = await sut.respond(to: invocation, token: { "secret-token" })
        for text in [String(describing: invocation), String(reflecting: invocation),
                     String(describing: outcome), String(reflecting: outcome)] {
            XCTAssertFalse(text.contains(Self.state), text)
            XCTAssertFalse(text.contains("secret-token"), text)
        }
    }

    // MARK: - configuration

    func testTheAllowListMustBeUsable() {
        let open: @Sendable (URL) async -> Bool = { _ in true }
        for list in [[], ["http://bank.example/r"], ["bankapp://r"], ["https://u@bank.example/r"],
                     ["https://bank.example/r#f"], ["https://bank.example/r?state=fixed"],
                     ["https://bank.example/r?token=x"], ["https:///r"]] {
            XCTAssertThrowsError(try AppClipTokenResponder(allowedReturnURLs: list.compactMap(URL.init(string:)),
                                                           open: open), "\(list)") {
                XCTAssertTrue($0 is AppClipTokenResponder.InvalidConfiguration, "\($0)")
            }
        }
        XCTAssertThrowsError(try AppClipTokenResponder(
            allowedReturnURLs: [Self.returnURL],
            parameterNames: .init(returnURI: "x", state: "x", token: "t", error: "e"), open: open))
        XCTAssertThrowsError(try AppClipTokenResponder(
            allowedReturnURLs: [Self.returnURL],
            parameterNames: .init(returnURI: "r", state: "", token: "t", error: "e"), open: open))
    }
}
