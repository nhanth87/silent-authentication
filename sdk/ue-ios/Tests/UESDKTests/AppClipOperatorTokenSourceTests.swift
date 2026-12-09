/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * Tests: the operator-token source through the operator's App Clip — the URL
 * opened, the callback match, one pending request, cancellation.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import XCTest
@testable import UESDK

final class AppClipOperatorTokenSourceTests: XCTestCase {

    private static let operatorURL = URL(string: "https://clip.operator.example/nv?channel=bank&x=a%20b")!
    private static let returnURL = URL(string: "https://bank.example/sa/return")!

    /// Records the URLs the source asks iOS to open.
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

        /// Waits (at most 2 s) until `count` URLs were opened; returns the last one.
        func waitFor(_ count: Int) async -> URL? {
            for _ in 0..<200 {
                if opened.count >= count { return opened[count - 1] }
                try? await Task.sleep(nanoseconds: 10_000_000)
            }
            return nil
        }
    }

    private func source(_ opener: Opener, names: AppClipOperatorTokenSource.ParameterNames = .init())
        throws -> AppClipOperatorTokenSource {
        try AppClipOperatorTokenSource(operatorURL: Self.operatorURL, returnURL: Self.returnURL,
                                       parameterNames: names, open: { await opener.open($0) })
    }

    private static func item(_ url: URL, _ name: String) -> String? {
        URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == name }?.value
    }

    private static func callback(_ query: String, base: String = "https://bank.example/sa/return") -> URL {
        URL(string: base + "?" + query)!
    }

    private func urlOf(_ opener: Opener, _ count: Int,
                       file: StaticString = #filePath, line: UInt = #line) async throws -> URL {
        let url = await opener.waitFor(count)
        return try XCTUnwrap(url, "the operator URL was not opened", file: file, line: line)
    }

    private func stateOf(_ opener: Opener, _ count: Int,
                         file: StaticString = #filePath, line: UInt = #line) async throws -> String {
        let url = try await urlOf(opener, count, file: file, line: line)
        return try XCTUnwrap(Self.item(url, "state"), "no state in the operator URL", file: file, line: line)
    }

    // MARK: - happy path and the URL opened

    func testTheTokenComesBackThroughTheCallback() async throws {
        let opener = Opener()
        let sut = try source(opener)
        let fetch = Task { try await sut.fetchOperatorToken() }
        let opened = await opener.waitFor(1)
        let state = try XCTUnwrap(opened.flatMap { Self.item($0, "state") }, "the operator URL was not opened")
        XCTAssertTrue(sut.handle(Self.callback("state=\(state)&token=tk-1%2Bx")))
        let token = try await fetch.value
        XCTAssertEqual(token, "tk-1+x")
        XCTAssertFalse(sut.handle(Self.callback("state=\(state)&token=tk-2")), "a callback was consumed twice")
    }

    func testTheOperatorURLKeepsItsQueryAndCarriesReturnUriAndState() async throws {
        let opener = Opener()
        let sut = try source(opener)
        let first = Task { try await sut.fetchOperatorToken() }
        let url = try await urlOf(opener, 1)
        let query = try XCTUnwrap(URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedQuery)
        XCTAssertTrue(query.hasPrefix("channel=bank&x=a%20b&return_uri=https%3A%2F%2Fbank.example%2Fsa%2Freturn&state="),
                      query)
        XCTAssertEqual(url.host, "clip.operator.example")
        XCTAssertEqual(url.path, "/nv")
        let state = try XCTUnwrap(Self.item(url, "state"))
        XCTAssertGreaterThanOrEqual(state.count, 43, "state below 256 bits of base64url")
        XCTAssertTrue(state.unicodeScalars.allSatisfy {
            CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_").contains($0)
        }, state)

        let second = Task { try await sut.fetchOperatorToken() }
        let next = try await urlOf(opener, 2)
        XCTAssertNotEqual(Self.item(next, "state"), state, "the state was reused")
        _ = try await first.value
        second.cancel()
        _ = try await second.value
    }

    func testParameterNamesAreConfigurable() async throws {
        let opener = Opener()
        let names = AppClipOperatorTokenSource.ParameterNames(returnURI: "redirect", state: "nonce", token: "tk",
                                                              error: "err")
        let sut = try source(opener, names: names)
        let fetch = Task { try await sut.fetchOperatorToken() }
        let url = try await urlOf(opener, 1)
        XCTAssertEqual(Self.item(url, "redirect"), Self.returnURL.absoluteString)
        let state = try XCTUnwrap(Self.item(url, "nonce"))
        XCTAssertNil(Self.item(url, "state"))
        XCTAssertFalse(sut.handle(Self.callback("state=\(state)&token=t")), "default names accepted")
        XCTAssertTrue(sut.handle(Self.callback("nonce=\(state)&tk=t")))
        let token = try await fetch.value
        XCTAssertEqual(token, "t")
    }

    // MARK: - what the callback must be

    func testAWrongStateIsIgnored() async throws {
        let opener = Opener()
        let sut = try source(opener)
        let fetch = Task { try await sut.fetchOperatorToken() }
        let state = try await stateOf(opener, 1)
        XCTAssertFalse(sut.handle(Self.callback("state=forged&token=evil")))
        XCTAssertFalse(sut.handle(Self.callback("state=\(state.dropLast())&token=evil")))
        XCTAssertFalse(sut.handle(Self.callback("token=evil")))
        XCTAssertFalse(sut.handle(Self.callback("state=\(state)&state=\(state)&token=evil")), "repeated state")
        XCTAssertTrue(sut.handle(Self.callback("state=\(state)&token=good")))
        let token = try await fetch.value
        XCTAssertEqual(token, "good")
    }

    func testAWrongPlaceIsIgnored() async throws {
        let opener = Opener()
        let sut = try source(opener)
        let fetch = Task { try await sut.fetchOperatorToken() }
        let state = try await stateOf(opener, 1)
        for base in ["https://bank.example/sa/other", "https://bank.example/sa/return/x",
                     "https://evil.example/sa/return", "http://bank.example/sa/return",
                     "bankapp://bank.example/sa/return"] {
            XCTAssertFalse(sut.handle(Self.callback("state=\(state)&token=evil", base: base)), base)
        }
        XCTAssertTrue(sut.handle(Self.callback("state=\(state)&token=good", base: "https://BANK.example/sa/return")))
        let token = try await fetch.value
        XCTAssertEqual(token, "good")
    }

    func testATokenMustBeNonBlankAndBounded() async throws {
        let opener = Opener()
        let sut = try source(opener)
        let fetch = Task { try await sut.fetchOperatorToken() }
        let state = try await stateOf(opener, 1)
        XCTAssertFalse(sut.handle(Self.callback("state=\(state)")))
        XCTAssertFalse(sut.handle(Self.callback("state=\(state)&token=")))
        XCTAssertFalse(sut.handle(Self.callback("state=\(state)&token=%20%20")))
        XCTAssertFalse(sut.handle(Self.callback("state=\(state)&token=\(String(repeating: "a", count: 4097))")))
        XCTAssertFalse(sut.handle(Self.callback("state=\(state)&token=a&token=b")), "repeated token")
        let longest = String(repeating: "a", count: 4096)
        XCTAssertTrue(sut.handle(Self.callback("state=\(state)&token=\(longest)")))
        let token = try await fetch.value
        XCTAssertEqual(token, longest)
    }

    func testAnErrorCallbackEndsWithNil() async throws {
        let opener = Opener()
        let sut = try source(opener)
        let fetch = Task { try await sut.fetchOperatorToken() }
        let state = try await stateOf(opener, 1)
        XCTAssertTrue(sut.handle(Self.callback("state=\(state)&error=access_denied&token=ignored")))
        let token = try await fetch.value
        XCTAssertNil(token)
    }

    func testNoPendingRequestConsumesNothing() throws {
        let sut = try source(Opener())
        XCTAssertFalse(sut.handle(Self.callback("state=x&token=t")))
    }

    // MARK: - ends without a token

    func testAnOpenThatFailsEndsWithNil() async throws {
        let opener = Opener(answer: false)
        let sut = try source(opener)
        let token = try await sut.fetchOperatorToken()
        XCTAssertNil(token)
        XCTAssertEqual(opener.opened.count, 1)
        let state = try XCTUnwrap(opener.opened.first.flatMap { Self.item($0, "state") })
        XCTAssertFalse(sut.handle(Self.callback("state=\(state)&token=late")), "an abandoned request took a token")
    }

    func testCancellationEndsWithNil() async throws {
        let opener = Opener()
        let sut = try source(opener)
        let fetch = Task { try await sut.fetchOperatorToken() }
        let state = try await stateOf(opener, 1)
        fetch.cancel()
        let token = try await fetch.value
        XCTAssertNil(token)
        XCTAssertFalse(sut.handle(Self.callback("state=\(state)&token=late")), "a cancelled request took a token")
    }

    func testASecondFetchEndsTheFirst() async throws {
        let opener = Opener()
        let sut = try source(opener)
        let first = Task { try await sut.fetchOperatorToken() }
        let firstState = try await stateOf(opener, 1)
        let second = Task { try await sut.fetchOperatorToken() }
        let secondState = try await stateOf(opener, 2)
        let ended = try await first.value
        XCTAssertNil(ended)
        XCTAssertFalse(sut.handle(Self.callback("state=\(firstState)&token=old")))
        XCTAssertTrue(sut.handle(Self.callback("state=\(secondState)&token=new")))
        let token = try await second.value
        XCTAssertEqual(token, "new")
    }

    // MARK: - configuration

    func testOnlyHttpsUrlsAreAccepted() {
        let open: @Sendable (URL) async -> Bool = { _ in true }
        for (operatorURL, returnURL) in [
            ("http://clip.operator.example/nv", "https://bank.example/r"),
            ("https://clip.operator.example/nv", "http://bank.example/r"),
            ("bankapp://clip.operator.example/nv", "https://bank.example/r"),
            ("https://clip.operator.example/nv", "bankapp://return"),
            ("https://user:pw@clip.operator.example/nv", "https://bank.example/r"),
            ("https://clip.operator.example/nv?state=fixed", "https://bank.example/r"),
            ("https://clip.operator.example/nv?return_uri=https%3A%2F%2Fevil.example", "https://bank.example/r"),
        ] {
            XCTAssertThrowsError(try AppClipOperatorTokenSource(operatorURL: URL(string: operatorURL)!,
                                                                returnURL: URL(string: returnURL)!, open: open),
                                 "\(operatorURL) / \(returnURL)") {
                XCTAssertTrue($0 is AppClipOperatorTokenSource.InvalidURL)
            }
        }
    }
}
