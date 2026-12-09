/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * Tests: what the QR client may read as a verdict — the HTTP status, the JSON
 * type of the verdict, a member named twice, the session the answer is about —
 * and what a refused authorization URL may say. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking   // URLSession lives here on Linux
#endif
import XCTest
@testable import UESDK

final class VerdictParityTests: XCTestCase {

    private static let id = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
    private static let other = "9b2e1c7a-0d44-4c1b-8e55-6a7f1d2c3b4a"

    private static let ok = "https://sas.example.et/authorize?response_type=code&client_id=bank"
        + "&redirect_uri=https%3A%2F%2Fbank.example%2Fcb&scope=openid%20number-verification%3Averify"
        + "&state=s1&nonce=n1&code_challenge=Q2hhbGxlbmdl&code_challenge_method=S256&prompt=none"

    /// A full answer about `sessionId` whose verdict member is the JSON text `verified`.
    private static func verdict(_ sessionId: String, _ verified: String) -> String {
        "{\"sessionId\":\"\(sessionId)\",\"state\":\"RESOLVED\",\"devicePhoneNumberVerified\":\(verified),"
            + "\"fallbackReason\":\"SIM_SWAP_SUSPECT\",\"decision\":\"APPROVED\",\"expiresInSeconds\":90}"
    }

    /// Answers every POST with one prepared head.
    private final class FixedTransport: AuthorizeTransport {
        let answer: HTTPHead

        init(_ status: Int, _ body: String) {
            self.answer = HTTPHead(status: status, location: nil, body: body)
        }

        func get(_ url: URL, cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead {
            XCTFail("the claim must POST")
            return answer
        }

        func send(_ method: String, _ url: URL, headers: [(String, String)], body: Data?,
                  cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead {
            answer
        }
    }

    /// The claim pinned to cellular, answered with this status and body.
    private func pinnedClaim(_ status: Int, _ body: String) async throws -> QrSessionClient.ClaimResult {
        try await QrSessionClient(transport: FixedTransport(status, body), radio: { .lte })
            .claim(sasBaseUrl: "https://sas.example.et", sessionId: Self.id,
                   bearer: CellularBearer(assumed: .lte))
    }

    private func unpinned() -> QrSessionClient {
        QrSessionClient(timeout: 5, transport: nil, radio: { .lte },
                        sessionConfiguration: { DripURLProtocol.configuration(timeout: $0) })
    }

    /// The poll over URLSession, answered with this status and body.
    private func polled(_ status: Int, _ body: String) async throws -> QrSessionClient.StatusResult {
        DripURLProtocol.reset(status: status, pieces: [Data(body.utf8)])
        return try await unpinned().status(sasBaseUrl: "https://sas.example.et", sessionId: Self.id)
    }

    /// The operator-token claim over URLSession, answered with this status and body.
    private func tokenClaim(_ status: Int, _ body: String) async throws -> QrSessionClient.ClaimResult {
        DripURLProtocol.reset(status: status, pieces: [Data(body.utf8)])
        return try await unpinned().claim(sasBaseUrl: "https://sas.example.et", sessionId: Self.id,
                                          bearer: CellularBearer(assumed: .wifi), operatorToken: "tk-1")
    }

    override func setUp() {
        super.setUp()
        DripURLProtocol.reset()
    }

    // MARK: - unchanged behaviour (these pass before and after the change)

    func testAnApprovalInA200AnswerForThisSessionIsRead() async throws {
        let status = try await polled(200, Self.verdict(Self.id, "true"))
        XCTAssertTrue(status.approved)
        XCTAssertEqual(status.sessionId, Self.id)
        XCTAssertEqual(status.fallbackReason, "SIM_SWAP_SUSPECT")
        XCTAssertEqual(status.decision, "APPROVED")
        XCTAssertEqual(status.expiresInSeconds, 90)
        let pinned = try await pinnedClaim(200, Self.verdict(Self.id, "true"))
        XCTAssertTrue(pinned.approved)
        let token = try await tokenClaim(200, Self.verdict(Self.id, "true"))
        XCTAssertTrue(token.approved)
        let upper = try await pinnedClaim(200, Self.verdict(Self.id.uppercased(), "true"))
        XCTAssertTrue(upper.approved, "a UUID is the same session in either letter case")
        let refused = try await pinnedClaim(200, Self.verdict(Self.id, "false"))
        XCTAssertEqual(refused.verified, false)
        XCTAssertEqual(refused.fallbackReason, "SIM_SWAP_SUSPECT", "a 200 answer carries the server's reason")
    }

    func testAnAnswerThatNamesNoSessionIsReadAsBefore() async throws {
        let absent = "{\"state\":\"RESOLVED\",\"devicePhoneNumberVerified\":true}"
        let status = try await polled(200, absent)
        XCTAssertTrue(status.approved)
        XCTAssertNil(status.sessionId)
        let null = try await pinnedClaim(200, "{\"sessionId\":null,\"state\":\"RESOLVED\","
                                         + "\"devicePhoneNumberVerified\":true}")
        XCTAssertTrue(null.approved)
    }

    // MARK: - the HTTP status (Web audit W9)

    func testAnAnswerThatIsNot200IsNoVerdictOnThePinnedClaim() async throws {
        for http in [400, 401, 403, 404, 409, 429, 500, 502, 503] {
            let result = try await pinnedClaim(http, Self.verdict(Self.id, "true"))
            XCTAssertFalse(result.approved, "HTTP \(http) approved a claim")
            XCTAssertNil(result.verified, "HTTP \(http) carried a verdict")
            XCTAssertEqual(result.state, .unknown, "HTTP \(http) carried a state")
            XCTAssertNil(result.fallbackReason, "HTTP \(http): a reason is read from a 200 body only")
            XCTAssertNil(result.sessionId)
        }
    }

    func testAnAnswerThatIsNot200IsNoVerdictOnTheUnpinnedExchanges() async throws {
        for http in [400, 401, 404, 500, 503] {
            let status = try await polled(http, Self.verdict(Self.id, "true"))
            XCTAssertFalse(status.approved, "HTTP \(http) approved a login")
            XCTAssertNil(status.verified, "HTTP \(http) carried a verdict")
            XCTAssertEqual(status.state, .unknown, "HTTP \(http) carried a state")
            XCTAssertNil(status.fallbackReason, "HTTP \(http): a reason is read from a 200 body only")
            XCTAssertNil(status.decision, "HTTP \(http): a decision is read from a 200 body only")
            XCTAssertEqual(status.expiresInSeconds, -1)

            let claim = try await tokenClaim(http, Self.verdict(Self.id, "true"))
            XCTAssertFalse(claim.approved, "HTTP \(http) approved a token claim")
            XCTAssertNil(claim.verified)
        }
    }

    // MARK: - the JSON type of the verdict (Web audit W10)

    func testOnlyTheJsonLiteralTrueApproves() async throws {
        for value in ["\"true\"", "\"TRUE\"", "\"True\"", "1", "\"1\"", "\"yes\"", "null"] {
            let pinned = try await pinnedClaim(200, Self.verdict(Self.id, value))
            XCTAssertFalse(pinned.approved, "devicePhoneNumberVerified:\(value) approved a claim")
            XCTAssertNil(pinned.verified, "devicePhoneNumberVerified:\(value) was read as a boolean")
            let status = try await polled(200, Self.verdict(Self.id, value))
            XCTAssertFalse(status.approved, "devicePhoneNumberVerified:\(value) approved a login")
        }
        XCTAssertNil(Flat("{\"devicePhoneNumberVerified\":\"true\"}").bool("devicePhoneNumberVerified"))
        XCTAssertNil(Flat("{\"devicePhoneNumberVerified\":\"false\"}").bool("devicePhoneNumberVerified"),
                     "a quoted false is not a verdict either")
        XCTAssertNil(Flat("{\"devicePhoneNumberVerified\":1}").bool("devicePhoneNumberVerified"))
        XCTAssertNil(Flat("{\"state\":true}").string("state"), "a member of another type is not a string")
        XCTAssertEqual(Flat("{\"state\":true}").state("state"), .unknown)
        XCTAssertEqual(Flat("{\"expiresInSeconds\":\"120\"}").number("expiresInSeconds"), -1)
        XCTAssertEqual(Flat("{\"devicePhoneNumberVerified\":true}").bool("devicePhoneNumberVerified"), true)
        XCTAssertEqual(Flat("{\"devicePhoneNumberVerified\":false}").bool("devicePhoneNumberVerified"), false)
    }

    func testAMemberNamedTwiceIsNoVerdict() async throws {
        let lastWins = "{\"sessionId\":\"\(Self.id)\",\"state\":\"RESOLVED\","
            + "\"devicePhoneNumberVerified\":false,\"devicePhoneNumberVerified\":true}"
        let firstWins = "{\"sessionId\":\"\(Self.id)\",\"state\":\"RESOLVED\","
            + "\"devicePhoneNumberVerified\":true,\"devicePhoneNumberVerified\":false}"
        for body in [lastWins, firstWins] {
            let pinned = try await pinnedClaim(200, body)
            XCTAssertFalse(pinned.approved, "one of two members of one name approved a claim")
            XCTAssertNil(pinned.verified, "two readers can read this answer differently: it is not an answer")
            XCTAssertEqual(pinned.state, .unknown)
            let status = try await polled(200, body)
            XCTAssertFalse(status.approved, "one of two members of one name approved a login")
            XCTAssertNil(status.verified)
        }
        let twoStates = Flat("{\"state\":\"PENDING\",\"devicePhoneNumberVerified\":true,\"state\":\"RESOLVED\"}")
        XCTAssertEqual(twoStates.state("state"), .unknown)
        XCTAssertNil(twoStates.bool("devicePhoneNumberVerified"))
    }

    func testTheReaderAcceptsOneJsonObjectAndNothingElse() {
        let verified = "devicePhoneNumberVerified"
        // Refused: each of these is not one well-formed flat object (RFC 8259).
        for unreadable in ["{\"\(verified)\":true}{\"x\":1}",
                           "{\"\(verified)\":true} x",
                           "{\"\(verified)\":true,}",
                           "{,\"\(verified)\":true}",
                           "{\"\(verified)\":true \"state\":\"RESOLVED\"}",
                           "{\"\(verified)\":TRUE}",
                           "{\"\(verified)\":True}",
                           "{\(verified):true}",
                           "{'\(verified)':true}",
                           "{\"\(verified)\":true,\"n\":01}",
                           "{\"\(verified)\":true,\"n\":1.}",
                           "{\"\(verified)\":true,\"n\":+1}",
                           "{\"\(verified)\":true,\"s\":\"a\\qb\"}",
                           "{\"\(verified)\":true,\"s\":\"a\u{01}b\"}",
                           "{\"\(verified)\":true,\"s\":\"\\ud83d\"}",
                           "{\"\(verified)\":true,\"s\":\"\\u12\"}",
                           "{\"\(verified)\":true,\"list\":[]}",
                           "{\"\(verified)\":true,\"nested\":{}}",
                           "[{\"\(verified)\":true}]",
                           "\u{FEFF}{\"\(verified)\":true}",
                           "true", "", "   "] {
            XCTAssertNil(Flat(unreadable).bool(verified), "read a verdict out of: \(unreadable)")
        }
        // Read: blanks, escapes, numbers, null.
        let flat = Flat(" \t\r\n{ \"\(verified)\" : true , \"state\":\"RESOLVED\", \"n\":120,"
                        + "\"neg\":-5,\"frac\":1.5e3,\"nothing\":null,"
                        + "\"s\":\"a\\\"b\\\\c\\/d\\n\\u00e9\\ud83d\\ude00\",\"\\u0073tate2\":\"x\"} \n")
        XCTAssertEqual(flat.bool(verified), true)
        XCTAssertEqual(flat.state("state"), .resolved)
        XCTAssertEqual(flat.number("n"), 120)
        XCTAssertEqual(flat.number("neg"), -1, "a count of seconds is 0 or more")
        XCTAssertEqual(flat.number("frac"), -1, "a count of seconds is a whole number")
        XCTAssertNil(flat.string("nothing"))
        XCTAssertEqual(flat.string("s"), "a\"b\\c/d\n\u{e9}\u{1F600}")
        XCTAssertEqual(flat.string("state2"), "x")
        XCTAssertEqual(Flat("{}").number("n"), -1)
    }

    // MARK: - the session the answer is about (Web audit W11)

    func testTheVerdictOfAnotherSessionIsNoVerdict() async throws {
        let pinned = try await pinnedClaim(200, Self.verdict(Self.other, "true"))
        XCTAssertFalse(pinned.approved, "the verdict of another session approved this claim")
        XCTAssertNil(pinned.verified)
        XCTAssertNil(pinned.sessionId, "the other session's id is not handed on as this one's")
        XCTAssertEqual(pinned.state, .unknown)
        XCTAssertNil(pinned.fallbackReason)

        let status = try await polled(200, Self.verdict(Self.other, "true"))
        XCTAssertFalse(status.approved, "the verdict of another session approved this one")
        XCTAssertNil(status.verified)
        XCTAssertNil(status.sessionId)
        XCTAssertNil(status.decision)

        let token = try await tokenClaim(200, Self.verdict(Self.other, "true"))
        XCTAssertFalse(token.approved, "the verdict of another session approved this token claim")

        let notAString = "{\"sessionId\":7,\"state\":\"RESOLVED\",\"devicePhoneNumberVerified\":true}"
        let numbered = try await pinnedClaim(200, notAString)
        XCTAssertFalse(numbered.approved, "a session id that is not a string names no session")
    }

    // MARK: - what a refused authorization URL says (Web audit W5)

    private func rule(_ raw: String, file: StaticString = #filePath, line: UInt = #line) -> String {
        do {
            _ = try AuthorizeURL(raw)
            XCTFail("expected a refusal", file: file, line: line)
            return ""
        } catch let error as AuthorizeURL.Invalid {
            XCTAssertEqual(error.description, error.rule, file: file, line: line)
            return error.rule
        } catch {
            XCTFail("unexpected \(error)", file: file, line: line)
            return ""
        }
    }

    func testARepeatedParameterIsRefusedWithoutItsName() {
        let number = rule(Self.ok + "&%2B251911000001=a&%2B251911000001=b")
        XCTAssertTrue(number.contains("repeated"))
        XCTAssertFalse(number.contains("251911000001"), "the rule echoed a parameter name: \(number)")
        let token = rule(Self.ok + "&operatortoken:eyJhbGciOiJFUzI1NiJ9=1&operatortoken:eyJhbGciOiJFUzI1NiJ9=2")
        XCTAssertFalse(token.contains("eyJhbGciOiJFUzI1NiJ9"), "the rule echoed a parameter name: \(token)")
        XCTAssertEqual(rule(Self.ok + "&redirect_uri=https%3A%2F%2Fevil.example%2Fcb"), "parameter repeated",
                       "a rule name only: no name, no value")
    }
}
