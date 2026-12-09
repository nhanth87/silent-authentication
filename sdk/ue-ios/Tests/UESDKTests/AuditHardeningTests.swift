/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * Tests: the 2026-12 audit — what a hostile or broken server, a scanned QR
 * code or a cancelled task may put into an error, a description or a request.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import XCTest
@testable import UESDK

final class AuditHardeningTests: XCTestCase {

    private static let ok = "https://sas.example.et/authorize?response_type=code&client_id=bank"
        + "&redirect_uri=https%3A%2F%2Fbank.example%2Fcb&scope=openid%20number-verification%3Averify"
        + "&state=s1&nonce=n1&code_challenge=Q2hhbGxlbmdl&code_challenge_method=S256&prompt=none"

    private static let id = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"

    /// Records every GET and answers from a script.
    private final class ScriptedTransport: AuthorizeTransport {
        var calls: [URL] = []
        let answer: (URL) -> HTTPHead

        init(_ answer: @escaping (URL) -> HTTPHead) {
            self.answer = answer
        }

        func get(_ url: URL, cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead {
            calls.append(url)
            return answer(url)
        }
    }

    /// Records every exchange of the pinned QR claim.
    private final class RecordingTransport: AuthorizeTransport {
        var sent: [URL] = []

        func get(_ url: URL, cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead {
            sent.append(url)
            return HTTPHead(status: 200, location: nil, body: "{}")
        }

        func send(_ method: String, _ url: URL, headers: [(String, String)], body: Data?,
                  cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead {
            sent.append(url)
            return HTTPHead(status: 200, location: nil, body: "{}")
        }
    }

    private func sdk(_ transport: AuthorizeTransport) -> NumberVerification {
        NumberVerification(transport: transport, radio: { .lte }, observed: { .wifi })
    }

    private func refusal(_ transport: AuthorizeTransport,
                         file: StaticString = #filePath, line: UInt = #line) async -> Error? {
        do {
            _ = try await sdk(transport).authorize(Self.ok)
            XCTFail("must refuse", file: file, line: line)
            return nil
        } catch {
            return error
        }
    }

    // MARK: - server text in the refusal

    func testRedirectErrorThatIsNotACodeNeverReachesTheDescription() async {
        let transport = ScriptedTransport { _ in
            HTTPHead(status: 302, location: "https://bank.example/cb"
                     + "?error=subscriber%20%2B251911111111%20is%20not%20ours&state=s1", body: "")
        }
        let error = await refusal(transport)
        let refused = error as? AuthorizationError
        XCTAssertEqual(refused?.error, "invalid_response", "free text from the server is not a code")
        XCTAssertFalse(String(describing: error).contains("251911111111"),
                       "the description is what apps log")
    }

    func testEmptyRedirectErrorIsAnInvalidResponse() async {
        let transport = ScriptedTransport { _ in
            HTTPHead(status: 302, location: "https://bank.example/cb?error=&state=s1", body: "")
        }
        let refused = await refusal(transport) as? AuthorizationError
        XCTAssertEqual(refused?.error, "invalid_response")
    }

    func testWellFormedRedirectErrorIsKeptAsIs() async {
        let transport = ScriptedTransport { _ in
            HTTPHead(status: 302, location: "https://bank.example/cb"
                     + "?error=login_required&error_description=no%20session&state=s1", body: "")
        }
        let refused = await refusal(transport) as? AuthorizationError
        XCTAssertEqual(refused?.error, "login_required")
        XCTAssertEqual(refused?.serverDescription, "no session")
        XCTAssertFalse(String(describing: refused).contains("no session"))
        XCTAssertFalse(String(reflecting: refused).contains("no session"))
    }

    // MARK: - a hop the SDK will not load

    func testRedirectToAHopTheSdkWillNotLoadIsARefusalNotABackendFault() async {
        for location in ["http://sas.example.et/authorize/next", "ftp://sas.example.et/x",
                         "intent://sas.example.et/#Intent;scheme=https;end", "https:///no-host"] {
            let transport = ScriptedTransport { _ in HTTPHead(status: 302, location: location, body: "") }
            let error = await refusal(transport)
            XCTAssertFalse(error is AuthorizeURL.Invalid,
                           "the server chose this hop; the backend's request was fine (\(location))")
            let refused = error as? AuthorizationError
            XCTAssertEqual(refused?.error, "invalid_response", location)
            XCTAssertEqual(refused?.httpStatus, 302, location)
            XCTAssertEqual(transport.calls.count, 1, "the hop is never loaded (\(location))")
        }
    }

    // MARK: - cancellation

    func testACancelledCallStopsInsteadOfFollowingTheNextHop() async {
        let transport = ScriptedTransport { _ in
            // The app gives up while the first hop is in flight.
            withUnsafeCurrentTask { $0?.cancel() }
            return HTTPHead(status: 302, location: "/authorize/next", body: "")
        }
        let nv = sdk(transport)
        let task = Task { try await nv.authorize(Self.ok) }
        let outcome = await task.result
        XCTAssertEqual(transport.calls.count, 1, "a cancelled call must not send another request")
        switch outcome {
        case .success:
            XCTFail("a cancelled call must not return a code")
        case .failure(let error):
            XCTAssertTrue(error is CancellationError, "got \(error)")
        }
    }

    // MARK: - descriptions

    func testDescriptionOfTheRequestNeverCarriesTheQueryOrUserinfo() throws {
        // Since audit P4 a URL with userinfo is refused at parse, and the rule
        // does not echo it; the description is checked on a URL with a hint.
        let withUserinfo = Self.ok.replacingOccurrences(of: "https://", with: "https://user:secret@")
        XCTAssertThrowsError(try AuthorizeURL(withUserinfo)) {
            XCTAssertFalse(String(describing: $0).contains("secret"), "userinfo is a credential")
        }
        let raw = Self.ok + "&login_hint=tel%3A%2B251911111111"
        let request = try AuthorizeURL(raw)
        for text in [String(describing: request), String(reflecting: request), "\(request)"] {
            XCTAssertFalse(text.contains("secret"), "userinfo is a credential")
            XCTAssertFalse(text.contains("251911111111"), "a login_hint can be the number")
            XCTAssertFalse(text.contains("Q2hhbGxlbmdl"), "the query stays out of logs")
            XCTAssertTrue(text.contains("sas.example.et"), "the host is what a log needs")
        }
    }

    func testDescriptionOfAnAnswerNeverCarriesTheCodeOrTheBody() {
        let head = HTTPHead(status: 302, location: "https://bank.example/cb?code=c-secret&state=s1",
                            body: "{\"phoneNumber\":\"+251911111111\"}")
        for text in [String(describing: head), String(reflecting: head)] {
            XCTAssertFalse(text.contains("c-secret"), "the Location holds the authorization code")
            XCTAssertFalse(text.contains("251911111111"), "the body is server text")
            XCTAssertTrue(text.contains("302"))
        }
    }

    func testDescriptionOfATupleNeverCarriesTheSubscriber() {
        let snapshot = TupleSnapshot(srcIp: "10.20.30.40", srcPort: 40000, ts: 1,
                                     msisdn: "+251911111111", imsi: "636010123456789", accessTech: .lte)
        for text in [String(describing: snapshot), String(reflecting: snapshot)] {
            XCTAssertFalse(text.contains("251911111111"), "never log a full MSISDN")
            XCTAssertFalse(text.contains("636010123456789"), "never log an IMSI")
            XCTAssertTrue(text.contains("LTE"))
        }
    }

    func testARefusedPayloadIsNeverEchoedInTheDescription() {
        let scanned = "WIFI:S:home;T:WPA;P:my-wifi-password;;"
        XCTAssertThrowsError(try QrSessionClient.parsePayload(scanned)) { error in
            XCTAssertTrue(error is QrSessionClient.InvalidPayload)
            XCTAssertFalse(String(describing: error).contains("my-wifi-password"),
                           "the scanned text stays out of logs")
        }
    }

    // MARK: - the session id is a path segment

    func testPinnedClaimRefusesAnIdThatIsNotAUuidBeforeAnyRequest() async {
        for hostile in ["../../session-tuple?x=", "\(Self.id)/../../admin", "", "x"] {
            let transport = RecordingTransport()
            do {
                _ = try await QrSessionClient(transport: transport, radio: { .lte })
                    .claim(sasBaseUrl: "https://sas.example.et", sessionId: hostile,
                           bearer: CellularBearer(assumed: .lte), apiKey: "tenant-key")
                XCTFail("must refuse \(hostile)")
            } catch {
                XCTAssertTrue(error is QrSessionClient.InvalidPayload, "got \(error) for \(hostile)")
            }
            XCTAssertTrue(transport.sent.isEmpty,
                          "the id is a path segment: nothing else may be requested (\(hostile))")
        }
    }

    // MARK: - a cut-off verdict

    func testATruncatedObjectIsNoVerdict() {
        let flat = Flat("{\"devicePhoneNumberVerified\":true,\"state\":\"RESOLVED\"")
        XCTAssertNil(flat.bool("devicePhoneNumberVerified"), "no closing brace: refuse, do not half-parse")
        XCTAssertEqual(flat.state("state"), .unknown)
    }
}
