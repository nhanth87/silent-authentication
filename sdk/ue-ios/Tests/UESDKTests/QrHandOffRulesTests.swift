/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * Tests: QR hand-off relay mitigations (initiation read, binding code) and the
 * transport rules of the QR and tuple clients (https only, no redirects).
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking   // URLSession lives here on Linux
#endif
import XCTest
@testable import UESDK

final class QrHandOffRulesTests: XCTestCase {

    private static let id = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
    private static let other = "9b2e1c7a-0d44-4c1b-8e55-6a7f1d2c3b4a"
    private static let base = "https://sas.example.et"

    override func setUp() {
        super.setUp()
        DripURLProtocol.reset()
    }

    /// A transport that records what the pinned claim sent and answers once.
    final class Recording: AuthorizeTransport {
        let answer: HTTPHead
        var sent: [(String, URL, Data?)] = []

        init(_ status: Int, _ body: String) {
            answer = HTTPHead(status: status, location: nil, body: body)
        }

        func get(_ url: URL, cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead {
            sent.append(("GET", url, nil))
            return answer
        }

        func send(_ method: String, _ url: URL, headers: [(String, String)], body: Data?,
                  cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead {
            sent.append((method, url, body))
            return answer
        }
    }

    private func unpinned(lab: Bool = false) -> QrSessionClient {
        QrSessionClient(timeout: 5, transport: nil, radio: { .lte }, allowInsecureHTTPForLab: lab,
                        sessionConfiguration: { DripURLProtocol.configuration(timeout: $0) })
    }

    private func initiationBody(_ sessionId: String = QrHandOffRulesTests.id, _ extra: String = "") -> String {
        "{\"sessionId\":\"\(sessionId)\",\"createdAt\":\"2026-12-10T08:15:30Z\","
            + "\"expiresInSeconds\":87,\"bindingCodeRequired\":true\(extra)}"
    }

    private func initiation(_ status: Int, _ body: String) async throws -> QrSessionClient.Initiation {
        DripURLProtocol.reset(status: status, pieces: [Data(body.utf8)])
        return try await unpinned().initiation(sasBaseUrl: Self.base, sessionId: Self.id)
    }

    // MARK: - Q1 initiation read

    func testInitiationReadsTheContextTheUserMustConfirm() async throws {
        let read = try await initiation(200, initiationBody(Self.id,
            ",\"initiator\":{\"device\":\"Chrome on Windows\",\"location\":\"Addis Ababa\"}"))
        XCTAssertEqual(read.sessionId, Self.id)
        XCTAssertEqual(read.createdAt, "2026-12-10T08:15:30Z")
        XCTAssertEqual(read.expiresInSeconds, 87)
        XCTAssertTrue(read.bindingCodeRequired)
        XCTAssertEqual(read.initiatorDevice, "Chrome on Windows")
        XCTAssertEqual(read.initiatorLocation, "Addis Ababa")
        let request = try XCTUnwrap(DripURLProtocol.requests.first)
        XCTAssertEqual(request.url?.absoluteString, "\(Self.base)/qr-session/v1/\(Self.id)/initiation")
        XCTAssertEqual(request.httpMethod, "GET")
        XCTAssertNil(request.value(forHTTPHeaderField: "X-Api-Key"), "the phone holds only the id")
        XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
    }

    func testInitiationSendsTheTenantKeyWhenTheAppHasOne() async throws {
        // The gateway gates the initiation read with the same X-Api-Key tenant gate as
        // the claim (camara-qr-handoff.md §10); an app that claims with a key reads with it.
        DripURLProtocol.reset(status: 200, pieces: [Data(initiationBody(Self.id, "").utf8)])
        _ = try await unpinned().initiation(sasBaseUrl: Self.base, sessionId: Self.id, apiKey: "tenant-key")
        let request = try XCTUnwrap(DripURLProtocol.requests.first)
        XCTAssertEqual(request.value(forHTTPHeaderField: "X-Api-Key"), "tenant-key")
        XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
    }

    func testInitiationWithoutAnInitiatorHasNoDeviceAndNoLocation() async throws {
        let read = try await initiation(200, initiationBody())
        XCTAssertNil(read.initiatorDevice)
        XCTAssertNil(read.initiatorLocation)
        let onlyDevice = try await initiation(200, initiationBody(Self.id, ",\"initiator\":{\"device\":\"Firefox\"}"))
        XCTAssertEqual(onlyDevice.initiatorDevice, "Firefox")
        XCTAssertNil(onlyDevice.initiatorLocation)
    }

    func testInitiationOfAnUnknownSessionIsADistinctOutcome() async {
        do {
            _ = try await initiation(404, "{\"status\":404,\"code\":\"NOT_FOUND\"}")
            XCTFail("a 404 is no context")
        } catch {
            XCTAssertTrue(error is QrSessionClient.NoSuchSession, "got \(error)")
        }
    }

    func testInitiationRefusesEveryOtherAnswerInsteadOfDefaulting() async {
        let good = initiationBody()
        let unusable = [
            initiationBody(Self.other),
            good.replacingOccurrences(of: "\"sessionId\":\"\(Self.id)\",", with: ""),
            initiationBody(Self.id, ",\"bindingCodeRequired\":false"),
            good.replacingOccurrences(of: "true", with: "\"true\""),
            good.replacingOccurrences(of: ",\"bindingCodeRequired\":true", with: ""),
            good.replacingOccurrences(of: "87", with: "-1"),
            good.replacingOccurrences(of: "87", with: "8.5"),
            good.replacingOccurrences(of: "2026-12-10T08:15:30Z", with: "yesterday"),
            good.replacingOccurrences(of: "2026-12-10T08:15:30Z", with: "2026-13-10T08:15:30Z"),
            initiationBody(Self.id, ",\"initiator\":{\"device\":\"\(String(repeating: "x", count: 65))\"}"),
            initiationBody(Self.id, ",\"initiator\":{\"device\":\"\"}"),
            initiationBody(Self.id, ",\"initiator\":{\"device\":\"Chrome\\u0007\"}"),
            initiationBody(Self.id, ",\"initiator\":{\"device\":\"line\\nbreak\"}"),
            initiationBody(Self.id, ",\"initiator\":{\"device\":\"<b>Chrome</b>\"}"),
            initiationBody(Self.id, ",\"initiator\":{\"device\":\"\\u202Eswodni\"}"),
            initiationBody(Self.id, ",\"initiator\":{\"device\":7}"),
            initiationBody(Self.id, ",\"initiator\":\"Chrome\""),
            initiationBody(Self.id, ",\"initiator\":{\"device\":{\"name\":\"x\"}}"),
            good + " trailing",
            "",
        ]
        for body in unusable {
            do {
                _ = try await initiation(200, body)
                XCTFail("read a context out of: \(body)")
            } catch {
                XCTAssertFalse(error is QrSessionClient.NoSuchSession, body)
            }
        }
        for status in [201, 204, 400, 401, 409, 410, 429, 500, 503] {
            do {
                _ = try await initiation(status, good)
                XCTFail("HTTP \(status) read as a context")
            } catch {
                XCTAssertFalse(error is QrSessionClient.NoSuchSession, "HTTP \(status)")
            }
        }
    }

    func testInitiationRefusesAnIdThatIsNotAUuidBeforeAnyRequest() async {
        do {
            _ = try await unpinned().initiation(sasBaseUrl: Self.base, sessionId: "../admin")
            XCTFail("must throw")
        } catch {}
        XCTAssertTrue(DripURLProtocol.requests.isEmpty)
    }

    // MARK: - Q2 binding code

    func testTheBindingCodeTravelsInThePinnedClaimBody() async throws {
        let transport = Recording(200, "{\"sessionId\":\"\(Self.id)\",\"state\":\"PENDING\"}")
        _ = try await QrSessionClient(transport: transport, radio: { .lte })
            .claim(sasBaseUrl: Self.base, sessionId: Self.id, bearer: CellularBearer(assumed: .lte),
                   bindingCode: "07")
        let body = try XCTUnwrap(transport.sent.first?.2)
        XCTAssertEqual(String(decoding: body, as: UTF8.self), #"{"accessTech":"LTE","bindingCode":"07"}"#)
    }

    func testTheBindingCodeTravelsInTheTokenClaimBody() async throws {
        DripURLProtocol.reset(status: 200, pieces: [Data("{}".utf8)])
        _ = try await unpinned().claim(sasBaseUrl: Self.base, sessionId: Self.id,
                                       bearer: CellularBearer(assumed: .wifi),
                                       operatorToken: "tk", bindingCode: "42")
        let sent = try XCTUnwrap(DripURLProtocol.requests.first?.bodyData)
        XCTAssertTrue(String(decoding: sent, as: UTF8.self).hasSuffix(#""bindingCode":"42"}"#))
    }

    func testABindingCodeThatIsNotTwoDigitsIsRefusedBeforeAnyRequest() async {
        for code in ["", "7", "007", "ab", " 7", "7 ", "\u{661}\u{662}", "1\n", "\u{FF11}\u{FF12}"] {
            let transport = Recording(200, "{}")
            do {
                _ = try await QrSessionClient(transport: transport, radio: { .lte })
                    .claim(sasBaseUrl: Self.base, sessionId: Self.id, bearer: CellularBearer(assumed: .lte),
                           bindingCode: code)
                XCTFail("code [\(code)] accepted")
            } catch {
                XCTAssertTrue(error is QrSessionClient.InvalidBindingCode, "got \(error)")
            }
            XCTAssertTrue(transport.sent.isEmpty, "nothing is sent for code [\(code)]")
        }
    }

    func testAClaimWithoutABindingCodeSendsNone() async throws {
        let transport = Recording(200, "{}")
        _ = try await QrSessionClient(transport: transport, radio: { .lte })
            .claim(sasBaseUrl: Self.base, sessionId: Self.id, bearer: CellularBearer(assumed: .lte))
        let body = try XCTUnwrap(transport.sent.first?.2)
        XCTAssertFalse(String(decoding: body, as: UTF8.self).contains("bindingCode"))
    }

    // MARK: - Q4 https base URL only

    func testTheQrClientRefusesAPlainHttpBaseUrlUnlessTheLabSwitchIsOn() async throws {
        let transport = Recording(200, "{}")
        let client = QrSessionClient(transport: transport, radio: { .lte })
        do {
            _ = try await client.claim(sasBaseUrl: "http://sas.example.et", sessionId: Self.id,
                                       bearer: CellularBearer(assumed: .lte), apiKey: "tenant-key")
            XCTFail("a claim went out over http")
        } catch {
            XCTAssertTrue(String(describing: error).contains("https"), "\(error)")
        }
        XCTAssertTrue(transport.sent.isEmpty, "the key and the number never leave over http")
        for call in [0, 1] {
            do {
                if call == 0 {
                    _ = try await unpinned().status(sasBaseUrl: "http://sas.example.et", sessionId: Self.id)
                } else {
                    _ = try await unpinned().initiation(sasBaseUrl: "http://sas.example.et", sessionId: Self.id)
                }
                XCTFail("an exchange went out over http")
            } catch {}
        }
        XCTAssertTrue(DripURLProtocol.requests.isEmpty)

        DripURLProtocol.reset(status: 200, pieces: [Data("{}".utf8)])
        _ = try await unpinned(lab: true).status(sasBaseUrl: "http://127.0.0.1:1", sessionId: Self.id)
        XCTAssertEqual(DripURLProtocol.requests.count, 1, "the lab switch lets http through")
    }

    func testABaseUrlWithAQueryAFragmentOrUserinfoIsRefusedEvenInTheLab() async {
        let refused = ["https://sas.example.et/?next=x", "https://sas.example.et#frag",
                       "https://user:pw@sas.example.et", "https://sas.example.et?",
                       "ftp://sas.example.et", "sas.example.et", "https:///nohost", ""]
        for base in refused {
            DripURLProtocol.reset()
            do {
                _ = try await unpinned(lab: true).status(sasBaseUrl: base, sessionId: Self.id)
                XCTFail("status accepted \(base)")
            } catch {}
            do {
                _ = try await SessionTupleClient(baseUrl: base, configuration: DripURLProtocol.configuration(),
                                                 allowInsecureHTTPForLab: true).send()
                XCTFail("tuple accepted \(base)")
            } catch {}
            XCTAssertTrue(DripURLProtocol.requests.isEmpty, base)
        }
    }

    func testTheTupleClientRefusesAPlainHttpBaseUrlUnlessTheLabSwitchIsOn() async throws {
        DripURLProtocol.reset(status: 204)
        do {
            _ = try await SessionTupleClient(baseUrl: "http://sas.example.et", apiKey: "tenant-key",
                                             configuration: DripURLProtocol.configuration())
                .send(msisdn: "+251911111111")
            XCTFail("the tuple went out over http")
        } catch {
            XCTAssertTrue(String(describing: error).contains("https"), "\(error)")
        }
        XCTAssertTrue(DripURLProtocol.requests.isEmpty)
        let status = try await SessionTupleClient(baseUrl: "http://127.0.0.1:1",
                                                  configuration: DripURLProtocol.configuration(),
                                                  allowInsecureHTTPForLab: true).send()
        XCTAssertEqual(status, 204)
    }

    // MARK: - Q5 no redirects

    func testTheSessionDelegateRefusesToFollowARedirect() {
        let session = BoundedSession(configuration: DripURLProtocol.configuration(), limit: 0)
        defer { session.invalidate() }
        let task = URLSession(configuration: .ephemeral).dataTask(with: URL(string: Self.base)!)
        let response = HTTPURLResponse(url: URL(string: Self.base)!, statusCode: 307, httpVersion: "HTTP/1.1",
                                       headerFields: ["Location": "https://elsewhere.example/x"])!
        var handed: URLRequest? = URLRequest(url: URL(string: "https://unset.example")!)
        session.urlSession(URLSession(configuration: .ephemeral), task: task,
                           willPerformHTTPRedirection: response,
                           newRequest: URLRequest(url: URL(string: "https://elsewhere.example/x")!)) {
            handed = $0
        }
        XCTAssertNil(handed, "the API key and the number must not be replayed to the Location")
    }

    func testARedirectAnswerIsAnErrorNeverAVerdictOrAStatus() async throws {
        let approval = "{\"sessionId\":\"\(Self.id)\",\"state\":\"RESOLVED\",\"devicePhoneNumberVerified\":true}"
        for status in [301, 302, 303, 307, 308] {
            DripURLProtocol.reset(status: status, pieces: [Data(approval.utf8)])
            do {
                _ = try await unpinned().status(sasBaseUrl: Self.base, sessionId: Self.id)
                XCTFail("HTTP \(status) read as a verdict")
            } catch {}
            DripURLProtocol.reset(status: status, pieces: [])
            do {
                _ = try await SessionTupleClient(baseUrl: Self.base, configuration: DripURLProtocol.configuration())
                    .send()
                XCTFail("HTTP \(status) returned as a tuple status")
            } catch {}
            let transport = Recording(status, approval)
            do {
                _ = try await QrSessionClient(transport: transport, radio: { .lte })
                    .claim(sasBaseUrl: Self.base, sessionId: Self.id, bearer: CellularBearer(assumed: .lte))
                XCTFail("HTTP \(status) read as a claim verdict")
            } catch {}
        }
    }
}
