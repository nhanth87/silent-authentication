/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * Tests: the unpinned (URLSession) exchanges of the QR and session-tuple
 * clients — answer size, the caller's timeout, cancellation, a base URL that
 * cannot be used. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking   // URLSession lives here on Linux
#endif
import XCTest
@testable import UESDK

/// Answers with a head and then a body in pieces, stopping when the loader is
/// told to stop; counts what it handed over. `pieces == nil` never answers.
final class DripURLProtocol: URLProtocol {

    static var status = 200
    static var pieces: [Data]? = []
    private static let lock = NSLock()
    private static var deliveredBytes = 0
    private static var seenRequests: [URLRequest] = []

    static var delivered: Int {
        lock.lock()
        defer { lock.unlock() }
        return deliveredBytes
    }

    static var requests: [URLRequest] {
        lock.lock()
        defer { lock.unlock() }
        return seenRequests
    }

    static func reset(status: Int = 200, pieces: [Data]? = []) {
        lock.lock()
        defer { lock.unlock() }
        self.status = status
        self.pieces = pieces
        deliveredBytes = 0
        seenRequests = []
    }

    static func configuration(timeout: TimeInterval = 5) -> URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [DripURLProtocol.self]
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = timeout
        return configuration
    }

    private let stateLock = NSLock()
    private var stopped = false

    private var isStopped: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return stopped
    }

    override class func canInit(with request: URLRequest) -> Bool { true }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        DripURLProtocol.lock.lock()
        DripURLProtocol.seenRequests.append(request)
        let pieces = DripURLProtocol.pieces
        let status = DripURLProtocol.status
        DripURLProtocol.lock.unlock()
        guard let pieces = pieces, let url = request.url,
              let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1",
                                             headerFields: ["Content-Type": "application/json"]) else {
            return   // never answers
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        deliver(pieces[...])
    }

    private func deliver(_ rest: ArraySlice<Data>) {
        guard !isStopped else { return }
        guard let piece = rest.first else {
            client?.urlProtocolDidFinishLoading(self)
            return
        }
        client?.urlProtocol(self, didLoad: piece)
        DripURLProtocol.lock.lock()
        DripURLProtocol.deliveredBytes += piece.count
        DripURLProtocol.lock.unlock()
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.002) { [self] in
            deliver(rest.dropFirst())
        }
    }

    override func stopLoading() {
        stateLock.lock()
        stopped = true
        stateLock.unlock()
    }
}

final class BoundedExchangeTests: XCTestCase {

    private static let id = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"

    /// An approval followed by padding: `count` pieces of 16 KiB.
    private static func paddedApproval(pieces count: Int) -> [Data] {
        let head = Data(("{\"sessionId\":\"\(id)\",\"state\":\"RESOLVED\","
                         + "\"devicePhoneNumberVerified\":true,\"pad\":\"").utf8)
        let pad = Data(repeating: UInt8(ascii: "x"), count: 16 * 1024)
        return [head] + Array(repeating: pad, count: count) + [Data("\"}".utf8)]
    }

    private var timeoutsAsked: [TimeInterval] = []

    private func qr(timeout: TimeInterval = 5) -> QrSessionClient {
        QrSessionClient(timeout: timeout, transport: nil, radio: { .lte },
                        sessionConfiguration: { [unowned self] asked in
                            self.timeoutsAsked.append(asked)
                            return DripURLProtocol.configuration(timeout: asked)
                        })
    }

    override func setUp() {
        super.setUp()
        DripURLProtocol.reset()
        timeoutsAsked = []
    }

    // MARK: - QR, unpinned path

    func testASmallAnswerIsStillRead() async throws {
        DripURLProtocol.reset(pieces: Self.paddedApproval(pieces: 1))
        let status = try await qr().status(sasBaseUrl: "https://sas.example.et", sessionId: Self.id)
        XCTAssertTrue(status.approved)
        XCTAssertEqual(DripURLProtocol.requests.first?.url?.path, "/qr-session/v1/\(Self.id)")
    }

    func testAnOversizedAnswerIsNoVerdictAndIsNotReadToTheEnd() async throws {
        let pieces = Self.paddedApproval(pieces: 256)             // 4 MiB
        let total = pieces.reduce(0) { $0 + $1.count }
        DripURLProtocol.reset(pieces: pieces)
        let status = try await qr().status(sasBaseUrl: "https://sas.example.et", sessionId: Self.id)
        XCTAssertNil(status.verified, "an answer past the limit is no verdict")
        XCTAssertFalse(status.approved)
        XCTAssertLessThan(DripURLProtocol.delivered, total / 2,
                          "read \(DripURLProtocol.delivered) bytes of a \(total) byte answer")
    }

    func testAnOversizedApprovalInOnePieceIsNoVerdict() async throws {
        // One piece, so the reader in use before the limit existed saw all of it.
        let whole = Self.paddedApproval(pieces: 64).reduce(Data(), +)          // 1 MiB
        DripURLProtocol.reset(pieces: [whole])
        let status = try await qr().status(sasBaseUrl: "https://sas.example.et", sessionId: Self.id)
        XCTAssertNil(status.verified, "an answer past the limit is no verdict, whatever it says")
        XCTAssertFalse(status.approved)
    }

    func testTheCallersTimeoutAppliesToTheUnpinnedPath() async throws {
        DripURLProtocol.reset(pieces: [Data("{}".utf8)])
        _ = try await qr(timeout: 1.5).status(sasBaseUrl: "https://sas.example.et", sessionId: Self.id)
        XCTAssertEqual(timeoutsAsked, [1.5], "QrSessionClient(timeout:) must bound every exchange")
    }

    func testStatusRefusesAnIdThatIsNotAUuidBeforeAnyRequest() async {
        for hostile in ["../../session-tuple?x=", "\(Self.id)/../../admin", ""] {
            DripURLProtocol.reset(pieces: [Data("{}".utf8)])
            do {
                _ = try await qr().status(sasBaseUrl: "https://sas.example.et", sessionId: hostile,
                                          apiKey: "tenant-key")
                XCTFail("must refuse \(hostile)")
            } catch {
                XCTAssertTrue(error is QrSessionClient.InvalidPayload, "got \(error) for \(hostile)")
            }
            XCTAssertTrue(DripURLProtocol.requests.isEmpty,
                          "the id is a path segment: nothing else may be requested (\(hostile))")
        }
    }

    func testTokenClaimRefusesAnIdThatIsNotAUuidBeforeAnyRequest() async {
        DripURLProtocol.reset(pieces: [Data("{}".utf8)])
        do {
            _ = try await qr().claim(sasBaseUrl: "https://sas.example.et", sessionId: "../x",
                                     bearer: CellularBearer(assumed: .wifi), operatorToken: "tk-1")
            XCTFail("must refuse")
        } catch {
            XCTAssertTrue(error is QrSessionClient.InvalidPayload, "got \(error)")
        }
        XCTAssertTrue(DripURLProtocol.requests.isEmpty)
    }

    func testCancellingTheTaskEndsAnExchangeThatNeverAnswers() {
        DripURLProtocol.reset(pieces: nil)
        let client = qr(timeout: 30)
        let done = expectation(description: "the cancelled call returns")
        let task = Task {
            _ = try? await client.status(sasBaseUrl: "https://sas.example.et", sessionId: Self.id)
            done.fulfill()
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) { task.cancel() }
        wait(for: [done], timeout: 3)
    }

    // MARK: - session tuple

    func testAnUnusableBaseUrlIsAThrownErrorNotACrash() async {
        let client = SessionTupleClient(baseUrl: "", configuration: DripURLProtocol.configuration())
        do {
            _ = try await client.send()
            XCTFail("must throw")
        } catch {
            XCTAssertEqual((error as? URLError)?.code, .badURL, "got \(error)")
            XCTAssertFalse(String(describing: error).contains("sas.example"))
        }
        XCTAssertTrue(DripURLProtocol.requests.isEmpty)
    }

    func testTheTupleAnswerBodyIsNotBuffered() async throws {
        let pieces = Self.paddedApproval(pieces: 256)
        let total = pieces.reduce(0) { $0 + $1.count }
        DripURLProtocol.reset(status: 202, pieces: pieces)
        let client = SessionTupleClient(baseUrl: "https://sas.example.et",
                                        configuration: DripURLProtocol.configuration())
        let status = try await client.send()
        XCTAssertEqual(status, 202, "only the status is needed")
        XCTAssertLessThan(DripURLProtocol.delivered, total / 2,
                          "read \(DripURLProtocol.delivered) bytes of a \(total) byte answer")
    }

    func testTheTupleStatusStillComesBackForAnEmptyAnswer() async throws {
        DripURLProtocol.reset(status: 204, pieces: [])
        let client = SessionTupleClient(baseUrl: "https://sas.example.et/",
                                        configuration: DripURLProtocol.configuration())
        let status = try await client.send(msisdn: "+251911111111")
        XCTAssertEqual(status, 204)
        XCTAssertEqual(DripURLProtocol.requests.first?.url?.path, "/session-tuple")
    }
}
