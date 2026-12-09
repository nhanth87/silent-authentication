/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * Tests: the request/response exchange behind the cellular-pinned client
 * (against a scripted connection — Network.framework is not available on the
 * Linux CI), the request head, and which SIM's radio is declared.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest
@testable import UESDK

/// A connection that does what the test scripted and counts what was asked of it.
private final class FakeConnection: WireConnection {

    private let lock = NSLock()
    private var queue: DispatchQueue?
    private var startCount = 0
    private var cancelCount = 0
    private var receiveCount = 0
    private var sentData: [Data] = []
    private var pieces: [Data]

    /// Delivered right after `start`; nil keeps the connection silent.
    private let onStart: WireEvent?
    /// After the last piece: close (true) or stay open and silent (false).
    private let closes: Bool
    /// Handed to the same piece again and again, with a pause - a dripping body.
    private let drip: Data?
    private let sendError: Error?

    init(onStart: WireEvent?, pieces: [Data] = [], closes: Bool = true, drip: Data? = nil,
         sendError: Error? = nil) {
        self.onStart = onStart
        self.pieces = pieces
        self.closes = closes
        self.drip = drip
        self.sendError = sendError
    }

    var starts: Int { locked { startCount } }
    var cancels: Int { locked { cancelCount } }
    var receives: Int { locked { receiveCount } }
    var sent: [Data] { locked { sentData } }

    private func locked<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    func start(queue: DispatchQueue, onEvent: @escaping (WireEvent) -> Void) {
        locked {
            startCount += 1
            self.queue = queue
        }
        if let event = onStart {
            queue.async { onEvent(event) }
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        let queue = locked { () -> DispatchQueue? in
            sentData.append(data)
            return self.queue
        }
        queue?.async { completion(self.sendError) }
    }

    func receive(maximumLength: Int, completion: @escaping (Data?, Bool, Error?) -> Void) {
        let (queue, piece) = locked { () -> (DispatchQueue?, Data?) in
            receiveCount += 1
            return (self.queue, pieces.isEmpty ? nil : pieces.removeFirst())
        }
        if let piece = piece {
            queue?.async { completion(piece, false, nil) }
        } else if let drip = drip {
            queue?.asyncAfter(deadline: .now() + 0.01) { completion(drip, false, nil) }
        } else if closes {
            queue?.async { completion(nil, true, nil) }
        }
    }

    func cancel() {
        locked { cancelCount += 1 }
    }
}

final class WireAndRadioTests: XCTestCase {

    private struct Boom: Error, Equatable {}

    private static let request = Data("GET / HTTP/1.1\r\nHost: sas.example.et\r\n\r\n".utf8)

    private func exchange(_ connection: FakeConnection, cellularOnly: Bool = true,
                          timeout: TimeInterval = 5) -> HTTPExchange {
        HTTPExchange(connection: connection, request: Self.request, cellularOnly: cellularOnly,
                     timeout: timeout)
    }

    private func failure(_ exchange: HTTPExchange,
                         file: StaticString = #filePath, line: UInt = #line) async -> Error? {
        do {
            _ = try await exchange.run()
            XCTFail("must fail", file: file, line: line)
            return nil
        } catch {
            return error
        }
    }

    // MARK: - exchange: outcomes and release

    func testAnAnswerIsParsedAndTheConnectionReleased() async throws {
        let connection = FakeConnection(onStart: .ready, pieces: [
            Data("HTTP/1.1 302 Found\r\nLoca".utf8),
            Data("tion: https://bank.example/cb?code=1\r\n\r\n".utf8)])
        let head = try await exchange(connection).run()
        XCTAssertEqual(head.status, 302)
        XCTAssertEqual(head.location, "https://bank.example/cb?code=1")
        XCTAssertEqual(connection.sent, [Self.request])
        XCTAssertEqual(connection.starts, 1)
        XCTAssertEqual(connection.cancels, 1, "a finished exchange must not leave a connection behind")
    }

    func testNoPathOnACellularOnlyRequestIsCellularUnavailable() async {
        let pinned = FakeConnection(onStart: .waiting(Boom(), tls: false))
        let error = await failure(exchange(pinned))
        XCTAssertEqual(error as? TransportError, .cellularUnavailable)
        XCTAssertEqual(pinned.cancels, 1, "waiting is the answer: the connection is released, not left to wait")
        XCTAssertTrue(pinned.sent.isEmpty)

        let unpinned = FakeConnection(onStart: .waiting(Boom(), tls: false))
        let other = await failure(exchange(unpinned, cellularOnly: false))
        XCTAssertTrue(other is Boom, "without pinning the path error is reported as itself")
        XCTAssertEqual(unpinned.cancels, 1)
    }

    func testATlsErrorIsNotAMissingBearer() async {
        let connection = FakeConnection(onStart: .waiting(Boom(), tls: true))
        let error = await failure(exchange(connection))
        XCTAssertTrue(error is Boom, "a certificate problem must not read as 'turn mobile data on'")
        XCTAssertEqual(connection.cancels, 1)
    }

    func testAFailedConnectionAndAFailedSendReleaseTheConnection() async {
        let failed = FakeConnection(onStart: .failed(Boom()))
        let first = await failure(exchange(failed))
        XCTAssertTrue(first is Boom)
        XCTAssertEqual(failed.cancels, 1)

        let unsent = FakeConnection(onStart: .ready, sendError: Boom())
        let second = await failure(exchange(unsent))
        XCTAssertTrue(second is Boom)
        XCTAssertEqual(unsent.cancels, 1)
        XCTAssertEqual(unsent.receives, 0)
    }

    func testASilentServerEndsAtTheTimeoutAndTheConnectionIsReleased() async {
        let connection = FakeConnection(onStart: nil)
        let started = Date()
        let error = await failure(exchange(connection, timeout: 0.2))
        XCTAssertEqual(error as? TransportError, .timedOut)
        XCTAssertLessThan(Date().timeIntervalSince(started), 2)
        XCTAssertEqual(connection.cancels, 1)
    }

    func testABodyThatDripsCannotOutliveTheTimeout() async {
        // One byte every 10 ms of a body announced as 60 000 bytes: each read
        // succeeds, so only a limit on the whole exchange ends it.
        let connection = FakeConnection(
            onStart: .ready,
            pieces: [Data("HTTP/1.1 400 Bad Request\r\nContent-Length: 60000\r\n\r\n".utf8)],
            drip: Data("x".utf8))
        let started = Date()
        let error = await failure(exchange(connection, timeout: 0.3))
        XCTAssertEqual(error as? TransportError, .timedOut)
        XCTAssertLessThan(Date().timeIntervalSince(started), 2)
        XCTAssertEqual(connection.cancels, 1)
    }

    func testAnAnswerPastTheLimitStopsBeingRead() async {
        let piece = Data(repeating: UInt8(ascii: "a"), count: 32 * 1024)
        let connection = FakeConnection(onStart: .ready, pieces: Array(repeating: piece, count: 100))
        let error = await failure(exchange(connection))
        XCTAssertEqual(error as? TransportError, .malformedResponse, "64 KiB without the end of a head")
        XCTAssertLessThanOrEqual(connection.receives, 2, "read \(connection.receives) pieces of 32 KiB")
        XCTAssertEqual(connection.cancels, 1)
    }

    // MARK: - exchange: cancellation

    func testCancellingTheTaskReleasesTheConnection() {
        let connection = FakeConnection(onStart: nil)
        let exchange = self.exchange(connection, timeout: 30)
        let done = expectation(description: "the cancelled exchange returns")
        let task = Task { () -> Error? in
            defer { done.fulfill() }
            do {
                _ = try await exchange.run()
                return nil
            } catch {
                return error
            }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) { task.cancel() }
        wait(for: [done], timeout: 3)
        XCTAssertEqual(connection.cancels, 1,
                       "a cancelled call must not keep the radio for the rest of the timeout")
    }

    func testACallCancelledBeforeItStartsNeverOpensAConnection() async {
        let connection = FakeConnection(onStart: nil)
        let exchange = self.exchange(connection, timeout: 0.5)
        let task = Task { () -> Error? in
            withUnsafeCurrentTask { $0?.cancel() }
            do {
                _ = try await exchange.run()
                return nil
            } catch {
                return error
            }
        }
        let error = await task.value
        XCTAssertTrue(error is CancellationError, "got \(String(describing: error))")
        XCTAssertEqual(connection.starts, 0, "nothing may leave the device for a call already given up")
    }

    // MARK: - request head

    func testAHostThatWouldBreakTheHeadIsRefused() {
        var built = 0
        for raw in ["https://sas.example.et%0D%0AX-Injected:%201/a", "https://sas%20x.example.et/a",
                    "https://sas.example.et%00/a", "https://sas.example.et%09x/a"] {
            guard let url = URL(string: raw) else { continue }
            built += 1
            do {
                let text = String(decoding: try HTTPWire.request(url), as: UTF8.self)
                XCTFail("a request head was built for \(raw): \(text.debugDescription)")
            } catch {
                XCTAssertEqual(error as? TransportError, .unsupportedURL)
            }
        }
        XCTAssertGreaterThan(built, 0, "no candidate became a URL on this platform: the test proved nothing")
    }

    func testHeaderNamesAndValuesAreChecked() {
        let url = URL(string: "https://sas.example.et/c")!
        for header in [("X Api Key", "k"), ("", "v"), ("X-Api-Key\t", "k"), ("X-Api-Key", "a\u{0}b"),
                       ("X-Api-Key", "a\u{7f}b"), ("X-Api-Key", "a\u{1b}[2Jb")] {
            XCTAssertThrowsError(try HTTPWire.request("POST", url, headers: [header], body: nil),
                                 "\(header.0.debugDescription): \(header.1.debugDescription)") {
                XCTAssertEqual($0 as? TransportError, .unsupportedURL)
            }
        }
        XCTAssertNoThrow(try HTTPWire.request("POST", url, headers: [("X-Api-Key", "k_1.a-b~/+=: ok")],
                                              body: nil))
    }

    // MARK: - which SIM's radio is declared

    private static let wcdma = "CTRadioAccessTechnologyWCDMA"
    private static let lte = "CTRadioAccessTechnologyLTE"
    private static let nr = "CTRadioAccessTechnologyNR"

    func testTheDataSimDecidesTheDeclaredRadio() {
        let services = ["0000000100000001": Self.wcdma, "0000000100000002": Self.lte]
        XCTAssertEqual(AccessTech.dataRadio(services: services, dataService: "0000000100000001"), .gs2g3g,
                       "data rides the 3G SIM; the other SIM's LTE is not this bearer")
        XCTAssertEqual(AccessTech.dataRadio(services: services, dataService: "0000000100000002"), .lte)
    }

    func testTwoSimsWithoutAKnownDataSimStayConservative() {
        let services = ["0000000100000001": Self.wcdma, "0000000100000002": Self.nr]
        XCTAssertEqual(AccessTech.dataRadio(services: services, dataService: nil), .gs2g3g)
        XCTAssertEqual(AccessTech.dataRadio(services: services, dataService: "0000000100000009"), .gs2g3g,
                       "the data service is not registered: its radio was not read")
    }

    func testOneSimNeedsNoDataServiceAndNoSimIsConservative() {
        XCTAssertEqual(AccessTech.dataRadio(services: ["0000000100000001": Self.nr], dataService: nil), .nr)
        XCTAssertEqual(AccessTech.dataRadio(services: ["0000000100000001": Self.lte],
                                            dataService: "0000000100000001"), .lte)
        XCTAssertEqual(AccessTech.dataRadio(services: [:], dataService: nil), .gs2g3g)
        XCTAssertEqual(AccessTech.dataRadio(services: ["0000000100000001": "something new"],
                                            dataService: "0000000100000001"), .gs2g3g,
                       "an unread radio is never declared as LTE or NR")
    }

    // MARK: - what a path proves

    private func bearer(cellular: Bool = false, wifi: Bool = false, wired: Bool = false,
                        other: Bool = false, satisfied: Bool = true) -> AccessTech {
        CellularBearer.bearer(satisfied: satisfied, cellular: cellular, wifi: wifi, wired: wired,
                              other: other, radio: { .lte })
    }

    func testAVpnOverCellularIsNotTheOperatorBearer() {
        XCTAssertEqual(bearer(cellular: true, other: true), .unknown,
                       "the socket leaves through the tunnel: the operator did not assign that address")
    }

    func testAPathThatMayAlsoUseWifiIsNotDeclaredCellular() {
        XCTAssertEqual(bearer(cellular: true, wifi: true), .wifi,
                       "eligible for cellular is not the same as leaving on cellular")
        XCTAssertEqual(bearer(cellular: true, wired: true), .fixed)
    }

    func testPlainPathsKeepTheirNames() {
        XCTAssertEqual(bearer(cellular: true), .lte)
        XCTAssertEqual(bearer(wifi: true), .wifi)
        XCTAssertEqual(bearer(wifi: true, other: true), .wifi, "a VPN over Wi-Fi is still named Wi-Fi")
        XCTAssertEqual(bearer(wired: true), .fixed)
        XCTAssertEqual(bearer(other: true), .unknown)
        XCTAssertEqual(bearer(), .unknown)
        XCTAssertEqual(bearer(cellular: true, satisfied: false), .unknown)
    }
}
