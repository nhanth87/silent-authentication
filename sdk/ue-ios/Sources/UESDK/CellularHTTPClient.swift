/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * CAMARA Number Verification v2: one HTTP GET pinned to the cellular interface.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import Foundation
#if canImport(Network)
import Network
#endif

/// The head of an HTTP answer — all the authorization flow needs.
public struct HTTPHead: Equatable {
    public let status: Int
    public let location: String?
    /// At most 8 KiB of the body, for an error document.
    public let body: String
    /// True when the answer carried two `Location` fields that differ: two
    /// answers in one, refused by `NumberVerification` (RFC 9110 §5.3 — a field
    /// that is not a list is sent once).
    public let ambiguousLocation: Bool

    public init(status: Int, location: String?, body: String, ambiguousLocation: Bool = false) {
        self.status = status
        self.location = location
        self.body = body
        self.ambiguousLocation = ambiguousLocation
    }
}

/// Status and sizes only: `location` holds the authorization code and `state`,
/// and `body` is server text.
extension HTTPHead: CustomStringConvertible, CustomDebugStringConvertible {

    public var description: String {
        "HTTPHead(status: \(status), location: \(location == nil ? "none" : "<redacted>"), "
            + "body: \(body.utf8.count) bytes)"
    }

    public var debugDescription: String { description }
}

/// One HTTP exchange on a chosen interface. `NumberVerification` uses `get` for
/// every authorization hop; `QrSessionClient` uses `send` for the cellular claim.
public protocol AuthorizeTransport {
    /// - Parameters:
    ///   - cellularOnly: the request must leave on the cellular interface or not at all
    ///   - timeout: for the whole exchange
    func get(_ url: URL, cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead

    /// Any method with headers and a body. The default only covers a bodiless GET,
    /// so a transport written for `get` alone keeps working.
    func send(_ method: String, _ url: URL, headers: [(String, String)], body: Data?,
              cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead
}

extension AuthorizeTransport {
    public func send(_ method: String, _ url: URL, headers: [(String, String)], body: Data?,
                     cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead {
        guard method == "GET", body == nil else { throw TransportError.unsupportedURL }
        return try await get(url, cellularOnly: cellularOnly, timeout: timeout)
    }
}

/// Transport outcomes that are not plain I/O errors.
public enum TransportError: Error, Equatable {
    /// No cellular path: mobile data off, airplane mode, no signal, or a
    /// Wi-Fi-only iPad. Fall back — never retry over Wi-Fi.
    case cellularUnavailable
    case timedOut
    case malformedResponse
    case unsupportedURL
}

enum HTTPWire {

    static let maxBody = 8 * 1024
    static let maxResponse = 64 * 1024

    /// `GET <path?query> HTTP/1.1` with `Connection: close`. No cookies, no
    /// credentials: the authorization request carries everything in its URL.
    static func request(_ url: URL) throws -> Data {
        try request("GET", url, headers: [("Accept", "application/json")], body: nil)
    }

    /// Any method. `Host`, `Connection: close` and, with a body, `Content-Length`
    /// are always set here; caller headers may not override them (a header with
    /// a CR or LF is refused — no header injection).
    static func request(_ method: String, _ url: URL, headers: [(String, String)],
                        body: Data?) throws -> Data {
        let reserved: Set<String> = ["host", "connection", "content-length", "transfer-encoding"]
        guard ["GET", "POST"].contains(method) else { throw TransportError.unsupportedURL }
        // `URLComponents.host` is percent-decoded: `sas%20x.example` comes back
        // with the space, `%00` with the NUL. It goes into the Host line, so only
        // visible ASCII may be there.
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let host = components.host, !host.isEmpty,
              host.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7F }) else {
            throw TransportError.unsupportedURL
        }
        var target = components.percentEncodedPath.isEmpty ? "/" : components.percentEncodedPath
        if let query = components.percentEncodedQuery, !query.isEmpty {
            target += "?" + query
        }
        let bracketed = host.contains(":") ? "[\(host)]" : host
        let hostHeader = components.port.map { "\(bracketed):\($0)" } ?? bracketed
        var text = "\(method) \(target) HTTP/1.1\r\n" + "Host: \(hostHeader)\r\n"
        for (name, value) in headers {
            // A name is letters, digits, "-" and "_"; a value has no control
            // character but a tab. The API key is the app's string: it must not
            // be able to end a line or hide a byte in the head.
            guard !reserved.contains(name.lowercased()), isHeaderName(name), isHeaderValue(value) else {
                throw TransportError.unsupportedURL
            }
            text += "\(name): \(value)\r\n"
        }
        if let body = body {
            text += "Content-Length: \(body.count)\r\n"
        }
        text += "Connection: close\r\n\r\n"
        var out = Data(text.utf8)
        if let body = body { out.append(body) }
        return out
    }

    private static func isHeaderName(_ name: String) -> Bool {
        !name.isEmpty && name.utf8.allSatisfy { byte in
            (byte >= UInt8(ascii: "A") && byte <= UInt8(ascii: "Z"))
                || (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "z"))
                || (byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9"))
                || byte == UInt8(ascii: "-") || byte == UInt8(ascii: "_")
        }
    }

    private static func isHeaderValue(_ value: String) -> Bool {
        value.utf8.allSatisfy { ($0 >= 0x20 && $0 != 0x7F) || $0 == 0x09 }
    }

    /// Offset just past the blank line ending the head, or nil while incomplete.
    static func headEnd(_ data: Data) -> Int? {
        guard let range = data.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        return range.upperBound
    }

    /// True once enough has arrived to answer: a redirect needs no body, and a
    /// `Content-Length` body is complete when that many bytes are in.
    static func isComplete(_ data: Data) -> Bool {
        guard let end = headEnd(data), let head = try? parse(data) else { return false }
        if (300..<400).contains(head.status) { return true }
        if let length = contentLength(data[..<end]) { return data.count - end >= length }
        if isChunked(data[..<end]) { return data[end...].range(of: Data("0\r\n\r\n".utf8)) != nil }
        return false
    }

    static func parse(_ data: Data) throws -> HTTPHead {
        guard let end = headEnd(data) else { throw TransportError.malformedResponse }
        let headText = String(decoding: data[data.startIndex..<(end - 4)], as: UTF8.self)
        var lines = headText.components(separatedBy: "\r\n")
        guard !lines.isEmpty else { throw TransportError.malformedResponse }
        let statusLine = lines.removeFirst().split(separator: " ", maxSplits: 2)
        guard statusLine.count >= 2, statusLine[0].hasPrefix("HTTP/"),
              let status = Int(statusLine[1]), (100..<600).contains(status) else {
            throw TransportError.malformedResponse
        }
        var location: String?
        var ambiguous = false
        for line in lines {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            if name == "location" {
                let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                // Two Location fields that differ are two answers in one; which
                // one a parser keeps is an accident (RFC 9110 §5.3).
                if let first = location, first != value { ambiguous = true }
                if location == nil { location = value }
            }
        }
        let raw = Data(data[end...])
        let bodyBytes = (isChunked(data[..<end]) ? dechunk(raw) : raw).prefix(maxBody)
        return HTTPHead(status: status, location: location,
                        body: String(decoding: bodyBytes, as: UTF8.self), ambiguousLocation: ambiguous)
    }

    private static func isChunked(_ head: Data) -> Bool {
        header("transfer-encoding", in: head)?.lowercased().contains("chunked") ?? false
    }

    /// Decodes `Transfer-Encoding: chunked`; stops at the last complete chunk.
    static func dechunk(_ data: Data) -> Data {
        var out = Data()
        var index = data.startIndex
        let crlf = Data("\r\n".utf8)
        while index < data.endIndex,
              let line = data[index...].range(of: crlf) {
            let sizeText = String(decoding: data[index..<line.lowerBound], as: UTF8.self)
                .split(separator: ";").first.map(String.init) ?? ""
            guard let size = Int(sizeText.trimmingCharacters(in: .whitespaces), radix: 16), size > 0 else { break }
            let start = line.upperBound
            guard data.distance(from: start, to: data.endIndex) >= size else { break }
            let stop = data.index(start, offsetBy: size)
            out.append(data[start..<stop])
            index = min(data.endIndex, data.index(stop, offsetBy: 2, limitedBy: data.endIndex) ?? data.endIndex)
        }
        return out
    }

    private static func contentLength(_ head: Data) -> Int? {
        header("content-length", in: head).flatMap { Int($0) }
    }

    private static func header(_ name: String, in head: Data) -> String? {
        let text = String(decoding: head, as: UTF8.self)
        for line in text.components(separatedBy: "\r\n") {
            let parts = line.split(separator: ":", maxSplits: 1)
            if parts.count == 2, parts[0].trimmingCharacters(in: .whitespaces).lowercased() == name {
                return parts[1].trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }
}

/// What `HTTPExchange` needs from a connection: `NWConnection` on Apple
/// platforms, a scripted fake in the tests. Callbacks arrive on the queue given
/// to `start`.
protocol WireConnection: AnyObject {
    func start(queue: DispatchQueue, onEvent: @escaping (WireEvent) -> Void)
    func send(_ data: Data, completion: @escaping (Error?) -> Void)
    func receive(maximumLength: Int, completion: @escaping (Data?, Bool, Error?) -> Void)
    /// Releases the connection and its handlers.
    func cancel()
}

enum WireEvent {
    case ready
    /// No usable path right now (`NWConnection.State.waiting`). `tls` marks a
    /// TLS error, which is not a path problem.
    case waiting(Error, tls: Bool)
    case failed(Error)
}

/// One request/response on one connection. Every callback runs on `queue`,
/// and `finish` resumes the continuation exactly once and cancels the
/// connection, so no connection or handler outlives the call - also when the
/// calling task is cancelled, which is the only way an app can stop it.
final class HTTPExchange: @unchecked Sendable {
    private let connection: WireConnection
    private let request: Data
    private let cellularOnly: Bool
    private let timeout: TimeInterval
    private let queue = DispatchQueue(label: "et.restlink.uesdk.nv-http")
    private var buffer = Data()
    private var continuation: CheckedContinuation<HTTPHead, Error>?
    private var started = false
    /// Set once, by `finish`. Non-nil means the exchange is over.
    private var outcome: Result<HTTPHead, Error>?

    init(connection: WireConnection, request: Data, cellularOnly: Bool, timeout: TimeInterval) {
        self.connection = connection
        self.request = request
        self.cellularOnly = cellularOnly
        self.timeout = timeout
    }

    func run() async throws -> HTTPHead {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<HTTPHead, Error>) in
                queue.async {
                    if let outcome = self.outcome {
                        // Cancelled before it began: no connection is opened.
                        continuation.resume(with: outcome)
                        return
                    }
                    self.continuation = continuation
                    self.started = true
                    // Strong captures on purpose: the exchange must outlive the
                    // suspension. finish() cancels the connection, which drops its
                    // handlers and breaks the cycle.
                    self.connection.start(queue: self.queue) { event in self.on(event) }
                    self.queue.asyncAfter(deadline: .now() + self.timeout) {
                        self.finish(.failure(TransportError.timedOut))
                    }
                }
            }
        } onCancel: {
            // Runs at once when the task is already cancelled, so this block is
            // then queued ahead of the one above.
            self.queue.async { self.finish(.failure(CancellationError())) }
        }
    }

    private func on(_ event: WireEvent) {
        switch event {
        case .ready:
            connection.send(request) { [weak self] error in
                if let error = error {
                    self?.finish(.failure(error))
                } else {
                    self?.receive()
                }
            }
        case .waiting(let error, let tls):
            // No usable path right now. For a cellular-only request that is the
            // answer — waiting would only spend the budget. A TLS error is not a
            // path problem and is reported as itself.
            if tls {
                finish(.failure(error))
            } else {
                finish(.failure(cellularOnly ? TransportError.cellularUnavailable : error))
            }
        case .failed(let error):
            finish(.failure(error))
        }
    }

    private func receive() {
        connection.receive(maximumLength: HTTPWire.maxResponse) { [weak self] data, isComplete, error in
            guard let self = self else { return }
            if let data = data { self.buffer.append(data) }
            if HTTPWire.isComplete(self.buffer) || isComplete || self.buffer.count >= HTTPWire.maxResponse {
                self.finish(Result { try HTTPWire.parse(self.buffer) })
            } else if let error = error {
                self.finish(.failure(error))
            } else {
                self.receive()
            }
        }
    }

    private func finish(_ result: Result<HTTPHead, Error>) {
        guard outcome == nil else { return }
        outcome = result
        if started { connection.cancel() }
        let waiting = continuation
        continuation = nil
        waiting?.resume(with: result)
    }
}

#if canImport(Network)
/// Sends one GET over `NWConnection`, pinned to the cellular interface when asked.
///
/// This is the iOS answer to "make the request leave on cellular while Wi-Fi is
/// up". `URLSession` cannot do it — `URLSessionConfiguration` has no
/// `requiredInterfaceType`. `NWParameters` does: `requiredInterfaceType =
/// .cellular` plus `prohibitedInterfaceTypes = [.wifi, .wiredEthernet]` makes the
/// connection use the cellular interface or no interface at all. Binding a BSD
/// socket to a hard-coded local address, as some write-ups suggest, does not
/// work: the cellular address is assigned by the PGW and changes.
///
/// TLS is Network.framework's default — system trust evaluation, SNI from the
/// host — with a TLS 1.2 floor. Nothing is logged.
public final class CellularHTTPClient: AuthorizeTransport {

    public init() {}

    public func get(_ url: URL, cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead {
        try await send("GET", url, headers: [("Accept", "application/json")], body: nil,
                       cellularOnly: cellularOnly, timeout: timeout)
    }

    public func send(_ method: String, _ url: URL, headers: [(String, String)], body: Data?,
                     cellularOnly: Bool, timeout: TimeInterval) async throws -> HTTPHead {
        guard let host = url.host, !host.isEmpty, let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http" else {
            throw TransportError.unsupportedURL
        }
        let tls = scheme == "https"
        guard let port = NWEndpoint.Port(rawValue: UInt16(clamping: url.port ?? (tls ? 443 : 80))) else {
            throw TransportError.unsupportedURL
        }
        // Built first: a request the SDK refuses to write creates no connection.
        let request = try HTTPWire.request(method, url, headers: headers, body: body)
        let parameters: NWParameters
        if tls {
            let options = NWProtocolTLS.Options()
            sec_protocol_options_set_min_tls_protocol_version(options.securityProtocolOptions, .TLSv12)
            parameters = NWParameters(tls: options, tcp: NWProtocolTCP.Options())
        } else {
            parameters = NWParameters.tcp
        }
        if cellularOnly {
            parameters.requiredInterfaceType = .cellular
            parameters.prohibitedInterfaceTypes = [.wifi, .wiredEthernet]
        }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: port, using: parameters)
        let exchange = HTTPExchange(connection: NetworkWireConnection(connection), request: request,
                                    cellularOnly: cellularOnly, timeout: timeout)
        return try await exchange.run()
    }
}

/// `NWConnection` behind `WireConnection`. Nothing but forwarding: the logic is
/// in `HTTPExchange`, where the tests can reach it.
final class NetworkWireConnection: WireConnection {
    private let connection: NWConnection

    init(_ connection: NWConnection) {
        self.connection = connection
    }

    func start(queue: DispatchQueue, onEvent: @escaping (WireEvent) -> Void) {
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                onEvent(.ready)
            case .waiting(let error):
                if case .tls = error {
                    onEvent(.waiting(error, tls: true))
                } else {
                    onEvent(.waiting(error, tls: false))
                }
            case .failed(let error):
                onEvent(.failed(error))
            default:
                break
            }
        }
        connection.start(queue: queue)
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        connection.send(content: data, completion: .contentProcessed { error in
            completion(error)
        })
    }

    func receive(maximumLength: Int, completion: @escaping (Data?, Bool, Error?) -> Void) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: maximumLength) { data, _, isComplete, error in
            completion(data, isComplete, error)
        }
    }

    func cancel() {
        connection.stateUpdateHandler = nil
        connection.cancel()
    }
}
#endif
