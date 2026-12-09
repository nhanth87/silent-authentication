/*
 * Silent Auth UE SDK (iOS) — Restlink (Ethiopia).
 * URLSession exchanges whose answer is read up to a limit. R&D only — never
 * production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking   // URLSession lives here on Linux
#endif

/// A `URLSession` that never buffers more of an answer than the caller asked for.
///
/// `URLSession.data(for:)` hands back the whole body, however long the server
/// makes it. The unpinned exchanges of this SDK need a status and at most a
/// small JSON object, so the body is collected by a data delegate and the task
/// is cancelled at the first byte past `limit`. Such an answer is reported with
/// `overflow == true` and an empty body: the caller treats it as "no verdict"
/// and never parses a cut-off document.
///
/// Cancelling the calling task cancels the request. The session keeps its
/// delegate (this object) until `invalidate()` — every owner calls it.
final class BoundedSession: NSObject, URLSessionDataDelegate, @unchecked Sendable {

    struct Answer {
        let status: Int
        let body: Data
        /// True when the body was longer than the limit; `body` is then empty.
        let overflow: Bool
    }

    /// One exchange. Every field is read and written under `lock`.
    private final class Exchange {
        var continuation: CheckedContinuation<Answer, Error>?
        /// Outcome that arrived before the continuation existed.
        var early: Result<Answer, Error>?
        var settled = false
        var status = 0
        var body = Data()
        var overflow = false
    }

    private let limit: Int
    private let lock = NSLock()
    private var exchanges: [Int: Exchange] = [:]
    private var session: URLSession?

    /// - Parameter limit: most body bytes kept; 0 when only the status matters.
    init(configuration: URLSessionConfiguration, limit: Int) {
        self.limit = max(0, limit)
        super.init()
        self.session = URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
    }

    /// Cancels what is in flight and releases the session (and this object).
    func invalidate() {
        lock.lock()
        let current = session
        session = nil
        lock.unlock()
        current?.invalidateAndCancel()
    }

    func fetch(_ request: URLRequest) async throws -> Answer {
        try Task.checkCancellation()
        lock.lock()
        let current = session
        lock.unlock()
        guard let session = current else { throw URLError(.cancelled) }

        let task = session.dataTask(with: request)
        let exchange = Exchange()
        lock.lock()
        exchanges[task.taskIdentifier] = exchange
        lock.unlock()

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Answer, Error>) in
                self.lock.lock()
                if let early = exchange.early {
                    self.lock.unlock()
                    continuation.resume(with: early)
                    return
                }
                exchange.continuation = continuation
                self.lock.unlock()
                task.resume()
            }
        } onCancel: {
            task.cancel()
            self.settle(task.taskIdentifier, exchange, .failure(CancellationError()))
        }
    }

    /// Ends an exchange exactly once, whoever gets there first: the delegate,
    /// the limit, or the cancelled task.
    private func settle(_ identifier: Int, _ exchange: Exchange, _ result: Result<Answer, Error>) {
        lock.lock()
        guard !exchange.settled else {
            lock.unlock()
            return
        }
        exchange.settled = true
        exchanges[identifier] = nil
        let continuation = exchange.continuation
        exchange.continuation = nil
        if continuation == nil { exchange.early = result }
        lock.unlock()
        continuation?.resume(with: result)
    }

    private func exchange(for task: URLSessionTask) -> Exchange? {
        lock.lock()
        defer { lock.unlock() }
        return exchanges[task.taskIdentifier]
    }

    // MARK: - URLSessionDataDelegate

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        if let exchange = exchange(for: dataTask) {
            lock.lock()
            exchange.status = (response as? HTTPURLResponse)?.statusCode ?? 0
            lock.unlock()
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard let exchange = exchange(for: dataTask) else { return }
        lock.lock()
        let fits = !exchange.overflow && exchange.body.count + data.count <= limit
        if fits {
            exchange.body.append(data)
        } else {
            exchange.overflow = true
            exchange.body = Data()
        }
        let status = exchange.status
        lock.unlock()
        if !fits {
            // Past the limit: stop the transfer, do not wait for the rest.
            dataTask.cancel()
            settle(dataTask.taskIdentifier, exchange,
                   .success(Answer(status: status, body: Data(), overflow: true)))
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        guard let exchange = exchange(for: task) else { return }
        if let error = error {
            settle(task.taskIdentifier, exchange, .failure(error))
            return
        }
        lock.lock()
        let answer = Answer(status: exchange.status, body: exchange.body, overflow: exchange.overflow)
        lock.unlock()
        settle(task.taskIdentifier, exchange, .success(answer))
    }
}

// MARK: - redirects (QR and tuple clients)

extension BoundedSession {
    /// The unpinned exchanges of the QR and tuple clients never follow a
    /// redirect: `URLSession` would re-send the request - `X-Api-Key`, the
    /// number, an operator token - to wherever the `Location` points. Handing
    /// back nil ends the task with the 3xx answer itself, which the clients
    /// report as an error, never as a verdict or a status. (Apple: returning nil
    /// from this delegate method makes the redirect response the task's
    /// response.) The pinned path writes HTTP/1.1 itself and follows nothing.
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
