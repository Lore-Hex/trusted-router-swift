import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// One request about an encrypted batch. It goes past the retries, the regions
// and the alias hosts of the client's other calls, and without telemetry.
// Whether the same bytes go again is decided by the call that sends them, which
// has to know every time that they went. The system sends a create once. A read
// it repeats by itself when the connection breaks before an answer, and there is
// no switch for that, so every answer says how often its request was sent.

/// A request about an encrypted batch.
struct SealedRequest: Sendable, ContentNotShown {
    var method = "GET"
    /// The path under the API host's root.
    var path: String
    var headers: [String: String] = [:]
    /// A create's stored body.
    var body: [UInt8]?
    /// No credential goes with it, and nothing but the status of an answer other than 200 is read.
    var isAnonymous = false
    /// Read no further once the body is longer.
    var limit = SealedJSON.maxText
}

struct SealedHTTPAnswer: Sendable, ContentNotShown {
    let status: Int
    /// The server's hint, in seconds.
    let retryAfter: Double?
    /// The body, cut off after more than the request's `limit`.
    let body: [UInt8]
    /// How often the system sent the request until this answer came, or 1 where it did not say.
    var sendings = 1
}

/// What came back of a request.
enum SealedReceived: Sendable {
    case answer(SealedHTTPAnswer)
    /// No answer came. `failure` names the kind of failure and quotes nothing
    /// of it. With `undecoded` an answer came whose content coding did not decode.
    case nothing(failure: String, undecoded: Bool = false)
}

extension TrustedRouter {
    /// The batch routes and `/sealing-key` are at the API host's root.
    var apiHostRoot: String {
        baseUrl.hasSuffix("/v1") ? String(baseUrl.dropLast(3)) : baseUrl
    }

    #if canImport(CryptoKit)
    /// Sends one request to the gateway's own host. What fails on its way is no
    /// answer. The session is the client's own, without what a session can add
    /// to a request by itself: cookies, stored credentials and header fields
    /// that hold one. So the batch belongs to the client's API key and to nothing else.
    func sendSealed(_ request: SealedRequest) async throws -> SealedReceived {
        guard let url = URL(string: apiHostRoot + request.path) else {
            throw SealedBatchError.argument("the client's base URL is not a URL")
        }
        guard credentialHostAllowlist.allowsCredentials(for: url) else {
            return .nothing(failure: "a URL that is not http or https, or that holds user information")
        }
        var sent = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 300)
        sent.httpMethod = request.method
        sent.httpBody = request.body.map { Data($0) }
        for (name, value) in sealedHeaders(request) {
            sent.setValue(value, forHTTPHeaderField: name)
        }
        guard request.isAnonymous else {
            return try await SealedExchange.send(
                sent, on: credentialFreeURLSession, limit: request.limit, reads: .every)
        }
        // A header field that the caller's session adds can tell who asks. So this has a session without any.
        let configuration = credentialFreeURLSession.configuration
        configuration.httpAdditionalHeaders = nil
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }
        return try await SealedExchange.send(sent, on: session, limit: request.limit, reads: .only200)
    }

    private func sealedHeaders(_ request: SealedRequest) -> [String: String] {
        guard !request.isAnonymous else {
            // Like the attestation document: nothing of the client's goes with it, its language neither.
            return SealedExchange.anonymousHeaders.merging(["user-agent": Self.userAgent]) { _, own in own }
        }
        guard let apiKey, !apiKey.isEmpty else { return buildHeaders(headers: request.headers) }
        // The batch belongs to this key, whatever the client's default headers say.
        var given = request.headers
        given["authorization"] = "Bearer \(apiKey)"
        return buildHeaders(headers: given).filter { $0.key.lowercased() != "x-api-key" }
    }
    #else
    /// No call gets here: each one asks for the platform's cryptography first.
    func sendSealed(_ request: SealedRequest) async throws -> SealedReceived {
        throw SealedCryptoUnavailableError.platform()
    }
    #endif
}

#if canImport(CryptoKit)

/// One request and its answer, read no further than its limit. Nothing here
/// makes another request: a redirect is an answer, and so is a demand for
/// credentials.
final class SealedExchange: NSObject, URLSessionDataDelegate, ContentNotShown, @unchecked Sendable {
    /// Which answers' bodies are read. Of the others only the status counts.
    enum Reads: Sendable {
        case every
        case only200
        /// Of a 200 too, only a body that came as it is, without a content coding.
        case only200AsItIs
    }

    static let anonymousHeaders = ["accept": "application/json", "accept-encoding": "identity", "accept-language": "en"]

    private let limit: Int
    private let reads: Reads
    private let lock = NSLock()
    private var continuation: CheckedContinuation<SealedReceived, Error>?
    private var outcome: Result<SealedReceived, Error>?
    private var task: URLSessionTask?
    private var response: HTTPURLResponse?
    private var body: [UInt8] = []
    private var sendings = 1

    init(limit: Int, reads: Reads) {
        self.limit = limit
        self.reads = reads
    }

    /// Ends with CancellationError as soon as the task that waits is cancelled.
    static func send(
        _ request: URLRequest, on session: URLSession, limit: Int, reads: Reads
    ) async throws -> SealedReceived {
        let exchange = SealedExchange(limit: limit, reads: reads)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                exchange.begin(continuation) {
                    let task = session.dataTask(with: request)
                    task.delegate = exchange
                    return task
                }
            }
        } onCancel: {
            exchange.settle(.failure(CancellationError()))
        }
    }

    /// Starts the request, unless the call was cancelled before.
    private func begin(_ continuation: CheckedContinuation<SealedReceived, Error>, _ make: () -> URLSessionTask) {
        lock.lock()
        if let outcome {
            lock.unlock()
            return continuation.resume(with: outcome)
        }
        self.continuation = continuation
        let made = make()
        task = made
        lock.unlock()
        made.resume()
    }

    /// The first outcome counts. The request ends with it.
    private func settle(_ outcome: Result<SealedReceived, Error>) {
        lock.lock()
        guard self.outcome == nil else { return lock.unlock() }
        self.outcome = outcome
        let (waiting, running) = (continuation, task)
        (continuation, task, body) = (nil, nil, [])
        lock.unlock()
        running?.cancel()
        waiting?.resume(with: outcome)
    }

    private func answer(_ response: HTTPURLResponse, body: [UInt8] = [], sendings: Int = 1) {
        settle(.success(.answer(SealedHTTPAnswer(
            status: response.statusCode, retryAfter: RetryPolicy.parseRetryAfter(response), body: body,
            sendings: sendings))))
    }

    // MARK: - What the session tells

    func urlSession(
        _ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        guard let http = response as? HTTPURLResponse else {
            completionHandler(.cancel)
            return settle(.success(.nothing(failure: "an answer that is not HTTP")))
        }
        guard reads == .every || http.statusCode == 200 else {
            completionHandler(.cancel)
            return answer(http)
        }
        let coding = http.value(forHTTPHeaderField: "content-encoding") ?? "identity"
        guard reads != .only200AsItIs || coding.lowercased() == "identity" else {
            completionHandler(.cancel)
            return settle(.success(.nothing(failure: "a body with a content coding")))
        }
        lock.lock()
        self.response = http
        lock.unlock()
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        guard outcome == nil else { return lock.unlock() }
        body.append(contentsOf: data)
        let (held, isOver) = (response, body.count > limit)
        let read = isOver ? body : []
        lock.unlock()
        if isOver, let held { answer(held, body: read) }
    }

    func urlSession(
        _ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics
    ) {
        let sent = metrics.transactionMetrics.filter { $0.requestStartDate != nil }.count
        lock.lock()
        sendings = max(sent, 1)
        lock.unlock()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        let (held, read, sendings) = (response, body, self.sendings)
        lock.unlock()
        if let error {
            let failure = SealedFailure.name(error) + (sendings > 1 ? ", after \(sendings) sendings" : "")
            settle(.success(.nothing(failure: failure, undecoded: SealedFailure.isUndecoded(error))))
        } else if let held {
            answer(held, body: read, sendings: sendings)
        } else {
            settle(.success(.nothing(failure: "an answer without a status")))
        }
    }

    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }

    /// The server's certificate is judged by the system. After any other demand
    /// that it knows, the system would send the request once more, with a
    /// credential or without one. So the request ends here, and only the status
    /// of its answer is known. A demand for a bearer token is not one of these:
    /// that answer comes with its body.
    func urlSession(
        _ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod != NSURLAuthenticationMethodServerTrust else {
            return completionHandler(.performDefaultHandling, nil)
        }
        completionHandler(.cancelAuthenticationChallenge, nil)
        if let refused = challenge.failureResponse as? HTTPURLResponse {
            answer(refused)
        } else {
            settle(.success(.nothing(failure: "a demand for a credential")))
        }
    }

    /// No answer about a batch is left in a cache.
    func urlSession(
        _ session: URLSession, dataTask: URLSessionDataTask, willCacheResponse proposedResponse: CachedURLResponse,
        completionHandler: @escaping (CachedURLResponse?) -> Void
    ) {
        completionHandler(nil)
    }
}

/// The kind of a failure, in words that quote nothing of it: a URL, a host or a
/// path can be in the error's own text.
enum SealedFailure {
    private static let families = [
        NSURLErrorDomain: "URLError", NSPOSIXErrorDomain: "POSIXError", "kCFErrorDomainCFNetwork": "CFNetwork error"
    ]
    private static let kinds: [URLError.Code: String] = [
        .timedOut: "it timed out",
        .cannotFindHost: "the host was not found", .dnsLookupFailed: "the host was not found",
        .cannotConnectToHost: "no connection", .networkConnectionLost: "the connection was lost",
        .notConnectedToInternet: "no network", .secureConnectionFailed: "no secure connection",
        .serverCertificateUntrusted: "the certificate is not trusted",
        .serverCertificateHasBadDate: "the certificate is not valid now",
        .serverCertificateHasUnknownRoot: "the certificate is not trusted",
        .appTransportSecurityRequiresSecureConnection: "App Transport Security refused it"
    ]

    static func name(_ error: Error) -> String {
        let given = error as NSError
        if let family = families[given.domain] {
            let kind = (error as? URLError).flatMap { kinds[$0.code] }
            return "\(family) \(given.code)" + (kind.map { ", \($0)" } ?? "")
        }
        let type = String(describing: Swift.type(of: error))
        return 1...60 ~= type.utf8.count && type.unicodeScalars.allSatisfy(CharacterSet.alphanumerics.contains)
            ? type : "Error"
    }

    /// The bytes came, and their content coding did not decode.
    static func isUndecoded(_ error: Error) -> Bool {
        let code = (error as? URLError)?.code
        return code == .cannotDecodeRawData || code == .cannotDecodeContentData
    }
}
#endif
