import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// A request as a stand-in host has it.
struct SeenRequest: Sendable {
    let method: String
    let url: String
    let path: String
    /// By their names in lower case.
    let headers: [String: String]
    let body: [UInt8]
}

/// What a stand-in host answers.
struct StandInAnswer: Sendable {
    var status: Int
    var headers: [String: String] = [:]
    var body: [UInt8] = []

    init(_ status: Int, _ body: [UInt8] = [], _ headers: [String: String] = [:]) {
        self.status = status
        self.body = body
        self.headers = headers
    }
}

/// Hosts that answer inside this process, below URLSession. Whatever a session
/// is asked for goes through the library's real requests, and nothing reaches a
/// network: a host that nobody stands in for is refused.
final class StandInHosts: URLProtocol, @unchecked Sendable {
    typealias Handler = @Sendable (SeenRequest) async throws -> StandInAnswer
    private static let lock = NSLock()
    nonisolated(unsafe) private static var handlers: [String: Handler] = [:]
    nonisolated(unsafe) private static var made = 0
    private var running: Task<Void, Never>?

    /// A host name of its own for each caller, answered by `handler`.
    static func host(_ name: String = "gateway", _ handler: @escaping Handler) -> String {
        lock.lock()
        defer { lock.unlock() }
        made += 1
        let host = "\(name)-\(made).test"
        handlers[host] = handler
        return host
    }

    static func answer(_ host: String, _ handler: @escaping Handler) {
        lock.lock()
        defer { lock.unlock() }
        handlers[host] = handler
    }

    private static func handler(_ host: String) -> Handler? {
        lock.lock()
        defer { lock.unlock() }
        return handlers[host]
    }

    static func session(_ configure: (URLSessionConfiguration) -> Void = { _ in }) -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StandInHosts.self]
        configure(configuration)
        return URLSession(configuration: configuration)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url, let handler = Self.handler(url.host ?? "") else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotFindHost))
            return
        }
        let headers = (request.allHTTPHeaderFields ?? [:]).map { ($0.key.lowercased(), $0.value) }
        let seen = SeenRequest(
            method: request.httpMethod ?? "", url: url.absoluteString, path: url.path,
            headers: Dictionary(headers) { _, last in last }, body: Self.body(of: request))
        running = Task { [self] in
            do {
                let answer = try await handler(seen)
                try Task.checkCancellation()
                let response = HTTPURLResponse(
                    url: url, statusCode: answer.status, httpVersion: "HTTP/1.1", headerFields: answer.headers)!
                client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .allowed)
                // In pieces, as a connection gives it.
                for start in stride(from: 0, to: answer.body.count, by: 65_536) {
                    client?.urlProtocol(self, didLoad: Data(answer.body[start..<min(start + 65_536, answer.body.count)]))
                }
                client?.urlProtocolDidFinishLoading(self)
            } catch {
                client?.urlProtocol(self, didFailWithError: error)
            }
        }
    }

    override func stopLoading() { running?.cancel() }

    private static func body(of request: URLRequest) -> [UInt8] {
        if let body = request.httpBody { return Array(body) }
        guard let stream = request.httpBodyStream else { return [] }
        stream.open()
        defer { stream.close() }
        var (body, buffer) = ([UInt8](), [UInt8](repeating: 0, count: 65_536))
        while true {
            let count = stream.read(&buffer, maxLength: buffer.count)
            guard count > 0 else { return body }
            body += buffer[..<count]
        }
    }
}
