#if canImport(CryptoKit)
import Foundation
import Network

/// A small HTTP server on this machine's own loopback, for what only a real
/// connection shows: what a session sends, and how often.
final class LoopbackServer: @unchecked Sendable {
    struct Request: Sendable {
        let connection: Int
        /// The number of this request on its connection, from 0.
        let number: Int
        let head: String
        let body: [UInt8]

        var line: String { head.components(separatedBy: "\r\n")[0] }
        func header(_ name: String) -> String? {
            head.components(separatedBy: "\r\n").dropFirst().first {
                $0.lowercased().hasPrefix(name.lowercased() + ":")
            }.map { $0.dropFirst(name.count + 1).trimmingCharacters(in: .whitespaces) }
        }
    }

    enum Action: Sendable {
        /// The bytes of an answer. The connection stays open.
        case answer([UInt8])
        case hangUp
        case silence
    }

    private let listener: NWListener
    private let queue = DispatchQueue(label: "loopback")
    private let respond: @Sendable (Request) -> Action
    private var connections: [NWConnection] = []
    private let lock = NSLock()
    private var received: [Request] = []
    let port: UInt16

    init(_ respond: @escaping @Sendable (Request) -> Action) throws {
        self.respond = respond
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        listener = try NWListener(using: parameters)
        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
        let accepted = Handler()
        listener.newConnectionHandler = { accepted.take($0) }
        listener.start(queue: queue)
        guard ready.wait(timeout: .now() + 10) == .success, let port = listener.port?.rawValue else {
            throw URLError(.cannotConnectToHost)
        }
        self.port = port
        accepted.begin { [weak self] in self?.accept($0) }
    }

    private final class Handler: @unchecked Sendable {
        private let lock = NSLock()
        private var take: ((NWConnection) -> Void)?
        private var early: [NWConnection] = []

        func take(_ connection: NWConnection) {
            lock.lock()
            let handler = take
            if handler == nil { early.append(connection) }
            lock.unlock()
            handler?(connection)
        }

        func begin(_ handler: @escaping (NWConnection) -> Void) {
            lock.lock()
            take = handler
            let waiting = early
            early = []
            lock.unlock()
            waiting.forEach(handler)
        }
    }

    var requests: [Request] {
        lock.lock()
        defer { lock.unlock() }
        return received
    }

    func stop() {
        queue.sync {
            listener.cancel()
            connections.forEach { $0.cancel() }
        }
    }

    static func answer(_ status: String, _ headers: [String] = [], _ body: [UInt8] = []) -> Action {
        let head = ["HTTP/1.1 \(status)", "Content-Length: \(body.count)"] + headers
        return .answer(Array((head.joined(separator: "\r\n") + "\r\n\r\n").utf8) + body)
    }

    private func accept(_ connection: NWConnection) {
        connections.append(connection)
        connection.start(queue: queue)
        read(connection, connections.count - 1, 0, [])
    }

    private func read(_ connection: NWConnection, _ index: Int, _ number: Int, _ held: [UInt8]) {
        if let (request, rest) = Self.request(held, index, number) {
            lock.lock()
            received.append(request)
            lock.unlock()
            switch respond(request) {
            case .answer(let bytes):
                connection.send(content: Data(bytes), completion: .contentProcessed { _ in })
                return read(connection, index, number + 1, rest)
            case .hangUp: return connection.cancel()
            case .silence: return
            }
        }
        connection.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { [weak self] data, _, isOver, error in
            guard let data, error == nil else { return }
            self?.read(connection, index, number, held + Array(data))
            _ = isOver
        }
    }

    private static func request(_ held: [UInt8], _ connection: Int, _ number: Int) -> (Request, [UInt8])? {
        let blank = Array("\r\n\r\n".utf8)
        guard let end = held.indices.first(where: { held[$0...].starts(with: blank) }) else { return nil }
        let head = String(decoding: held[..<end], as: UTF8.self)
        let probe = Request(connection: connection, number: number, head: head, body: [])
        let length = Int(probe.header("content-length") ?? "0") ?? 0
        let body = held[(end + 4)...]
        guard body.count >= length else { return nil }
        return (Request(connection: connection, number: number, head: head, body: Array(body.prefix(length))),
                Array(body.dropFirst(length)))
    }
}
#endif
