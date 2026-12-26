#if canImport(CryptoKit)
import Foundation
import Network
import Security
import XCTest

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
        /// The bytes, and then the end of the connection.
        case last([UInt8])
        /// The first bytes at once, and then one after the other, with a pause before each.
        case slowly([UInt8], [UInt8], pause: TimeInterval)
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

    /// With an identity the server speaks TLS.
    init(as identity: SecIdentity? = nil, _ respond: @escaping @Sendable (Request) -> Action) throws {
        self.respond = respond
        let parameters = identity.map { identity in
            let options = NWProtocolTLS.Options()
            sec_protocol_options_set_local_identity(options.securityProtocolOptions, sec_identity_create(identity)!)
            return NWParameters(tls: options)
        } ?? .tcp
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

    /// How many connections are open now.
    var open: Int {
        queue.sync { connections.filter { if case .ready = $0.state { return true } else { return false } }.count }
    }

    /// A certificate for the loopback address that nobody vouches for, with its key.
    static func unknownIdentity() throws -> SecIdentity {
        let signer = CurveSigner()
        let name = MadeDER.name("unit")
        let day: Int64 = 86_400
        let now = Int64(Date().timeIntervalSince1970)
        let parts = CertificateParts(
            issuer: name, notBefore: MadeDER.time(now - day), notAfter: MadeDER.time(now + 30 * day), subject: name,
            info: signer.info, extensions: [
                .init(name: CertificateParts.alternativeName, isCritical: false,
                      value: MadeDER.sequence(MadeDER.der(0x87, [127, 0, 0, 1]))),
                .init(name: CertificateParts.extendedKeyUsage, isCritical: false,
                      value: MadeDER.sequence(MadeDER.oid("1.3.6.1.5.5.7.3.1")))
            ])
        let certificate = try XCTUnwrap(SecCertificateCreateWithData(nil, Data(parts.signed(by: signer)) as CFData))
        let secret = try XCTUnwrap(SecKeyCreateWithData(
            signer.privateHalf as CFData,
            [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass: kSecAttrKeyClassPrivate]
                as CFDictionary, nil))
        // The system makes an identity without a keychain only through this function.
        typealias Make = @convention(c) (CFAllocator?, SecCertificate, SecKey) -> Unmanaged<SecIdentity>?
        let symbol = try XCTUnwrap(dlsym(UnsafeMutableRawPointer(bitPattern: -2), "SecIdentityCreate"))
        return try XCTUnwrap(unsafeBitCast(symbol, to: Make.self)(nil, certificate, secret)).takeRetainedValue()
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
            case .last(let bytes):
                return connection.send(
                    content: Data(bytes), contentContext: .finalMessage, isComplete: true,
                    completion: .contentProcessed { _ in connection.cancel() })
            case .slowly(let head, let body, let pause):
                connection.send(content: Data(head), completion: .contentProcessed { _ in })
                drip(connection, body[...], pause)
                return read(connection, index, number + 1, rest)
            case .hangUp: return connection.cancel()
            case .silence: return read(connection, index, number + 1, rest)
            }
        }
        connection.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { [weak self] data, _, isOver, error in
            // The other side has closed.
            guard let data, error == nil, !isOver else { return connection.cancel() }
            self?.read(connection, index, number, held + Array(data))
        }
    }

    private func drip(_ connection: NWConnection, _ bytes: ArraySlice<UInt8>, _ pause: TimeInterval) {
        queue.asyncAfter(deadline: .now() + pause) { [weak self] in
            guard let first = bytes.first, case .ready = connection.state else { return }
            connection.send(content: Data([first]), completion: .contentProcessed { _ in })
            self?.drip(connection, bytes.dropFirst(), pause)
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
