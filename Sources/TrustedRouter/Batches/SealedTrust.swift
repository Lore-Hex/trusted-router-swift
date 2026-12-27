import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// The production check of the sealing key: it fetches the evidence of steps 2
// and 4 for itself, over connections of its own, and keeps the Sigstore root
// and the history of custody lists for as long as the process lives.

/// What a trust host gave for one file.
enum TrustAnswer: Sendable {
    /// The whole body of a 200 answer.
    case body([UInt8])
    /// The host says that it does not have the file, or does not give it: 404 or 403.
    case notThere
    /// Whatever else went wrong, with nothing of the answer.
    case nothing

    var body: [UInt8]? {
        if case .body(let bytes) = self { return bytes }
        return nil
    }
}

/// `GET url`, for a body of at most `limit` bytes.
typealias TrustFetch = @Sendable (_ url: String, _ limit: Int) async -> TrustAnswer

/// A trust fetch takes nothing from the client, and no proxy from the machine's
/// settings. No redirect is followed, no credential and no cookie is sent, and
/// nothing is left in a cache. It has 10 seconds in all, from the name lookup to
/// the end of the body, on a connection of its own. A process that was held up
/// can see the end of the body before its timer, so the time is looked at there too.
struct TrustFetcher: Sendable {
    var seconds: TimeInterval = 10
    var elapsed: @Sendable () -> TimeInterval = SealedMachine.passed

    #if canImport(CryptoKit)
    /// Only tests put something else in the way of a request.
    var configure: @Sendable (URLSessionConfiguration) -> Void = { _ in }

    private func configuration() -> URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.connectionProxyDictionary = [:]
        configuration.urlCache = nil
        configuration.urlCredentialStorage = nil
        configuration.httpCookieStorage = nil
        configuration.httpCookieAcceptPolicy = .never
        configuration.httpShouldSetCookies = false
        configuration.timeoutIntervalForRequest = seconds
        configuration.timeoutIntervalForResource = seconds
        configure(configuration)
        return configuration
    }

    @Sendable func get(_ address: String, _ limit: Int) async -> TrustAnswer {
        guard let url = URL(string: address) else { return .nothing }
        let begun = elapsed()
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: seconds)
        request.httpShouldHandleCookies = false
        request.setValue("trusted-router-swift", forHTTPHeaderField: "user-agent")
        for (name, value) in SealedExchange.anonymousHeaders { request.setValue(value, forHTTPHeaderField: name) }
        let session = URLSession(configuration: configuration())
        defer { session.invalidateAndCancel() }
        let sent = request
        let received = try? await within(seconds) {
            try await SealedExchange.send(sent, on: session, limit: limit, reads: .only200AsItIs)
        }
        guard case .answer(let answer)? = received, elapsed() - begun <= seconds else { return .nothing }
        switch answer.status {
        case 200: return answer.body.count <= limit ? .body(answer.body) : .nothing
        case 403, 404: return .notThere
        default: return .nothing
        }
    }
    #else
    /// No call gets here: each one asks for the platform's cryptography first.
    @Sendable func get(_ address: String, _ limit: Int) async -> TrustAnswer { .nothing }
    #endif
}

/// Where the check takes its evidence from. Only tests give another.
struct TrustSources: Sendable {
    var fetch: TrustFetch = TrustFetcher().get
    /// Unix seconds.
    var clock: @Sendable () -> Int64 = SealedMachine.now
    var elapsed: @Sendable () -> TimeInterval = SealedMachine.passed
    var shipped = SealedRootUpdate.Shipped()
}

/// All six steps, on evidence that this checker fetches for itself: Google's key
/// set, then the custody list and its bundle from each trust host. A host that
/// fails either file supplies no pair, and no host vouches for a list: each list
/// is checked against its own bundle.
///
/// The Sigstore root is updated at the first check, and at the first check after
/// the last update is 12 hours old by the clock (or the clock has gone back). An
/// update that fails keeps the root in use, which is the one that ships with
/// this library until an update succeeds, and is tried again 10 minutes later.
final class ProductionSealingKeyChecker: SealingKeyChecker, @unchecked Sendable {
    /// The one checker of this process, so that its list history (never an older
    /// list after a newer one) holds across creates and across clients.
    static let shared = ProductionSealingKeyChecker()

    static let hosts = ["https://trust.trustedrouter.com", "https://trust.quill.lorehex.co"]
    static let listPath = "/gcp/custody-accepted.json"
    static let bundlePath = "/gcp/custody-accepted.json.bundle"
    private static let maxKeySet = 256 * 1024
    private static let rootMaxAge: Int64 = 12 * 3600
    /// A first update that fails must not leave every list refused for half a day.
    private static let rootRetry: Int64 = 10 * 60

    private let sources: TrustSources
    private let lock = NSLock()
    // All of these are read and written under the lock.
    private var custody: CustodyVerifier?
    private var lastUpdate: (at: Int64, failed: Bool)?
    private var updating: Task<Void, Never>?

    init(_ sources: TrustSources = TrustSources()) {
        self.sources = sources
    }

    private func locked<Value>(_ body: () throws -> Value) rethrows -> Value {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    func check(_ answer: [UInt8], now: Int64, suites: [SealedSuite]) async throws -> CheckedSealingKey {
        _ = try SealingKeyEnvelope(parsing: answer) // step 1, before any evidence is fetched
        let keySet = try await self.keySet()
        async let primary = pair(Self.hosts[0])
        async let mirror = pair(Self.hosts[1])
        let pairs = await [primary, mirror]
        try Task.checkCancellation()
        return try await verifier().check(answer, keySet: keySet, now: now, suites: suites, pairs: pairs)
    }

    func deciding<Made>(_ key: CheckedSealingKey, _ held: (RememberCustodyList) throws -> Made) throws -> Made {
        guard let custody = locked({ custody }) else {
            throw SealingKeyError(step: 4, "no_evidence", "this checker has not checked a list")
        }
        return try custody.deciding(key, held)
    }

    private func keySet() async throws -> SealedValue {
        let step = SealedStep(2, "attestation_keys_unavailable")
        let raw = await sources.fetch(GCPJwksURI, Self.maxKeySet).body
        try Task.checkCancellation()
        guard let raw else { throw step.refuse("the attestation key set could not be fetched") }
        let keySet = try step.object(raw, limit: Self.maxKeySet, "the attestation key set")
        guard keySet["keys"]?.list != nil else { throw step.refuse("the attestation key set has no keys list") }
        return keySet
    }

    private func pair(_ host: String) async -> CustodyPair? {
        async let list = sources.fetch(host + Self.listPath, CustodyList.maxBytes)
        async let proof = sources.fetch(host + Self.bundlePath, CustodyBundle.maxBytes)
        guard let raw = await list.body, let bundle = await proof.body else { return nil }
        return CustodyPair(raw: raw, bundle: bundle)
    }

    // MARK: - The Sigstore root

    private func verifier() async throws -> CustodyVerifier {
        if let update = dueUpdate() { try await unlessCancelled { await update.value } }
        return try locked {
            if let custody { return custody }
            let shipped = try shippedRoot()
            custody = shipped
            return shipped
        }
    }

    /// The update that is due, if any. Checks that run at the same time share
    /// one, which goes on when one of them is cancelled.
    private func dueUpdate() -> Task<Void, Never>? {
        locked {
            if let last = lastUpdate {
                let age = sources.clock().subtractingReportingOverflow(last.at)
                let limit = last.failed ? Self.rootRetry : Self.rootMaxAge
                guard age.overflow || age.partialValue < 0 || age.partialValue >= limit else { return nil }
            }
            if let updating { return updating }
            let update = Task { await self.update() }
            updating = update
            return update
        }
    }

    private func update() async {
        let updated = try? await SealedRootUpdate(sources).newest()
        locked {
            updating = nil
            lastUpdate = (sources.clock(), updated == nil)
            guard let updated else { return custody?.updateFailed() ?? () }
            if let custody { custody.use(updated) } else { custody = CustodyVerifier(updated, isShipped: false) }
        }
    }

    private func shippedRoot() throws -> CustodyVerifier {
        guard let root = try? SealedTrustRoot(parsing: sources.shipped.trustRoot) else {
            throw SealingKeyError(
                step: 4, "sigstore_root_unavailable",
                "the Sigstore root that ships with this library could not be read")
        }
        return CustodyVerifier(root, isShipped: true)
    }
}
