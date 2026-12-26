import Foundation

// The update of Sigstore's trust root, by The Update Framework (TUF). It starts
// from the root metadata that ships with this library and believes nothing that
// the host says by itself: each file is signed by the keys that an earlier one
// names, the versions only go up, and an expired file is refused. What was
// verified is kept in memory and nowhere else.

/// Why an update did not come to its end. The words are for tests: a caller only
/// learns that the root could not be updated.
struct SealedUpdateFailure: Error, Equatable {
    let rule: String

    init(_ rule: String) {
        self.rule = rule
    }

    static let form = SealedUpdateFailure("a file is not in its form")
}

/// One file of the metadata: its signed part and who signed it.
private struct SealedMetadata {
    let signed: SealedValue
    let version: Int64
    private let expires: Int64
    private let covered: [UInt8]
    private let signatures: [(name: SealedText, signature: [UInt8])]

    /// The keys that may sign one kind of file, and how many of them must.
    struct Role {
        let keys: [SealedText: SealedCurveKey]
        let names: [SealedText]
        let threshold: Int64
    }

    private static let maxValues = 100_000
    static let maxEntries = 64

    init(_ raw: [UInt8], _ kind: String) throws {
        guard SealedJSON.isUTF8(raw), let document = SealedJSON.read(raw, maxValues: Self.maxValues),
              !document.repeatsAName, let signed = document.value["signed"], signed.isObject,
              signed["_type"]?.string?.isSame(as: kind) == true,
              signed["spec_version"]?.string?.bytes.starts(with: "1.".utf8) == true,
              let version = signed["version"]?.spelledInteger, version > 0,
              let expires = signed["expires"]?.string.flatMap({ SealedDate.seconds($0) }),
              let listed = document.value["signatures"]?.list, listed.count <= Self.maxEntries else {
            throw SealedUpdateFailure.form
        }
        var covered: [UInt8] = []
        guard signed.canonical(to: &covered) else { throw SealedUpdateFailure.form }
        // A key that has not signed yet stands with an empty signature, which counts for nothing.
        signatures = try listed.map { entry in
            guard let name = entry["keyid"]?.string, let digits = entry["sig"]?.string,
                  let signature = SealedBytes.unhex(digits.bytes) else { throw SealedUpdateFailure.form }
            return (name, signature)
        }
        guard Set(signatures.map(\.name)).count == signatures.count else {
            throw SealedUpdateFailure("a file is signed twice under one name")
        }
        self.signed = signed
        self.version = version
        self.expires = expires
        self.covered = covered
    }

    /// Enough of the role's keys signed this file. One key under two names counts once.
    func verify(_ role: Role?) throws {
        guard let role else { throw SealedUpdateFailure.form }
        var signers: [SealedCurveKey] = []
        for (name, signature) in signatures where role.names.contains(name) {
            guard let key = role.keys[name], !signers.contains(key),
                  try key.signed(covered, signature[...], .sha256) else { continue }
            signers.append(key)
        }
        guard Int64(signers.count) >= role.threshold else {
            throw SealedUpdateFailure("too few of the keys that may sign a file signed it")
        }
    }

    func requireCurrent(_ now: Int64) throws {
        guard now < expires else { throw SealedUpdateFailure("a file has expired") }
    }
}

/// Which keys may sign which file.
private struct SealedRootMetadata {
    let file: SealedMetadata
    let roles: [String: SealedMetadata.Role]

    init(_ raw: [UInt8]) throws {
        file = try SealedMetadata(raw, "root")
        let signed = file.signed
        // Files are asked for by their versions and hashes, which this says.
        guard signed["consistent_snapshot"]?.bool == true, let listed = signed["keys"], listed.isObject,
              listed.names.count <= SealedMetadata.maxEntries else { throw SealedUpdateFailure.form }
        var keys: [SealedText: SealedCurveKey] = [:]
        // A key of a kind that is not used here signs nothing.
        for (name, value) in listed.entries { keys[name] = Self.key(value) }
        roles = try ["root", "timestamp", "snapshot", "targets"].reduce(into: [:]) { roles, name in
            let role = signed["roles"]?[name]
            guard let names = role?["keyids"]?.list?.map(\.string), names.count <= SealedMetadata.maxEntries,
                  let threshold = role?["threshold"]?.spelledInteger, threshold > 0,
                  Set(names).count == names.count else { throw SealedUpdateFailure.form }
            roles[name] = SealedMetadata.Role(keys: keys, names: names.compactMap { $0 }, threshold: threshold)
        }
    }

    private static func key(_ value: SealedValue) -> SealedCurveKey? {
        guard value["scheme"]?.string?.isSame(as: "ecdsa-sha2-nistp256") == true,
              let text = value["keyval"]?["public"]?.string,
              let info = SealedPEM.content(text.bytes, "PUBLIC KEY"),
              let key = try? SealedCurveKey(try SealedDER.only(info[...], SealedDER.Tag.sequence)),
              key.curve == .p256 else { return nil }
        return key
    }
}

/// One update. It begins with what ships with this library and keeps nothing afterwards.
struct SealedRootUpdate: Sendable {
    /// Version 16 of the root metadata and the trust root of that time.
    struct Shipped: Sendable {
        var metadata = SealedTrustRootData.metadata
        var trustRoot = SealedTrustRootData.trustedRoot
    }

    static let host = "tuf-repo-cdn.sigstore.dev"
    static let maxRoot = 512_000
    static let maxTimestamp = 16_384
    static let maxSnapshot = 2_000_000
    static let maxTargets = 5_000_000
    /// How many versions of the root metadata one update goes up at most.
    static let maxVersions = 256
    /// After so many seconds an update asks for nothing more.
    static let seconds: TimeInterval = 60

    private let sources: TrustSources
    /// One reading of the clock for all files.
    private let now: Int64
    private let deadline: TimeInterval

    init(_ sources: TrustSources) {
        self.sources = sources
        now = sources.clock()
        deadline = sources.elapsed() + Self.seconds
    }

    /// The trust root that Sigstore names now, once every file on the way to it was verified.
    func newest() async throws -> SealedTrustRoot {
        let root = try await newestRoot()
        try root.file.requireCurrent(now)

        let timestamp = try SealedMetadata(try await get("timestamp.json", Self.maxTimestamp), "timestamp")
        try timestamp.verify(root.roles["timestamp"])
        try timestamp.requireCurrent(now)

        let snapshot = try await named(timestamp.signed["meta"], "snapshot", Self.maxSnapshot, root)
        let targets = try await named(snapshot.signed["meta"], "targets", Self.maxTargets, root)
        return try await target(targets.signed["targets"]?["trusted_root.json"])
    }

    /// Goes up one version at a time until the host has no further one.
    private func newestRoot() async throws -> SealedRootMetadata {
        // The metadata that ships with this library may have expired by now. Its own keys signed it.
        var current = try SealedRootMetadata(sources.shipped.metadata)
        try current.file.verify(current.roles["root"])
        for _ in 0..<Self.maxVersions {
            let next = current.file.version + 1
            guard let raw = try await getIfThere("\(next).root.json", Self.maxRoot) else { return current }
            let newer = try SealedRootMetadata(raw)
            // Signed by the keys that were trusted before, and by its own.
            try newer.file.verify(current.roles["root"])
            try newer.file.verify(newer.roles["root"])
            guard newer.file.version == next else { throw SealedUpdateFailure("a root is not the next version") }
            current = newer
        }
        throw SealedUpdateFailure("too many versions of the root")
    }

    /// The file that the one before it names: with that version, and with that length and hash where they are given.
    private func named(
        _ files: SealedValue?, _ kind: String, _ limit: Int, _ root: SealedRootMetadata
    ) async throws -> SealedMetadata {
        guard let named = files?["\(kind).json"], let version = named["version"]?.spelledInteger, version > 0 else {
            throw SealedUpdateFailure.form
        }
        let raw = try await get("\(version).\(kind).json", limit)
        if let length = named["length"] { try Self.verifyLength(raw, length) }
        if let hashes = named["hashes"] { try Self.verifyHash(raw, hashes["sha256"]) }
        let file = try SealedMetadata(raw, kind)
        try file.verify(root.roles[kind])
        guard file.version == version else {
            throw SealedUpdateFailure("a file has another version than the one named")
        }
        try file.requireCurrent(now)
        return file
    }

    private func target(_ named: SealedValue?) async throws -> SealedTrustRoot {
        guard let hash = named?["hashes"]?["sha256"], let digits = hash.string,
              let name = try? SealedForm.hex(digits.bytes, "sha256", digits: 64) else { throw SealedUpdateFailure.form }
        // It is the one that ships with this library until there is a newer one.
        let shipped = sources.shipped.trustRoot
        let isShipped = SealedBytes.hex(try SealedCrypto.sha256(shipped)) == name
        let raw = isShipped ? shipped : try await get("targets/\(name).trusted_root.json", SealedTrustRoot.maxBytes)
        try Self.verifyLength(raw, named?["length"])
        try Self.verifyHash(raw, hash)
        return try SealedTrustRoot(parsing: raw)
    }

    private static func verifyLength(_ raw: [UInt8], _ named: SealedValue?) throws {
        guard named?.spelledInteger == Int64(raw.count) else {
            throw SealedUpdateFailure("a file has another length than the one named")
        }
    }

    private static func verifyHash(_ raw: [UInt8], _ named: SealedValue?) throws {
        guard named?.string?.isSame(as: SealedBytes.hex(try SealedCrypto.sha256(raw))) == true else {
            throw SealedUpdateFailure("a file has another hash than the one named")
        }
    }

    // MARK: - The host

    private func get(_ name: String, _ limit: Int) async throws -> [UInt8] {
        guard let raw = try await getIfThere(name, limit) else {
            throw SealedUpdateFailure("the host does not have a file that is named")
        }
        return raw
    }

    /// The file, or nil where the host says that it does not have it. Any other
    /// answer is asked for once more, and then it is a failure.
    private func getIfThere(_ name: String, _ limit: Int) async throws -> [UInt8]? {
        for _ in 0..<2 {
            guard sources.elapsed() < deadline else { break }
            switch await sources.fetch("https://\(Self.host)/\(name)", limit) {
            case .body(let raw): return raw
            case .notThere: return nil
            case .nothing: continue
            }
        }
        throw SealedUpdateFailure("the host did not give a file")
    }
}
