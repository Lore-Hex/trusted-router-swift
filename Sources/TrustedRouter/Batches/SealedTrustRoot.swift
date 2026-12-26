import Foundation

// Sigstore's trust root: which authorities may sign certificates, which logs
// may sign entries and timestamps, and from when to when. It is read from the
// file that Sigstore publishes (trusted_root.json), of which SealedTrustRootData
// holds the copy that ships with this library, and SealedRootUpdate gets newer ones.

struct SealedTrustRoot: Sendable {
    struct Period: Sendable {
        let start: Int64
        let end: Int64

        func contains(_ time: Int64) -> Bool {
            start <= time && time <= end
        }
    }

    /// The certificates of one authority. The last one is its trust anchor, a
    /// root or an intermediate: the file says that it is trusted.
    struct Authority: Sendable {
        let chain: [SealedCertificate]
        let period: Period
    }

    struct Log: Sendable {
        /// The hash of the log's public key.
        let id: [UInt8]
        let key: SealedCurveKey
        let period: Period
    }

    let authorities: [Authority]
    let logs: [Log]
    let certificateLogs: [Log]

    static let maxBytes = 512 * 1024
    /// The names that the definition of this file gives it: today's, the one
    /// before, and the oldest, which the published file still has. The newest
    /// adds names of operators and another spelling of a log's id, and nothing
    /// here needs them.
    private static let media = [
        "application/vnd.dev.sigstore.trustedroot.v0.2+json", "application/vnd.dev.sigstore.trustedroot.v0.1+json",
        "application/vnd.dev.sigstore.trustedroot+json;version=0.1"
    ]
    /// No list of the file has more entries than this.
    private static let maxEntries = 64

    /// The file names every log and authority there was, some of them with keys
    /// that no custody list uses. One that is not in the form that is used here
    /// is passed over. At least one of each kind has to be there.
    init(parsing raw: [UInt8]) throws {
        guard raw.count <= Self.maxBytes, SealedJSON.isUTF8(raw), let document = SealedJSON.read(raw),
              !document.repeatsAName, let media = document.value["mediaType"]?.string,
              Self.media.contains(where: media.isSame) else {
            throw SealedProofFailure.trustRoot
        }
        authorities = try Self.entries(document.value["certificateAuthorities"], Self.authority)
        logs = try Self.entries(document.value["tlogs"], Self.log)
        certificateLogs = try Self.entries(document.value["ctlogs"], Self.log)
    }

    private static func entries<Entry>(_ value: SealedValue?, _ read: (SealedValue) throws -> Entry) throws -> [Entry] {
        guard let listed = value?.list, listed.count <= maxEntries else { throw SealedProofFailure.trustRoot }
        let usable = listed.compactMap { try? read($0) }
        guard !usable.isEmpty else { throw SealedProofFailure.trustRoot }
        return usable
    }

    private static func bytes(_ value: SealedValue?) throws -> [UInt8] {
        guard let text = value?.string, let bytes = SealedBytes.unbase64(text.bytes) else {
            throw SealedProofFailure.trustRoot
        }
        return bytes
    }

    private static func period(_ value: SealedValue?) throws -> Period {
        guard let start = value?["start"]?.string.flatMap({ SealedDate.seconds($0) }) else {
            throw SealedProofFailure.trustRoot
        }
        guard let given = value?["end"], !given.isNull else { return Period(start: start, end: SealedDate.last) }
        guard let end = given.string.flatMap({ SealedDate.seconds($0) }) else { throw SealedProofFailure.trustRoot }
        return Period(start: start, end: end)
    }

    private static func authority(_ value: SealedValue) throws -> Authority {
        guard let listed = value["certChain"]?["certificates"]?.list, (1...8).contains(listed.count) else {
            throw SealedProofFailure.trustRoot
        }
        return Authority(
            chain: try listed.map { try SealedCertificate(parsing: try bytes($0["rawBytes"])) },
            period: try period(value["validFor"]))
    }

    private static func log(_ value: SealedValue) throws -> Log {
        let given = value["publicKey"]
        guard value["hashAlgorithm"]?.string?.isSame(as: "SHA2_256") == true,
              given?["keyDetails"]?.string?.isSame(as: "PKIX_ECDSA_P256_SHA_256") == true else {
            throw SealedProofFailure.trustRoot
        }
        let info = try bytes(given?["rawBytes"])
        let key = try SealedCurveKey(try SealedDER.only(info[...], SealedDER.Tag.sequence))
        let id = try SealedCrypto.sha256(info)
        guard key.curve == .p256 else { throw SealedProofFailure.trustRoot }
        // The definition is about to drop the id, which is this key's hash. One that is given has to be it.
        if let named = value["logId"], !named.isNull {
            guard try bytes(named["keyId"]) == id else { throw SealedProofFailure.trustRoot }
        }
        return Log(id: id, key: key, period: try period(given?["validFor"]))
    }

    // MARK: - The chain of a signer's certificate

    /// The certificates from the signer's own up to an authority's trust
    /// anchor, each signed by the next, every one of them valid at `time` and
    /// used for what it may be used for.
    func path(from signer: SealedCertificate, at time: Int64) throws -> [SealedCertificate] {
        var failure = SealedProofFailure("no authority of the Sigstore root signed its certificate")
        for authority in authorities where authority.period.contains(time) {
            do {
                return try Self.path(from: signer, to: authority, at: time)
            } catch let refusal as SealedProofFailure {
                failure = refusal
            }
        }
        throw failure
    }

    private static func path(
        from signer: SealedCertificate, to authority: Authority, at time: Int64
    ) throws -> [SealedCertificate] {
        var path = [signer]
        var last = signer
        var rest = authority.chain
        while let place = try rest.firstIndex(where: { try last.isSigned(by: $0) }) {
            last = rest.remove(at: place)
            path.append(last)
        }
        guard path.count > 1, last.encoded == authority.chain.last?.encoded else {
            throw SealedProofFailure("no authority of the Sigstore root signed its certificate")
        }
        for (place, certificate) in path.enumerated() {
            try certificate.requireKnownExtensions()
            guard certificate.isValid(at: time) else {
                throw SealedProofFailure("a certificate of its chain was not valid at the log time")
            }
            if place == 0 {
                try certificate.requireSigner()
            } else {
                try certificate.requireAuthority(below: place - 1)
            }
        }
        return path
    }
}

extension SealedProofFailure {
    static let trustRoot = SealedProofFailure("the Sigstore root is not in its form")
}
