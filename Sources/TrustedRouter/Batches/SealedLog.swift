import Foundation

// What the two kinds of log give as proof. A certificate log signed a
// timestamp for the signer's certificate, which stands in that certificate
// itself. The transparency log signed the time of its entry, and proves that
// the entry is in the tree whose head it signed.

/// Bytes read from the front, each part only where it is all there.
private struct SealedParts {
    private var rest: ArraySlice<UInt8>
    private let failure: SealedProofFailure

    init(_ bytes: ArraySlice<UInt8>, _ failure: SealedProofFailure) {
        rest = bytes
        self.failure = failure
    }

    mutating func next(_ count: Int) throws -> ArraySlice<UInt8> {
        guard count <= rest.count else { throw failure }
        defer { rest = rest.dropFirst(count) }
        return rest.prefix(count)
    }

    /// Bytes after their length in 2 bytes.
    mutating func nextSized() throws -> ArraySlice<UInt8> {
        try next(try next(2).reduce(0) { $0 << 8 | Int($1) })
    }

    func end() throws {
        guard rest.isEmpty else { throw failure }
    }
}

/// The one signed certificate timestamp in a signer's certificate (RFC 6962).
enum SealedCertificateTimestamp {
    private static let failure = SealedProofFailure("no certificate log of the Sigstore root signed its certificate")

    /// Holds that a certificate log which was in use then signed the certificate
    /// as it was before the timestamp was added to it.
    static func verify(
        _ certificate: SealedCertificate, issuer: SealedCertificate, by logs: [SealedTrustRoot.Log]
    ) throws {
        guard let given = certificate[SealedCertificate.Name.timestamps] else { throw failure }
        let listed = try SealedDER.only(given.value, SealedDER.Tag.octetString).content
        var outer = SealedParts(listed, failure)
        var list = SealedParts(try outer.nextSized(), failure)
        try outer.end()
        var parts = SealedParts(try list.nextSized(), failure)
        try list.end()

        let version = try parts.next(1)
        let logId = try parts.next(32)
        let stamp = try parts.next(8)
        let extensions = try parts.nextSized()
        let algorithms = try parts.next(2)
        let signature = try parts.nextSized()
        try parts.end()
        // Version 1, and ECDSA with SHA-256.
        guard version.first == 0, algorithms.elementsEqual([4, 3]) else { throw failure }

        let before = certificate.signedPart(without: SealedCertificate.Name.timestamps)
        guard before.count < 1 << 24 else { throw failure }
        var covered: [UInt8] = [0, 0] + stamp
        covered += [0, 1] + (try SealedCrypto.sha256(Array(issuer.keyInfo)))
        covered += SealedBytes.u32(before.count).dropFirst() + before
        covered += SealedBytes.u32(extensions.count).dropFirst(2) + extensions

        // Milliseconds. The largest numbers name no time in the root.
        let seconds = Int64(clamping: stamp.reduce(UInt64(0)) { $0 << 8 | UInt64($1) } / 1000)
        for log in logs where logId.elementsEqual(log.id) && log.period.contains(seconds) {
            if try log.key.signed(covered, signature, .sha256) { return }
        }
        throw failure
    }
}

/// The entry of the transparency log that the bundle of a signed list brings.
struct SealedLogEntry {
    private let log: SealedTrustRoot.Log
    private let body: [UInt8]
    private let bodyText: SealedText
    private let index: Int64
    private let time: Int64
    private let value: SealedValue

    private static let form = SealedProofFailure("its log entry is not in the form that is taken")

    init(_ value: SealedValue, time: Int64, logs: [SealedTrustRoot.Log]) throws {
        self.value = value
        self.time = time
        guard value["kindVersion"]?["kind"]?.string?.isSame(as: "hashedrekord") == true,
              value["kindVersion"]?["version"]?.string?.isSame(as: "0.0.1") == true,
              let text = value["canonicalizedBody"]?.string, let body = SealedBytes.unbase64(text.bytes) else {
            throw Self.form
        }
        bodyText = text
        self.body = body
        index = try Self.whole(value["logIndex"])
        let id = try Self.bytes(value["logId"]?["keyId"])
        guard let log = logs.first(where: { $0.id == id && $0.period.contains(time) }) else {
            throw SealedProofFailure("no log of the Sigstore root that was in use then has its entry")
        }
        self.log = log
    }

    /// A whole number, spelled as protobuf's JSON spells one: as text or as a number.
    private static func whole(_ value: SealedValue?) throws -> Int64 {
        guard let number = value?.spelledInteger ?? value?.string.flatMap({
            SealedForm.decimal($0.bytes, limit: SealedLimits.maxInteger)
        }), number >= 0 else { throw form }
        return number
    }

    private static func bytes(_ value: SealedValue?) throws -> [UInt8] {
        guard let text = value?.string, let bytes = SealedBytes.unbase64(text.bytes) else { throw form }
        return bytes
    }

    // MARK: - The time

    /// The log's promise covers the entry, its time and its place.
    func verifyPromise() throws {
        let signature = try Self.bytes(value["inclusionPromise"]?["signedEntryTimestamp"])
        let covered = """
            {"body":"\(bodyText.string)","integratedTime":\(time),"logID":"\(SealedBytes.hex(log.id))",\
            "logIndex":\(index)}
            """
        guard try log.key.signed(SealedBytes.utf8(covered), signature[...], .sha256) else {
            throw SealedProofFailure("the log did not sign the time of its entry")
        }
    }

    // MARK: - The place in the tree

    /// The entry is in the tree whose head the log signed.
    func verifyInclusion() throws {
        let proof = value["inclusionProof"]
        let root = try Self.bytes(proof?["rootHash"])
        let size = try Self.whole(proof?["treeSize"])
        guard let listed = proof?["hashes"]?.list, listed.count <= 64 else { throw Self.form }
        let hashes = try listed.map { try Self.bytes($0) }
        guard hashes.allSatisfy({ $0.count == 32 }) else { throw Self.form }
        let leaf = try SealedCrypto.sha256([0] + body)
        guard try Self.root(of: leaf, at: try Self.whole(proof?["logIndex"]), in: size, hashes) == root else {
            throw SealedProofFailure("its entry is not proven to be in the log's tree")
        }
        guard let head = proof?["checkpoint"]?["envelope"]?.string,
              try isHead(head.bytes, of: size, root) else {
            throw SealedProofFailure("the log did not sign the head of that tree")
        }
    }

    /// The hash of a tree with `leaf` in it (RFC 9162, 2.1.3.2), or nil for a
    /// proof that is too long or too short.
    static func root(of leaf: [UInt8], at index: Int64, in size: Int64, _ hashes: [[UInt8]]) throws -> [UInt8]? {
        guard index >= 0, index < size else { return nil }
        var (place, last, hash) = (index, size - 1, leaf)
        for other in hashes {
            guard last > 0 else { return nil }
            if place & 1 == 1 || place == last {
                hash = try SealedCrypto.sha256([1] + other + hash)
                while place & 1 == 0, place > 0 {
                    place >>= 1
                    last >>= 1
                }
            } else {
                hash = try SealedCrypto.sha256([1] + hash + other)
            }
            place >>= 1
            last >>= 1
        }
        return last == 0 ? hash : nil
    }

    /// Whether `note` is the head of a tree of this size and root, signed by
    /// this log and by nobody else: the lines of the head, an empty line, and
    /// one line with a dash, a name and the signature after 4 bytes of the log's id.
    private func isHead(_ note: ArraySlice<UInt8>, of size: Int64, _ root: [UInt8]) throws -> Bool {
        let feed = UInt8(ascii: "\n")
        var lines = note.split(separator: feed, omittingEmptySubsequences: false)
        guard lines.popLast()?.isEmpty == true, let last = lines.popLast(), lines.popLast()?.isEmpty == true,
              lines.count >= 3, lines.allSatisfy({ !$0.isEmpty }) else { return false }
        guard SealedForm.decimal(lines[1], limit: SealedLimits.maxInteger) == size,
              SealedBytes.unbase64(lines[2]) == root else { return false }
        let words = last.split(separator: UInt8(ascii: " "), omittingEmptySubsequences: false)
        guard words.count == 3, words[0].elementsEqual("\u{2014}".utf8), !words[1].isEmpty,
              let signed = SealedBytes.unbase64(words[2]), signed.starts(with: log.id.prefix(4)) else { return false }
        let head = lines.flatMap { Array($0) + [feed] }
        return try log.key.signed(head, signed.dropFirst(4), .sha256)
    }

    // MARK: - What the entry is about

    /// The entry records the same certificate, the same signature and the same digest as the bundle.
    func verifyBody(certificate: SealedCertificate, signature: SealedText, digest: [UInt8]) throws {
        let document = SealedJSON.isUTF8(body) ? SealedJSON.read(body) : nil
        guard let document, !document.repeatsAName else { throw Self.form }
        let spec = document.value["spec"]
        let hash = spec?["data"]?["hash"]
        guard document.value["kind"]?.string?.isSame(as: "hashedrekord") == true,
              document.value["apiVersion"]?.string?.isSame(as: "0.0.1") == true,
              hash?["algorithm"]?.string?.isSame(as: "sha256") == true,
              hash?["value"]?.string?.isSame(as: SealedBytes.hex(digest)) == true,
              spec?["signature"]?["content"]?.string == signature,
              let recorded = spec?["signature"]?["publicKey"]?["content"]?.string,
              let text = SealedBytes.unbase64(recorded.bytes),
              SealedPEM.content(text[...], "CERTIFICATE") == certificate.encoded else {
            throw SealedProofFailure("its log entry is about something else")
        }
    }

}

/// The one block of a PEM text.
enum SealedPEM {
    static func content(_ text: ArraySlice<UInt8>, _ label: String) -> [UInt8]? {
        var lines = text.split(separator: UInt8(ascii: "\n"), omittingEmptySubsequences: true)
        guard lines.first?.elementsEqual("-----BEGIN \(label)-----".utf8) == true,
              lines.last?.elementsEqual("-----END \(label)-----".utf8) == true, lines.count > 2 else { return nil }
        lines.removeFirst()
        lines.removeLast()
        return SealedBytes.unbase64(ArraySlice(lines.joined()))
    }
}
