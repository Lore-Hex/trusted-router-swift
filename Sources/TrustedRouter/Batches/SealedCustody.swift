import Foundation

// Step 4 of the sealing key's check: the custody list that the two trust hosts
// serve, each with its own Sigstore bundle, and the history of the lists that
// were accepted. Nothing is fetched here.
//
// There is no Sigstore library for Swift to lean on, so the bundle is verified
// here, for the one form that a custody list's bundle has: a signing
// certificate, one entry of a transparency log with the log's promise and its
// proof, and a signature over the list's bytes. Every other form is refused.

/// The only signature that a list can carry: that of one workflow on its main
/// branch. Compiled in, not an option.
enum CustodySigner {
    static let identity =
        "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main"
    static let issuer = "https://token.actions.githubusercontent.com"
}

/// The exact answers of one trust host. A failed read supplies no pair.
struct CustodyPair: Sendable {
    let raw: [UInt8]
    let bundle: [UInt8]
}

// MARK: - One signed list

/// A bundle in the one form that is taken. Nothing in it has been verified.
struct CustodyBundle: Sendable {
    /// The log time that the log's signed promise covers.
    let logTime: Int64
    private let certificate: SealedValue
    private let signature: SealedValue
    private let entry: SealedValue

    static let maxBytes = 64 * 1024
    private static let media = "application/vnd.dev.sigstore.bundle.v0.3+json"

    init(parsing raw: [UInt8]) throws {
        let step = SealedStep(4, "invalid_custody_bundle")
        let document = try step.object(raw, limit: Self.maxBytes, "the custody bundle")
        guard SealedStep.hasFields(document, ["mediaType", "verificationMaterial", "messageSignature"]),
              document["mediaType"]?.string?.isSame(as: Self.media) == true,
              let material = document["verificationMaterial"], let signature = document["messageSignature"],
              signature.isObject,
              Self.has(material, only: ["certificate", "tlogEntries", "timestampVerificationData"]),
              let certificate = material["certificate"], certificate.isObject else {
            throw step.refuse("expected a v0.3 certificate bundle")
        }
        guard Self.has(signature, only: ["messageDigest", "signature"]),
              Self.isGiven(signature["messageDigest"]).map({
                  $0["algorithm"]?.string?.isSame(as: "SHA2_256") == true
              }) ?? true else {
            throw step.refuse("expected a SHA-256 message signature")
        }
        // Timestamps of a timestamp authority would have to be verified, and a
        // custody list has none: their list is absent, null or empty.
        guard Self.isGiven(material["timestampVerificationData"]).map({
            Self.has($0, only: ["rfc3161Timestamps"])
                && Self.isGiven($0["rfc3161Timestamps"]).map { $0.list?.isEmpty == true } ?? true
        }) ?? true else {
            throw step.refuse("expected no timestamp of a timestamp authority")
        }
        guard let entries = material["tlogEntries"]?.list, entries.count == 1, let entry = entries.first,
              entry.isObject else { throw step.refuse("expected one log entry") }
        // The decimal text of protobuf's JSON, or the same as a JSON integer.
        let given = entry["integratedTime"]
        guard entry["inclusionPromise"]?.isObject == true,
              let time = given?.spelledInteger ?? given?.string.flatMap({
                  SealedForm.decimal($0.bytes, limit: SealedLimits.maxInteger)
              }), time > 0 else { throw step.refuse("missing signed log time") }
        logTime = time
        self.certificate = certificate
        self.signature = signature
        self.entry = entry
    }

    private static func has(_ value: SealedValue, only names: [String]) -> Bool {
        value.isObject && value.names.allSatisfy { given in names.contains { given.isSame(as: $0) } }
    }

    private static func isGiven(_ value: SealedValue?) -> SealedValue? {
        value.flatMap { $0.isNull ? nil : $0 }
    }

    /// Holds that the compiled-in signer signed `list`, by everything that the
    /// bundle brings as proof: the certificate, both logs and the signature.
    func verify(_ list: [UInt8], by root: SealedTrustRoot) throws {
        let digest = try SealedCrypto.sha256(list)
        try checkDigest(digest)
        guard let given = certificate["rawBytes"]?.string.flatMap({ SealedBytes.unbase64($0.bytes) }),
              let signed = signature["signature"]?.string, let bytes = SealedBytes.unbase64(signed.bytes) else {
            throw SealedProofFailure("its certificate or its signature is not canonical base64")
        }
        let signer = try SealedCertificate(parsing: given)

        let entry = try SealedLogEntry(self.entry, time: logTime, logs: root.logs)
        try entry.verifyPromise()
        try entry.verifyInclusion()
        try entry.verifyBody(certificate: signer, signature: signed, digest: digest)

        let path = try root.path(from: signer, at: logTime)
        guard let issuer = path.dropFirst().first else { throw SealedProofFailure.certificate }
        try SealedCertificateTimestamp.verify(signer, issuer: issuer, by: root.certificateLogs)

        guard signer.key.curve == .p256, try signer.key.signed(list, bytes[...], .sha256) else {
            throw SealedProofFailure("its signature does not verify over the list's bytes")
        }
        // Compared in full, and by their bytes.
        guard try signer.onlyURI()?.elementsEqual(CustodySigner.identity.utf8) == true else {
            throw SealedProofFailure("it was signed by something other than the workflow for custody lists")
        }
        let issuers = try signer.issuers()
        guard !issuers.isEmpty, issuers.allSatisfy({ $0.elementsEqual(CustodySigner.issuer.utf8) }) else {
            throw SealedProofFailure("someone else vouched for its signer")
        }
    }

    /// What the bundle itself says of the list's digest. Nothing signs that
    /// member, and a bundle may leave it out. One that is given has its two
    /// members and no other, and its text gives the list's own digest, read as
    /// this library's other clients read it. If only one of them took a
    /// spelling, two clients could go by different lists.
    private func checkDigest(_ own: [UInt8]) throws {
        guard let given = Self.isGiven(signature["messageDigest"]) else { return }
        guard Self.has(given, only: ["algorithm", "digest"]), let text = given["digest"]?.string,
              Self.readBase64(text.bytes) == own else {
            throw SealedProofFailure("it names the digest of another list")
        }
    }

    /// The bytes that the Python client reads in a base64 text, or nil where it
    /// refuses the text. It passes over what is not in the standard alphabet,
    /// "-" and "_" too, and over a "=" that a letter follows. The last group
    /// needs its padding, and may have more of it. Bits that are left over count
    /// for nothing.
    static func readBase64(_ text: ArraySlice<UInt8>) -> [UInt8]? {
        guard text.allSatisfy({ $0 < 0x80 }) else { return nil }
        var out: [UInt8] = []
        var (bits, letters, pads) = (UInt32(0), 0, 0) // pads: since the last letter
        for letter in text {
            let value = SealedBytes.base64Values[Int(letter)]
            if letter == UInt8(ascii: "=") {
                pads += 1
            } else if value < 64 {
                bits = bits << 6 | UInt32(value)
                letters += 1
                pads = 0
                // Of a group's four letters the second, third and fourth each complete a byte.
                switch letters % 4 {
                case 2: out.append(UInt8(truncatingIfNeeded: bits >> 4))
                case 3: out.append(UInt8(truncatingIfNeeded: bits >> 2))
                case 0: out.append(UInt8(truncatingIfNeeded: bits))
                default: break
                }
            }
        }
        let last = letters % 4
        return last == 0 || (last > 1 && last + pads >= 4) ? out : nil
    }
}

// MARK: - The lists that this client has accepted

/// Checks answers with the Sigstore root in use, and remembers the newest list
/// that it accepted: an older one is refused from then on. The memory lasts as
/// long as this object.
final class CustodyVerifier: @unchecked Sendable {
    private struct Root {
        var root: SealedTrustRoot
        /// It is the root that ships with this library, which is used only after an update has failed.
        var isShipped: Bool
        /// One more at each root put in use.
        var generation: Int
        var updateFailed: Bool

        /// What a refusal adds when a signature did not verify and the root in
        /// use is a fallback.
        var note: String {
            guard updateFailed else { return "" }
            return isShipped ? CustodyVerifier.shippedRootNote : CustodyVerifier.olderRootNote
        }
    }

    static let shippedRootNote = ". The Sigstore root could not be updated, and the one that ships with this "
        + "library may be outdated: update the library, or let it reach \(SealedRootUpdate.host)"
    static let olderRootNote = ". The Sigstore root could not be updated: the root in use may be outdated"

    private let lock = NSLock()
    // Both are read and written under the lock.
    private var inUse: Root
    private var newest: CustodyList?

    init(_ root: SealedTrustRoot, isShipped: Bool) {
        inUse = Root(root: root, isShipped: isShipped, generation: 0, updateFailed: isShipped)
    }

    private func locked<Value>(_ body: () throws -> Value) rethrows -> Value {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    /// Verifies later lists with an updated root. A key whose list an earlier
    /// root verified is not decided on.
    func use(_ root: SealedTrustRoot) {
        locked {
            inUse = Root(root: root, isShipped: false, generation: inUse.generation + 1, updateFailed: false)
        }
    }

    /// An update of the root failed: the root in use stays, and a refusal for a signature says so.
    func updateFailed() {
        locked { inUse.updateFailed = true }
    }

    private static func refuse(_ reason: String, _ text: String) -> SealingKeyError {
        SealingKeyError(step: 4, reason, text)
    }

    /// Steps 1 to 6 on an answer, with the lists of the trust hosts that gave
    /// one. Every call checks everything.
    func check(
        _ answer: [UInt8], keySet: SealedValue, now: Int64, suites: [SealedSuite], pairs: [CustodyPair?]
    ) throws -> CheckedSealingKey {
        try SealedStep.checkClock(now)
        let from = try AuthenticatedSealingDocument(answer: answer, keySet: keySet, now: now)
        let chosen = try choose(pairs, from.document, now)
        // A newer list takes the place of an older one even when the image is no
        // longer on it, or when the epoch can no longer be used.
        try locked { try accept(chosen.custody) }
        return try CheckedSealingKey(from, chosen, now: now, suites: suites)
    }

    private func accept(_ custody: CustodyList) throws {
        if let newest {
            guard custody.issuedAt >= newest.issuedAt else {
                throw Self.refuse("custody_list_rollback", "a newer list was accepted")
            }
            guard custody.issuedAt != newest.issuedAt || custody.sha256 == newest.sha256 else {
                throw Self.refuse("custody_list_conflict", "the accepted list changed")
            }
        }
        newest = custody
    }

    private static func verified(_ pair: CustodyPair, by root: SealedTrustRoot) throws -> (CustodyList, Int64) {
        guard (1...CustodyList.maxBytes).contains(pair.raw.count) else {
            throw refuse("invalid_custody_list", "the list must fit in 16 KiB")
        }
        let bundle = try CustodyBundle(parsing: pair.bundle)
        do {
            try bundle.verify(pair.raw, by: root)
        } catch let failure as SealedProofFailure {
            throw refuse("custody_signature_invalid", "the signed list could not be verified: \(failure.rule)")
        }
        return (try CustodyList(parsing: pair.raw), bundle.logTime)
    }

    // The newest list that verifies and passes every rule at `now`, and beside it
    // every list that verifies and passes the rules that no clock changes.
    private func choose(
        _ pairs: [CustodyPair?], _ document: SealingDocument, _ now: Int64
    ) throws -> ChosenCustodyList {
        let root = locked { inUse }
        var lists: [CustodyList] = []
        var best: ChosenCustodyList?
        var failure = Self.refuse("custody_list_unavailable", "neither trust host returned a pair")
        var isUnverified = false
        for pair in pairs.compactMap({ $0 }) {
            do {
                let (custody, logTime) = try Self.verified(pair, by: root.root)
                if (try? custody.checkStanding(logTime: logTime, document)) != nil { lists.append(custody) }
                try custody.checkClock(now)
                try custody.checkStanding(logTime: logTime, document)
                if let best, custody.issuedAt == best.custody.issuedAt, pair.raw != best.raw {
                    throw Self.refuse("custody_list_conflict", "the mirrors disagree at one time")
                }
                if best.map({ custody.issuedAt > $0.custody.issuedAt }) ?? true {
                    best = ChosenCustodyList(
                        custody: custody, raw: pair.raw, bundle: pair.bundle, root: root.generation, lists: [])
                }
            } catch let refusal as SealingKeyError where refusal.reason != "custody_list_conflict" {
                isUnverified = isUnverified || refusal.reason == "custody_signature_invalid"
                failure = refusal
            }
        }
        guard var best else {
            guard isUnverified, !root.note.isEmpty else { throw failure }
            failure.message += root.note
            throw failure
        }
        best.lists = lists
        return best
    }

    /// See `SealingKeyChecker.deciding`.
    func deciding<Made>(_ key: CheckedSealingKey, _ held: (RememberCustodyList) throws -> Made) throws -> Made {
        try locked {
            guard key.freshness.root == inUse.generation else {
                throw Self.refuse("sigstore_root_changed", "the Sigstore root changed while the key was checked")
            }
            return try held { other in try remember(other, key.freshness.list) }
        }
    }

    private func remember(_ other: CustodyList?, _ list: CustodyList) throws {
        if let other {
            if let newest, other.issuedAt == newest.issuedAt, other.sha256 != newest.sha256 {
                throw Self.refuse("custody_list_conflict", "the accepted list changed")
            }
            if newest.map({ other.issuedAt > $0.issuedAt }) ?? true {
                newest = other
                return
            }
        }
        guard let newest, newest.issuedAt == list.issuedAt, newest.sha256 == list.sha256 else {
            throw Self.refuse("custody_list_superseded", "a newer custody list was accepted during the check")
        }
    }
}
