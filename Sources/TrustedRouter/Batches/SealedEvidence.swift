import Foundation

// What a client checks of the sealing key before it seals, on evidence that it
// is given. SealedTrust.swift fetches the evidence, and SealedCustody.swift
// checks the signature of the custody list. The steps, as SealingKeyError.step
// counts them:
//
//   1  The answer to GET /sealing-key and its form.
//   2  The attestation token: its signature by Google's key set, the issuer, the
//      audience, its times and the claims of a production Confidential Space.
//   3  The token's one nonce is the binding of the exact document bytes, and the
//      document is in its form.
//   4  A signed custody list: not expired, not issued ahead of the clock or of
//      its log time, and no older than the list that the document names.
//   5  The token's image digest is on that list.
//   6  The preferred epoch can still be sealed to, with a minute to spare.
//
// `decide` makes the one final decision to seal, at a fresh reading of the
// clock, with every rule that time can change applied again.

/// What the client verified before it sealed. The job file keeps it.
struct SealedKeyEvidence: Sendable, Equatable {
    var document: [UInt8]
    var att: SealedText
    var custodyList: [UInt8]
    var custodyBundle: [UInt8]
}

// MARK: - The key document

struct SealingEpochKey: Sendable, Equatable {
    let keyId: String
    let suite: SealedText
    let publicKey: [UInt8]
}

struct SealingEpoch: Sendable, Equatable {
    let epochId: String
    let createdAt: Int64
    let sealNotAfter: Int64
    let openNotAfter: Int64
    let keys: [SealingEpochKey]
    let resultSigningKey: [UInt8]
    let isPreferred: Bool
}

/// The published document. Members that this library does not know are ignored.
struct SealingDocument: Sendable, Equatable {
    let asOf: Int64
    let custodyListIssuedAt: Int64
    let custodyListSha256: String
    let epochs: [SealingEpoch]

    private static let reason = "invalid_document"

    private static func bad(_ text: String) -> SealingKeyError {
        SealingKeyError(step: 3, reason, text)
    }

    init(parsing raw: [UInt8]) throws {
        let step = SealedStep(3, Self.reason)
        let value = try step.object(raw, limit: SealedLimits.envelope, "the sealing-key document")
        guard value["v"]?.spelledInteger == 1 else { throw Self.bad("the document's v must be 1") }
        let custody = value["custody_list"]
        custodyListSha256 = try step.hex(custody?["sha256"], digits: 64, "custody_list.sha256")
        guard let listed = value["epochs"]?.list else { throw Self.bad("epochs must be a list") }
        epochs = try listed.map(Self.epoch)
        guard epochs.filter(\.isPreferred).count <= 1 else { throw Self.bad("at most one epoch may be preferred") }
        guard Set(epochs.map(\.epochId)).count == epochs.count else { throw Self.bad("an epoch is named twice") }
        asOf = try step.integer(value["as_of"], "as_of")
        custodyListIssuedAt = try step.integer(custody?["issued_at"], "custody_list.issued_at")
    }

    private static func epoch(_ value: SealedValue) throws -> SealingEpoch {
        let step = SealedStep(3, reason)
        guard value.isObject else { throw bad("an epoch must be an object") }
        let epochId = try step.hex(value["epoch_id"], digits: 32, "epoch_id")
        let createdAt = try step.integer(value["created_at"], "created_at")
        let sealNotAfter = try step.integer(value["seal_not_after"], "seal_not_after")
        let openNotAfter = try step.integer(value["open_not_after"], "open_not_after")
        guard createdAt < sealNotAfter, sealNotAfter < openNotAfter else {
            throw bad("an epoch's times are out of order")
        }
        guard let listed = value["keys"]?.list, !listed.isEmpty else {
            throw bad("an epoch's keys must be a non-empty list")
        }
        let keys = try listed.map { key in
            guard key.isObject else { throw bad("an epoch key must be an object") }
            return SealingEpochKey(
                keyId: try step.hex(key["key_id"], digits: 32, "key_id"), suite: try step.text(key["suite"], "suite"),
                publicKey: try step.base64(key["public_key"], "public_key"))
        }
        var isPreferred = false
        if let preferred = value["preferred"] {
            guard let flag = preferred.bool else { throw bad("preferred must be true or false") }
            isPreferred = flag
        }
        // Three members that nothing here uses, held to their form all the same.
        _ = try step.text(value["rule"], "rule")
        _ = try step.imageDigest(value["genesis_digest"], "genesis_digest")
        _ = try step.integer(value["genesis_list_issued_at"], "genesis_list_issued_at")
        let signing = value["result_signing_key"]
        guard signing?["alg"]?.string?.isSame(as: "Ed25519") == true else {
            throw bad("result_signing_key must be an Ed25519 key")
        }
        let resultSigningKey = try step.base64(signing?["public_key"], "result_signing_key")
        guard resultSigningKey.count == 32 else { throw bad("result_signing_key must be 32 bytes") }
        return SealingEpoch(
            epochId: epochId, createdAt: createdAt, sealNotAfter: sealNotAfter, openNotAfter: openNotAfter,
            keys: keys, resultSigningKey: resultSigningKey, isPreferred: isPreferred)
    }

    /// The binding of a document's exact bytes, which is the token's nonce.
    static func binding(_ document: [UInt8]) throws -> String {
        SealedBytes.hex(try SealedCrypto.sha256(SealedBytes.labelled("sealing-key-document", [document])))
    }
}

// MARK: - The custody list, once its signature has been verified

struct CustodyList: Sendable, Equatable {
    var issuedAt: Int64
    var expiresAt: Int64
    var imageDigests: [String]
    var sha256: String

    static let maxBytes = 16 * 1024
    private static let maxDigests = 64
    private static let maxLifetime: Int64 = 15 * 86_400
    private static let maxSkew: Int64 = 300

    private static func refuse(_ reason: String, _ text: String) -> SealingKeyError {
        SealingKeyError(step: 4, reason, text)
    }

    init(parsing raw: [UInt8]) throws {
        let step = SealedStep(4, "invalid_custody_list")
        let value = try step.object(raw, limit: Self.maxBytes, "the custody list")
        guard SealedStep.hasFields(value, ["schema", "plane", "issued_at", "expires_at", "image_digests"]) else {
            throw step.refuse("the custody list's fields")
        }
        guard value["schema"]?.string?.isSame(as: "tr.custody-accepted/1") == true,
              value["plane"]?.string?.isSame(as: "gcp") == true else {
            throw step.refuse("the custody list's schema or plane")
        }
        issuedAt = try step.integer(value["issued_at"], "issued_at")
        expiresAt = try step.integer(value["expires_at"], "expires_at")
        guard issuedAt < expiresAt, expiresAt - issuedAt <= Self.maxLifetime else {
            throw step.refuse("the custody list's lifetime")
        }
        guard let listed = value["image_digests"]?.list, (1...Self.maxDigests).contains(listed.count) else {
            throw step.refuse("image_digests must hold 1 to \(Self.maxDigests) digests")
        }
        imageDigests = try listed.map { try step.imageDigest($0, "an image digest") }
        guard zip(imageDigests, imageDigests.dropFirst()).allSatisfy({ $0 < $1 }) else {
            throw step.refuse("image_digests must be sorted, without duplicates")
        }
        sha256 = SealedBytes.hex(try SealedCrypto.sha256(raw))
    }

    /// The list's times against the clock. `decide` applies them again.
    func checkClock(_ now: Int64) throws {
        guard now < expiresAt else {
            throw Self.refuse("custody_list_expired", "the custody list has expired")
        }
        guard issuedAt <= now + Self.maxSkew else {
            throw Self.refuse(
                "custody_list_future_clock", "the custody list was issued more than 5 minutes ahead of this clock")
        }
    }

    /// The rules on a list, signed at `logTime`, that no reading of the clock changes.
    func checkStanding(logTime: Int64, _ document: SealingDocument) throws {
        guard issuedAt <= logTime + Self.maxSkew else {
            throw Self.refuse(
                "custody_list_future_log_time",
                "the custody list was issued more than 5 minutes ahead of its log time")
        }
        guard issuedAt >= document.custodyListIssuedAt else {
            throw Self.refuse(
                "custody_list_older_than_document", "the custody list is older than the one the document names")
        }
        guard issuedAt != document.custodyListIssuedAt || sha256 == document.custodyListSha256 else {
            throw Self.refuse(
                "custody_list_hash_mismatch",
                "the custody list differs from the one the document names at its issued_at")
        }
    }
}

// MARK: - The whole check

/// The answer to GET /sealing-key.
struct SealingKeyEnvelope: Sendable {
    let document: [UInt8]
    let att: SealedText

    init(parsing raw: [UInt8]) throws {
        let step = SealedStep(1, "invalid_envelope")
        let value = try step.object(raw, limit: SealedLimits.envelope, "the /sealing-key answer")
        guard SealedStep.hasFields(value, ["document", "att", "att_kind"]) else {
            throw step.refuse("the answer must hold exactly document, att, att_kind")
        }
        guard value["att_kind"]?.string?.isSame(as: SealingWorkload.attestationKind) == true else {
            throw SealingKeyError(step: 1, "invalid_att_kind", "att_kind must be \(SealingWorkload.attestationKind)")
        }
        att = try step.text(value["att"], "att")
        document = try step.base64(value["document"], "document")
    }
}

/// Steps 1 to 3.
struct AuthenticatedSealingDocument: Sendable {
    let envelope: SealingKeyEnvelope
    let claims: SealingTokenClaims
    let document: SealingDocument

    init(answer: [UInt8], keySet: SealedValue, now: Int64) throws {
        envelope = try SealingKeyEnvelope(parsing: answer)
        claims = try SealedAttestation.verify(envelope.att, keySet: keySet, now: now)
        guard claims.nonce == (try SealingDocument.binding(envelope.document)) else {
            throw SealingKeyError(
                step: 3, "document_binding_mismatch", "the token's nonce is not the binding of the document")
        }
        document = try SealingDocument(parsing: envelope.document)
    }
}

/// The list that step 4 chose, with the bytes that its host gave.
struct ChosenCustodyList: Sendable {
    var custody: CustodyList
    var raw: [UInt8]
    var bundle: [UInt8]
    /// Which Sigstore root verified the list, by its number in the checker.
    var root: Int
    /// Every list of the same check that verified and passed the rules that no
    /// reading of the clock changes. The decision chooses among them again.
    var lists: [CustodyList]
}

/// What a check selected that time can change, for the final decision to seal.
struct SealingFreshness: Sendable {
    var token: SealingTokenTimes
    var list: CustodyList
    var root: Int
    var lists: [CustodyList]
}

/// Records a newer verified list that the decision selected, or (given nil)
/// asks that the prepared list still be the newest that the checker knows.
typealias RememberCustodyList = (CustodyList?) throws -> Void

/// A sealing key that passed every step at one reading of the clock.
struct CheckedSealingKey: Sendable {
    var epoch: SealingEpoch
    let suite: SealedSuite
    let keyId: String
    let publicKey: [UInt8]
    let imageDigest: String
    let evidence: SealedKeyEvidence
    var freshness: SealingFreshness

    /// Steps 5 and 6, with the list that step 4 chose.
    init(
        _ from: AuthenticatedSealingDocument, _ chosen: ChosenCustodyList, now: Int64, suites: [SealedSuite]
    ) throws {
        guard chosen.custody.imageDigests.contains(from.claims.imageDigest) else {
            throw SealingKeyError(
                step: 5, "image_digest_not_in_custody_list", "the token's image digest is not in the custody list")
        }
        let (epoch, suite, key) = try from.document.key(of: suites, now: now)
        self.epoch = epoch
        self.suite = suite
        keyId = key.keyId
        publicKey = key.publicKey
        imageDigest = from.claims.imageDigest
        evidence = SealedKeyEvidence(
            document: from.envelope.document, att: from.envelope.att, custodyList: chosen.raw,
            custodyBundle: chosen.bundle)
        freshness = SealingFreshness(
            token: from.claims.times, list: chosen.custody, root: chosen.root, lists: chosen.lists)
    }

    /// Every rule that time can change, on the evidence that the check selected.
    fileprivate func checkAgain(_ now: Int64, _ remember: RememberCustodyList) throws {
        try SealedStep.checkClock(now)
        try checkNewestList(now, remember)
        try remember(nil)
        try freshness.token.check(now)
        try freshness.list.checkClock(now)
        try epoch.checkSealWindow(now)
    }

    // The newest list, chosen again: a list that was issued more than 5 minutes
    // ahead of the check's clock can be within its times a moment later.
    private func checkNewestList(_ now: Int64, _ remember: RememberCustodyList) throws {
        let list = freshness.list
        for other in freshness.lists where other.sha256 != list.sha256 && other.issuedAt >= list.issuedAt {
            guard (try? other.checkClock(now)) != nil else { continue }
            guard other.issuedAt != list.issuedAt else {
                throw SealingKeyError(step: 4, "custody_list_conflict", "the trust hosts' lists differ at one time")
            }
            // The other list now passes step 4. It becomes the newest known one
            // here, even if the check that follows cannot reach its host.
            try remember(other)
            throw SealingKeyError(
                step: 4, "custody_list_newer", "a newer custody list that verified is within its times at the decision")
        }
    }
}

extension SealingEpoch {
    private static let spare: Int64 = 60

    func checkSealWindow(_ now: Int64) throws {
        guard now + Self.spare < sealNotAfter else {
            throw SealingKeyError(
                step: 6, "seal_window", "the preferred epoch's seal window ends within a minute")
        }
    }
}

extension SealingDocument {
    /// Of the preferred epoch's keys, the first of `suites`.
    func key(of suites: [SealedSuite], now: Int64) throws -> (SealingEpoch, SealedSuite, SealingEpochKey) {
        guard let epoch = epochs.first(where: \.isPreferred) else {
            throw SealingKeyError(step: 6, "no_preferred_epoch", "the document names no preferred epoch")
        }
        try epoch.checkSealWindow(now)
        for suite in suites {
            guard let key = epoch.keys.first(where: { $0.suite.isSame(as: suite.rawValue) }) else { continue }
            guard key.publicKey.count == suite.publicKey,
                  try SealedMessages.keyId(suite, key.publicKey) == key.keyId else {
                throw SealingKeyError(step: 3, "invalid_document", "an epoch key does not match its key id")
            }
            return (epoch, suite, key)
        }
        throw SealingKeyError(
            step: 6, "no_usable_suite", "the preferred epoch has no key of a suite this client has")
    }
}

/// Makes every step of the check on an answer to GET /sealing-key, or refuses.
protocol SealingKeyChecker: Sendable {
    /// Every step on this answer to GET /sealing-key, with evidence that the checker gets for itself.
    func check(_ answer: [UInt8], now: Int64, suites: [SealedSuite]) async throws -> CheckedSealingKey

    /// Runs `held` with this checker's list history as it is. Refuses first
    /// where what only the checker knows (the newest list, the Sigstore root in
    /// use) no longer holds for `key`.
    func deciding<Made>(_ key: CheckedSealingKey, _ held: (RememberCustodyList) throws -> Made) throws -> Made
}

extension SealingKeyChecker {
    /// The one final decision to seal with `key`, made after its check has
    /// returned, and then `then`, which starts the seal with the encapsulation.
    ///
    /// The clock is read afresh and every rule that time can change is applied
    /// again. `then` runs only once they pass, and nothing here waits for
    /// anything, so nothing comes between the last look at the evidence and the
    /// encapsulation. After it the clock is read and the rules are applied once
    /// more, and where one no longer holds, what `then` made is dropped unused.
    /// `clock` gives Unix seconds.
    func decide<Made>(_ key: CheckedSealingKey, clock: () -> Int64, then: () throws -> Made) throws -> Made {
        try deciding(key) { remember in
            try key.checkAgain(clock(), remember)
            let made = try then()
            try key.checkAgain(clock(), remember)
            return made
        }
    }
}

/// Reads values for one step of the check, and refuses them with that step's word.
struct SealedStep {
    let step: Int
    let reason: String

    init(_ step: Int, _ reason: String) {
        self.step = step
        self.reason = reason
    }

    func refuse(_ text: String) -> SealingKeyError {
        SealingKeyError(step: step, reason, text)
    }

    /// One JSON object of at most `limit` bytes, with no member given twice.
    func object(_ raw: [UInt8], limit: Int, _ what: String) throws -> SealedValue {
        guard raw.count <= limit else { throw refuse("\(what) exceeds \(limit) bytes") }
        guard SealedJSON.isUTF8(raw), let document = SealedJSON.read(raw), !document.repeatsAName,
              document.value.isObject else { throw refuse("\(what) is not one JSON object") }
        return document.value
    }

    func integer(_ value: SealedValue?, _ what: String) throws -> Int64 {
        guard let number = value?.spelledInteger, number >= 0 else {
            throw refuse("\(what) must be an integer from 0 to 2^53")
        }
        return number
    }

    func text(_ value: SealedValue?, _ what: String) throws -> SealedText {
        guard let text = value?.string, !text.bytes.isEmpty else { throw refuse("\(what) must be a non-empty string") }
        return text
    }

    func hex(_ value: SealedValue?, digits: Int, _ what: String) throws -> String {
        guard let text = value?.string, let read = try? SealedForm.hex(text.bytes, what, digits: digits) else {
            throw refuse("\(what) must be \(digits) lowercase hex digits")
        }
        return read
    }

    func base64(_ value: SealedValue?, _ what: String) throws -> [UInt8] {
        guard let text = value?.string, let bytes = SealedBytes.unbase64(text.bytes) else {
            throw refuse("\(what) is not canonical base64")
        }
        return bytes
    }

    func base64url(_ text: ArraySlice<UInt8>) throws -> [UInt8] {
        guard let bytes = SealedBytes.unbase64url(text) else { throw refuse("not canonical base64url") }
        return bytes
    }

    func imageDigest(_ value: SealedValue?, _ what: String) throws -> String {
        let prefix = "sha256:"
        guard let bytes = value?.string?.bytes, bytes.starts(with: prefix.utf8),
              let digits = try? SealedForm.hex(bytes.dropFirst(prefix.utf8.count), what, digits: 64) else {
            throw refuse("\(what) is not a sha256 image digest")
        }
        return prefix + digits
    }

    /// The time that the rules reckon with: whole seconds from 0 to 2^53.
    static func checkClock(_ now: Int64) throws {
        guard (0...SealedLimits.maxInteger).contains(now) else {
            throw SealingKeyError(step: 4, "invalid_clock", "the client's time must be an integer from 0 to 2^53")
        }
    }

    /// Exactly these members, in any order.
    static func hasFields(_ value: SealedValue, _ names: [String]) -> Bool {
        let given = value.names
        return given.count == names.count && names.allSatisfy { name in given.contains { $0.isSame(as: name) } }
    }
}
