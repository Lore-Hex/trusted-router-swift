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

    /// Exactly these members, in any order.
    static func hasFields(_ value: SealedValue, _ names: [String]) -> Bool {
        let given = value.names
        return given.count == names.count && names.allSatisfy { name in given.contains { $0.isSame(as: name) } }
    }
}
