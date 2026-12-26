import Foundation

// The header of an encrypted batch, its ids, and the messages that the gateway
// signs or that go into HPKE as `info`. No key is used here.

/// The terms of a Pool order as the header holds them: every one, with what an
/// omitted one means written out.
struct SealedPoolTerms: Sendable, Equatable {
    var maxPrice: String
    var finishWithin: String
    var onDeadline = "spot"
    var minPrivacy = "confidential"

    init(maxPrice: String, finishWithin: String, onDeadline: String?, minPrivacy: String?) {
        self.maxPrice = maxPrice
        self.finishWithin = finishWithin
        if let onDeadline { self.onDeadline = onDeadline }
        if let minPrivacy { self.minPrivacy = minPrivacy }
    }

    /// The header's block, each term checked.
    func encoded() throws -> [UInt8] {
        let terms = [("max_price", maxPrice), ("finish_within", finishWithin),
                     ("on_deadline", onDeadline), ("min_privacy", minPrivacy)]
        return SealedBytes.labelled("batch-header-pool", try terms.map { name, value in
            SealedBytes.utf8(try SealedForm.text(value, "pool.\(name)", limit: SealedLimits.poolText))
        })
    }
}

/// What must never change about a batch. Its canonical bytes are the `info` of
/// the create's HPKE context, so a request opens only under all of it.
struct SealedHeader: Sendable, Equatable {
    var suite: SealedSuite
    var keyId: String
    var endpoint: String
    var model: String
    var count: Int
    /// SHA-256, in lower-case hexadecimal, of the API key that sends the batch.
    var owner: String
    var sealId: [UInt8]
    var resultSuite: SealedSuite
    var resultPublic: [UInt8]
    var pool: SealedPoolTerms?

    /// The canonical bytes, every field checked.
    func encoded() throws -> [UInt8] {
        guard 1...SealedLimits.requests ~= count else { throw SealedFormatError.invalidValue("count") }
        guard sealId.count == 16 else { throw SealedFormatError.invalidValue("the seal id is 16 bytes") }
        guard resultPublic.count == resultSuite.publicKey else {
            throw SealedFormatError.invalidValue("the result key does not have its suite's length")
        }
        // With every field at its limit this is shorter than `SealedLimits.header`.
        return SealedBytes.canonical(
            "header",
            SealedBytes.u64(1),
            SealedBytes.utf8(suite.rawValue),
            SealedBytes.utf8(try SealedForm.hex(keyId, "key id", digits: 32)),
            SealedBytes.utf8(try SealedForm.text(endpoint, "endpoint", limit: SealedLimits.endpoint)),
            SealedBytes.utf8(try SealedForm.text(model, "model", limit: SealedLimits.model)),
            SealedBytes.u64(count),
            SealedBytes.utf8(try SealedForm.hex(owner, "owner", digits: 64)),
            sealId,
            SealedBytes.utf8(resultSuite.rawValue),
            resultPublic,
            try pool?.encoded() ?? [])
    }

    /// The canonical bytes back to their fields. Any other bytes are refused.
    init(parsing raw: [UInt8]) throws {
        guard raw.count <= SealedLimits.header else { throw SealedFormatError("header_too_large") }
        let fields = try Self.split(raw[...], label: "batch-header", count: 11)
        guard try Self.integer(fields[0]) == 1 else { throw Self.invalid("v") }
        let count = try Self.integer(fields[5])
        do {
            suite = try SealedSuite.named(Self.text(fields[1]))
            keyId = Self.text(fields[2])
            endpoint = Self.text(fields[3])
            model = Self.text(fields[4])
            self.count = Int(exactly: count) ?? 0
            owner = Self.text(fields[6])
            sealId = Array(fields[7])
            resultSuite = try SealedSuite.named(Self.text(fields[8]))
            resultPublic = Array(fields[9])
            if !fields[10].isEmpty {
                let terms = try Self.split(fields[10], label: "batch-header-pool", count: 4).map(Self.text)
                pool = SealedPoolTerms(
                    maxPrice: terms[0], finishWithin: terms[1], onDeadline: terms[2], minPrivacy: terms[3])
            }
            // The writer checks every field, and what it writes are these bytes.
            guard try encoded() == raw else { throw Self.invalid("a field breaks its rule") }
        } catch let error as SealedFormatError where error.reason == "invalid_header" {
            throw error
        } catch {
            throw Self.invalid("a field breaks its rule")
        }
    }

    init(
        suite: SealedSuite, keyId: String, endpoint: String, model: String, count: Int, owner: String,
        sealId: [UInt8], result: (suite: SealedSuite, publicKey: [UInt8]), pool: SealedPoolTerms?
    ) {
        self.suite = suite
        self.keyId = keyId
        self.endpoint = endpoint
        self.model = model
        self.count = count
        self.owner = owner
        self.sealId = sealId
        resultSuite = result.suite
        resultPublic = result.publicKey
        self.pool = pool
    }

    private static func invalid(_ detail: String) -> SealedFormatError {
        SealedFormatError("invalid_header", detail)
    }

    private static func split(_ raw: ArraySlice<UInt8>, label: String, count: Int) throws -> [ArraySlice<UInt8>] {
        let prefix = SealedBytes.labelled(label, [])
        guard raw.starts(with: prefix) else { throw invalid("label") }
        var rest = raw.dropFirst(prefix.count)
        var fields: [ArraySlice<UInt8>] = []
        for _ in 0..<count {
            guard rest.count >= 4 else { throw invalid("truncated length") }
            let length = rest.prefix(4).reduce(0) { UInt32($0) << 8 | UInt32($1) }
            rest = rest.dropFirst(4)
            guard UInt64(length) <= UInt64(rest.count) else { throw invalid("truncated field") }
            fields.append(rest.prefix(Int(length)))
            rest = rest.dropFirst(Int(length))
        }
        guard rest.isEmpty else { throw invalid("trailing bytes") }
        return fields
    }

    private static func integer(_ field: ArraySlice<UInt8>) throws -> UInt64 {
        guard field.count == 8 else { throw invalid("an integer must be 8 bytes") }
        return field.reduce(0) { $0 << 8 | UInt64($1) }
    }

    /// One character for each byte. A byte that is not ASCII gives one that no text may hold.
    private static func text(_ field: ArraySlice<UInt8>) -> String {
        String(String.UnicodeScalarView(field.map { Unicode.Scalar($0) }))
    }
}

/// The ids, and the messages of a batch. Each label is used for one kind of
/// message, so a signature made for one kind never verifies as another.
enum SealedMessages {
    static let refusalReasons = ["seal_window_closed", "hard_end_beyond_epoch"]

    /// The id of a managed or a Pool batch, from its header and encapsulation.
    static func batchId(header: [UInt8], enc: [UInt8]) throws -> String {
        let parsed = try SealedHeader(parsing: header)
        guard enc.count == parsed.suite.encapsulation else {
            throw SealedFormatError.invalidValue("enc does not have its suite's length")
        }
        let digest = try SealedCrypto.sha256(SealedBytes.canonical("id", header, enc))
        return (parsed.pool == nil ? "batch_" : "batch_pool_") + SealedBytes.hex(digest.prefix(16))
    }

    /// The id of a sealing key: the first 16 bytes of the hash of its suite and public half.
    static func keyId(_ suite: SealedSuite, _ publicKey: [UInt8]) throws -> String {
        let named = SealedBytes.labelled("key-id", [SealedBytes.utf8(suite.rawValue), publicKey])
        return SealedBytes.hex(try SealedCrypto.sha256(named).prefix(16))
    }

    /// The additional data of the request at `index`, which is below the most that a batch holds.
    static func item(_ index: Int) throws -> [UInt8] {
        guard 0..<SealedLimits.requests ~= index else {
            throw SealedFormatError.invalidValue("the index of a request")
        }
        return SealedBytes.canonical("item", SealedBytes.u64(index))
    }

    private static func hash(_ headerHash: String) throws -> [UInt8] {
        let digits = try SealedForm.hex(headerHash, "header hash", digits: 64)
        return SealedBytes.unhex(digits.utf8) ?? []
    }

    private static func id(_ batchId: String) throws -> [UInt8] {
        SealedBytes.utf8(try SealedForm.batchId(batchId))
    }

    static func receipt(_ batchId: String, _ headerHash: String) throws -> [UInt8] {
        SealedBytes.canonical("receipt", try id(batchId), try hash(headerHash))
    }

    static func refusal(_ batchId: String, _ headerHash: String, reason: String) throws -> [UInt8] {
        guard refusalReasons.contains(reason) else { throw SealedFormatError.invalidValue("refusal reason") }
        return SealedBytes.canonical("refusal", try id(batchId), try hash(headerHash), SealedBytes.utf8(reason))
    }

    static func detailInfo(_ batchId: String, _ headerHash: String) throws -> [UInt8] {
        SealedBytes.canonical("create-error", try id(batchId), try hash(headerHash))
    }

    static func detail(_ batchId: String, _ headerHash: String, enc: [UInt8], ciphertext: [UInt8]) throws -> [UInt8] {
        SealedBytes.canonical(
            "create-error-sig", try id(batchId), try hash(headerHash),
            try SealedCrypto.sha256(enc), try SealedCrypto.sha256(ciphertext))
    }

    /// Where an answer belongs: the batch, the index, the count and the run.
    struct Place: Sendable {
        let batchId: String
        let headerHash: String
        let index: Int
        let count: Int
        let run: String
    }

    static func answerInfo(_ place: Place) throws -> [UInt8] {
        SealedBytes.canonical(
            "answer", try id(place.batchId), try hash(place.headerHash),
            SealedBytes.u64(place.index), SealedBytes.u64(place.count), SealedBytes.utf8(place.run))
    }

    static func answer(_ place: Place, enc: [UInt8], ciphertext: [UInt8]) throws -> [UInt8] {
        SealedBytes.canonical(
            "answer-sig", try id(place.batchId), try hash(place.headerHash),
            SealedBytes.u64(place.index), SealedBytes.u64(place.count), SealedBytes.utf8(place.run),
            try SealedCrypto.sha256(enc), try SealedCrypto.sha256(ciphertext))
    }

    /// The signature of a summary covers its stored bytes without the `sig` member.
    static func summary(_ batchId: String, _ summary: [UInt8]) throws -> [UInt8] {
        SealedBytes.canonical("final", try id(batchId), try SealedCrypto.sha256(try unsigned(summary)))
    }

    /// The bytes before the one `,"sig":`, and the closing brace.
    static func unsigned(_ summary: [UInt8]) throws -> [UInt8] {
        let member = SealedBytes.utf8(",\"sig\":")
        var found: Int?
        for place in summary.indices where summary[place] == member[0] && summary[place...].starts(with: member) {
            guard found == nil else { throw SealedFormatError.invalidValue("the summary's sig field") }
            found = place
        }
        guard let found else { throw SealedFormatError.invalidValue("the summary's sig field") }
        return summary[..<found] + [UInt8(ascii: "}")]
    }
}
