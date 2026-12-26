import Foundation

// The job file of an encrypted batch: one JSON file that holds everything
// needed to fetch, check and open the batch's answers. It is the same file in
// every client of encrypted batches.
//
// The result key's private half is `private_seed`, 32 bytes in the clear. It is
// as secret as the answers, and it never goes into an error or a log. A result
// key that is kept elsewhere is named by `external` instead.
//
// The body file beside it holds the exact bytes of the create, so that a create
// whose outcome is not known can be sent again byte for byte.

/// A job file's content.
struct SealedJobRecord: Sendable, Equatable, ContentNotShown {
    static let version: Int64 = 1

    /// The result key's private half: its seed, or the name of a key that is kept elsewhere.
    enum Holder: Sendable, Equatable, ContentNotShown {
        case seed([UInt8])
        case external(SealedText)
    }

    struct Epoch: Sendable, Equatable {
        var id: String
        var resultSigningKey: [UInt8]
        var sealNotAfter: Int64
        var openNotAfter: Int64
    }

    /// What a job made by sealing another job's requests again keeps of that
    /// job: enough to read its batch and check the answer, and nothing of its
    /// result key.
    struct Replaces: Sendable, Equatable {
        var batchId: String
        var header: [UInt8]
        var enc: [UInt8]
        var epochId: String
        var resultSigningKey: [UInt8]
        var jobFile: SealedText
    }

    var batchId: String
    var endpoint: String
    var model: String
    var count: Int
    var header: [UInt8]
    var enc: [UInt8]
    var resultSuite: SealedSuite
    var resultPublic: [UInt8]
    var holder: Holder
    var epoch: Epoch
    var evidence: SealedKeyEvidence
    var state: SealedBatchState
    /// The name of the body file.
    var body: SealedText?
    /// The epoch's receipt, in base64.
    var receipt: String?
    /// The epoch's signed refusal in its one spelling, in base64.
    var refusal: String?
    var replaces: Replaces?
    var customIds: [SealedText]?

    /// The batch as the client holds it, from this file and nothing else.
    func view() throws -> SealedBatchView {
        try SealedBatchView(header: header, enc: enc, epoch: epoch.id, signingKey: epoch.resultSigningKey)
    }

    // MARK: - Writing

    /// Every client writes the file in ASCII, with the same escapes and the members in this order.
    func encoded() -> [UInt8] {
        var out = SealedMembers()
        out.add("v", number: Self.version)
        out.add("batch_id", batchId)
        out.add("endpoint", endpoint)
        out.add("model", model)
        out.add("count", number: Int64(count))
        out.add("header", base64: header)
        out.add("enc", base64: enc)
        out.add("result_key") { key in
            key.add("suite", resultSuite.rawValue)
            key.add("public_key", base64: resultPublic)
            switch holder {
            case .seed(let seed): key.add("private_seed", base64: seed)
            case .external(let name): key.add("external", name)
            }
        }
        out.add("epoch") { held in
            held.add("id", epoch.id)
            held.add("result_signing_key", base64: epoch.resultSigningKey)
            held.add("seal_not_after", number: epoch.sealNotAfter)
            held.add("open_not_after", number: epoch.openNotAfter)
        }
        out.add("key_evidence") { kept in
            kept.add("document", base64: evidence.document)
            kept.add("att", evidence.att)
            kept.add("custody_list", base64: evidence.custodyList)
            kept.add("custody_bundle", base64: evidence.custodyBundle)
        }
        out.add("state", state.rawValue)
        if let body { out.add("body", body) }
        if let receipt { out.add("receipt", receipt) }
        if let refusal { out.add("refusal", refusal) }
        if let replaces {
            out.add("replaces") { other in
                other.add("batch_id", replaces.batchId)
                other.add("header", base64: replaces.header)
                other.add("enc", base64: replaces.enc)
                other.add("epoch") { held in
                    held.add("id", replaces.epochId)
                    held.add("result_signing_key", base64: replaces.resultSigningKey)
                }
                other.add("job_file", replaces.jobFile)
            }
        }
        if let customIds { out.add("custom_ids", list: customIds) }
        return out.closed()
    }

    /// The job file's bytes, read back before they are written: a job that
    /// would not open again as itself is refused here, before anything is
    /// written or sent.
    func checkedBytes() throws -> [UInt8] {
        let raw = encoded()
        let reopened: SealedJobRecord
        do {
            reopened = try SealedJobRecord(parsing: raw)
        } catch let error as SealedJobFileError {
            throw SealedJobFileError(
                "the job file would not reopen (\(error.message)); it is not written", reason: error.reason)
        }
        guard reopened == self else {
            throw Self.refused("the job file would not reopen as it was written; it is not written")
        }
        return raw
    }
}

// MARK: - Reading

extension SealedJobRecord {
    fileprivate static func refused(_ message: String, _ reason: String = "job_file_invalid") -> SealedJobFileError {
        SealedJobFileError(message, reason: reason)
    }

    fileprivate static func mismatch(_ message: String) -> SealedJobFileError {
        refused(message, "job_file_mismatch")
    }

    /// A job file, checked to hold together: the id is the hash of the header
    /// and `enc`; the endpoint, model, count and result key are the header's;
    /// the seed gives the public half; the epoch and the header's sealing key
    /// agree with the document in `key_evidence`; the state agrees with `body`,
    /// `receipt` and `refusal`, whose signatures verify; `replaces` names
    /// another batch. As in ordinary JSON, the last of a repeated member counts.
    init(parsing raw: [UInt8]) throws {
        try self.init(raw, isChecked: true)
    }

    /// The members and their forms alone, which needs no cryptography.
    init(form raw: [UInt8]) throws {
        try self.init(raw, isChecked: false)
    }

    /// Each member is held against the earlier ones as soon as it is read, in
    /// the order of the other clients: of two faults all of them name the same.
    private init(_ raw: [UInt8], isChecked: Bool) throws {
        let value = try Self.object(raw)
        let top = try SealedJobMembers(
            value, "the job file",
            ["v", "batch_id", "endpoint", "model", "count", "header", "enc", "result_key", "epoch", "key_evidence",
             "state"],
            optional: ["body", "receipt", "refusal", "replaces", "custom_ids"])
        header = try top.bytes("header")
        enc = try top.bytes("enc")
        let parsed = isChecked ? try Self.parsed(header, enc) : nil
        guard let id = value["batch_id"]?.string else { throw Self.refused("batch_id must be a string") }
        if let parsed, !id.isSame(as: parsed.batchId) {
            throw Self.mismatch("batch_id is not the hash of the header and enc")
        }
        batchId = id.string
        (endpoint, model, count) = try Self.request(value, parsed?.header)
        (resultSuite, resultPublic, holder) = try Self.resultKey(value["result_key"], isChecked: isChecked)
        if let header = parsed?.header, resultSuite != header.resultSuite || resultPublic != header.resultPublic {
            throw Self.mismatch("the result key is not the header's")
        }
        epoch = try Self.epoch(value["epoch"])
        evidence = try Self.evidence(value["key_evidence"])
        if let parsed { try Self.check(epoch, evidence, parsed.header) }
        let states = [SealedBatchState.sealed, .accepted, .refused]
        guard let state = states.first(where: { value["state"]?.string?.isSame(as: $0.rawValue) == true }) else {
            throw Self.refused("state must be sealed, accepted or refused")
        }
        self.state = state
        body = try value["body"].map(Self.bareName)
        receipt = value["receipt"] == nil ? nil : SealedBytes.base64(try top.bytes("receipt", size: 64))
        refusal = value["refusal"] == nil ? nil : SealedBytes.base64(try top.bytes("refusal"))
        if isChecked { try checkState() }
        if let ids = value["custom_ids"] { customIds = try Self.customIds(ids, count) }
        if let other = value["replaces"] { replaces = try Self.replaces(other, of: isChecked ? batchId : nil) }
    }

    private static func object(_ raw: [UInt8]) throws -> SealedValue {
        guard raw.count <= SealedLimits.jobFile else { throw refused("the job file is too large") }
        guard SealedJSON.isUTF8(raw), let document = SealedJSON.read(raw) else {
            throw refused("the job file is not JSON")
        }
        let value = document.value
        guard value.isObject else { throw refused("the job file must be an object") }
        if let given = value["v"], given.spelledInteger != version {
            if let newer = given.spelledInteger, newer > version {
                throw refused(
                    "this job file is version \(newer), newer than this library's version \(version)",
                    "job_file_version")
            }
            throw refused("this library reads job files of version \(version)", "job_file_version")
        }
        return value
    }

    private static func parsed(_ header: [UInt8], _ enc: [UInt8]) throws -> (header: SealedHeader, batchId: String) {
        do {
            return (try SealedHeader(parsing: header), try SealedMessages.batchId(header: header, enc: enc))
        } catch let error as SealedFormatError {
            throw refused("the header or enc is not a sealed batch's: \(error.reason)")
        }
    }

    private static func request(
        _ value: SealedValue, _ header: SealedHeader?
    ) throws -> (endpoint: String, model: String, count: Int) {
        guard let endpoint = value["endpoint"]?.string, let model = value["model"]?.string,
              let count = value["count"]?.spelledInteger else { throw notARequest }
        // By their bytes: Swift calls some other letters equal to one of ASCII.
        if let header, !endpoint.isSame(as: header.endpoint) || !model.isSame(as: header.model) {
            throw notTheHeaders
        }
        return (endpoint.string, model.string, try narrowed(count, header: header?.count))
    }

    private static var notARequest: SealedJobFileError {
        refused("endpoint, model and count must be strings and a whole number")
    }

    private static var notTheHeaders: SealedJobFileError {
        mismatch("the endpoint, model or count is not the header's")
    }

    /// The number of requests, held against the header's before it is narrowed: an `Int` has 32 bits on a watch.
    static func narrowed<Count: FixedWidthInteger>(_ count: Int64, header: Count?) throws -> Count {
        if let header, count != Int64(clamping: header) { throw notTheHeaders }
        guard let narrowed = Count(exactly: count) else { throw notARequest }
        return narrowed
    }

    private static func bareName(_ value: SealedValue) throws -> SealedText {
        guard let name = value.string, !name.bytes.isEmpty, !name.isSame(as: "."), !name.isSame(as: ".."),
              !name.bytes.contains(where: { $0 == 0 || $0 == UInt8(ascii: "/") || $0 == UInt8(ascii: "\\") }) else {
            throw refused("body must be a bare file name beside the job file")
        }
        return name
    }

    private static func resultKey(
        _ value: SealedValue?, isChecked: Bool
    ) throws -> (SealedSuite, [UInt8], Holder) {
        let held = try SealedJobMembers(
            value, "result_key", ["suite", "public_key"], optional: ["private_seed", "external"])
        guard let name = value?["suite"]?.string, let suite = SealedSuite(rawValue: name.string) else {
            throw refused("result_key.suite is not a suite of sealed batches")
        }
        let publicKey = try held.bytes("public_key", size: suite.publicKey)
        guard (value?["private_seed"] == nil) != (value?["external"] == nil) else {
            throw refused("result_key holds exactly one of private_seed and external")
        }
        guard value?["external"] == nil else { return (suite, publicKey, .external(try held.text("external"))) }
        let seed = try held.bytes("private_seed", size: 32)
        guard try !isChecked || SealedRecipient.publicHalf(suite, seed: seed) == publicKey else {
            throw refused(
                "the job file's private_seed does not give its public_key; the file is refused",
                "job_file_seed_mismatch")
        }
        return (suite, publicKey, .seed(seed))
    }

    private static func epoch(_ value: SealedValue?) throws -> Epoch {
        let held = try SealedJobMembers(
            value, "epoch", ["id", "result_signing_key", "seal_not_after", "open_not_after"])
        return Epoch(
            id: try held.id("id"), resultSigningKey: try held.bytes("result_signing_key", size: 32),
            sealNotAfter: try held.whole("seal_not_after"), openNotAfter: try held.whole("open_not_after"))
    }

    private static func evidence(_ value: SealedValue?) throws -> SealedKeyEvidence {
        let kept = try SealedJobMembers(
            value, "key_evidence", ["document", "att", "custody_list", "custody_bundle"])
        return SealedKeyEvidence(
            document: try kept.bytes("document"), att: try kept.text("att"),
            custodyList: try kept.bytes("custody_list"), custodyBundle: try kept.bytes("custody_bundle"))
    }

    private static func customIds(_ value: SealedValue, _ count: Int) throws -> [SealedText] {
        let names = value.list?.compactMap(\.string) ?? []
        guard names.count == count, value.list?.count == count else {
            throw refused("custom_ids must be one string for each request")
        }
        return names
    }

    /// `batchId` is the batch of this job file, or nil when nothing is held against anything.
    private static func replaces(_ value: SealedValue, of batchId: String?) throws -> Replaces {
        let held = try SealedJobMembers(value, "replaces", ["batch_id", "header", "enc", "epoch", "job_file"])
        let header = try held.bytes("header")
        let enc = try held.bytes("enc")
        let named: String
        let other: String?
        do {
            other = batchId == nil ? nil : try SealedMessages.batchId(header: header, enc: enc)
            named = try SealedForm.batchId(value["batch_id"]?.string?.bytes ?? [])
        } catch is SealedFormatError {
            throw refused("replaces does not hold a sealed batch's header and enc")
        }
        guard other == nil || named == other else {
            throw mismatch("replaces.batch_id is not the hash of its header and enc")
        }
        guard named != batchId else { throw mismatch("replaces must not name this batch itself") }
        let epoch = try SealedJobMembers(value["epoch"], "replaces.epoch", ["id", "result_signing_key"])
        return Replaces(
            batchId: named, header: header, enc: enc, epochId: try epoch.id("id"),
            resultSigningKey: try epoch.bytes("result_signing_key", size: 32), jobFile: try held.text("job_file"))
    }

    private static func check(_ epoch: Epoch, _ evidence: SealedKeyEvidence, _ parsed: SealedHeader) throws {
        let document: SealingDocument
        do {
            document = try SealingDocument(parsing: evidence.document)
        } catch is SealingKeyError {
            throw refused("key_evidence.document is not a sealing-key document")
        }
        guard let named = document.epochs.first(where: { $0.epochId == epoch.id }) else {
            throw mismatch("epoch is not named in key_evidence.document")
        }
        guard named.resultSigningKey == epoch.resultSigningKey else {
            throw mismatch("epoch.result_signing_key is not key_evidence.document's")
        }
        guard named.sealNotAfter == epoch.sealNotAfter, named.openNotAfter == epoch.openNotAfter else {
            throw mismatch("epoch times are not key_evidence.document's")
        }
        let keys = named.keys.filter { $0.suite.isSame(as: parsed.suite.rawValue) && $0.keyId == parsed.keyId }
        guard !keys.isEmpty else { throw mismatch("the header's sealing key is not in the epoch") }
        for key in keys {
            guard key.publicKey.count == parsed.suite.publicKey,
                  try SealedMessages.keyId(parsed.suite, key.publicKey) == parsed.keyId else {
                throw mismatch("the epoch's sealing key does not match its key_id")
            }
        }
    }

    private func checkState() throws {
        let binding = try view().binding
        switch state {
        case .sealed:
            guard body != nil, receipt == nil, refusal == nil else {
                throw Self.refused("a sealed job file must hold body and neither receipt nor refusal")
            }
        case .accepted:
            guard body == nil, refusal == nil else {
                throw Self.refused("an accepted job file must not hold body or refusal")
            }
            guard let receipt else { return }
            do {
                _ = try SealedReply.storedReceipt(binding, receipt)
            } catch is SealedFormatError {
                throw Self.refused("receipt does not verify")
            }
        case .refused:
            guard body != nil, let refusal, receipt == nil else {
                throw Self.refused("a refused job file must hold body and refusal, and no receipt")
            }
            do {
                _ = try SealedReply.storedRefusal(binding, refusal)
            } catch let error as SealedFormatError {
                guard error.reason != "refusal_epoch" else { throw Self.mismatch("refusal names another epoch") }
                throw Self.refused("refusal is not a valid signed refusal for this batch in its one spelling")
            }
        }
    }
}

/// An object of a job file with its required and its other members, and no more.
private struct SealedJobMembers: ContentNotShown {
    private let value: SealedValue
    private let what: String

    init(_ value: SealedValue?, _ what: String, _ required: [String], optional: [String] = []) throws {
        guard let value, value.isObject else { throw SealedJobRecord.refused("\(what) must be an object") }
        let given = value.names
        let known = required + optional
        guard required.allSatisfy({ name in given.contains { $0.isSame(as: name) } }),
              given.allSatisfy({ name in known.contains { name.isSame(as: $0) } }) else {
            throw SealedJobRecord.refused(
                "\(what) must hold \(required.joined(separator: ", "))"
                    + (optional.isEmpty ? "" : " and may hold \(optional.joined(separator: ", "))"))
        }
        self.value = value
        self.what = what == "the job file" ? "" : what + "."
    }

    func text(_ name: String) throws -> SealedText {
        guard let text = value[name]?.string, !text.bytes.isEmpty else {
            throw SealedJobRecord.refused("\(what)\(name) must be a non-empty string")
        }
        return text
    }

    func whole(_ name: String) throws -> Int64 {
        guard let number = value[name]?.spelledInteger, number >= 0 else {
            throw SealedJobRecord.refused("\(what)\(name) must be a whole number")
        }
        return number
    }

    func id(_ name: String) throws -> String {
        guard let bytes = value[name]?.string?.bytes, let id = try? SealedForm.hex(bytes, name, digits: 32) else {
            throw SealedJobRecord.refused("\(what)\(name) must be 32 lowercase hex digits")
        }
        return id
    }

    func bytes(_ name: String, size: Int? = nil) throws -> [UInt8] {
        guard let text = value[name]?.string, let bytes = SealedBytes.unbase64(text.bytes) else {
            throw SealedJobRecord.refused("\(what)\(name) must be standard base64")
        }
        guard size == nil || bytes.count == size else {
            throw SealedJobRecord.refused("\(what)\(name) must be \(size ?? 0) bytes")
        }
        return bytes
    }
}

/// The members of an object as a job file has them: ASCII, compact, in the order given.
private struct SealedMembers: ContentNotShown {
    private var out: [UInt8] = [UInt8(ascii: "{")]

    private mutating func begin(_ name: String) {
        if out.count > 1 { out.append(UInt8(ascii: ",")) }
        out += "\"\(name)\":".utf8
    }

    mutating func add(_ name: String, _ text: SealedText) {
        begin(name)
        SealedJSON.quote(text, ascii: true, to: &out)
    }

    mutating func add(_ name: String, _ text: String) {
        add(name, SealedText(text))
    }

    mutating func add(_ name: String, base64 bytes: [UInt8]) {
        begin(name)
        out += "\"\(SealedBytes.base64(bytes))\"".utf8
    }

    mutating func add(_ name: String, number: Int64) {
        begin(name)
        out += String(number).utf8
    }

    mutating func add(_ name: String, list: [SealedText]) {
        begin(name)
        out.append(UInt8(ascii: "["))
        for (place, text) in list.enumerated() {
            if place > 0 { out.append(UInt8(ascii: ",")) }
            SealedJSON.quote(text, ascii: true, to: &out)
        }
        out.append(UInt8(ascii: "]"))
    }

    mutating func add(_ name: String, _ members: (inout SealedMembers) -> Void) {
        var inner = SealedMembers()
        members(&inner)
        begin(name)
        out += inner.closed()
    }

    func closed() -> [UInt8] {
        out + [UInt8(ascii: "}")]
    }
}
