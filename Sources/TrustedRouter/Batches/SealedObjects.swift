import Foundation

// The JSON objects of encrypted batches that are signed or stored. JSON is read
// in two ways, and they differ on purpose:
//
//   One spelling        The stored bytes of an object, read strictly: fields in
//                       their order and no others, no white space, no escape,
//                       integers in decimal, hex in lower case, base64 with its
//                       padding. A member given twice is refused.
//   An API answer       Ordinary JSON as stock parsers read it. The bytes must
//                       be valid UTF-8 without a byte order mark. Members come
//                       in any order, and of a member given twice the last
//                       counts. Only an object that the client hashes or
//                       verifies is written again, in its one spelling, and
//                       those are the bytes it checks.

/// Checks the values of an object and writes them in their one spelling.
struct SealedWriter {
    /// Take the members in any order, the last of a name, as an API answer has them.
    let anyOrder: Bool
    /// False counts the bytes and does not keep them: an answer can be large.
    var keeps = true
    private(set) var out: [UInt8] = []
    private(set) var count = 0

    init(anyOrder: Bool, keeps: Bool = true) {
        self.anyOrder = anyOrder
        self.keeps = keeps
    }

    mutating func append(_ bytes: some Collection<UInt8>) {
        count += bytes.count
        if keeps { out += bytes }
    }

    mutating func append(_ text: String) {
        append(text.utf8)
    }

    mutating func object(_ value: SealedValue, _ fields: [SealedField], _ what: String) throws {
        guard value.isObject else { throw SealedFormatError.invalidValue("\(what) must be an object") }
        let given = value.names
        let present = fields.filter { field in
            !field.isOptional || given.contains { $0.isSame(as: field.name) }
        }
        let fits: Bool
        if anyOrder {
            fits = given.allSatisfy { name in present.contains { name.isSame(as: $0.name) } }
                && present.allSatisfy { field in given.contains { $0.isSame(as: field.name) } }
        } else {
            fits = given.count == present.count && zip(given, present).allSatisfy { $0.isSame(as: $1.name) }
        }
        guard fits else {
            throw SealedFormatError("invalid_fields", "\(what) does not have exactly its fields in order")
        }
        for (place, field) in present.enumerated() {
            guard let member = value[field.name] else { throw SealedFormatError("invalid_fields", what) }
            append((place == 0 ? "{\"" : ",\"") + field.name + "\":")
            try field.write(member, "\(what).\(field.name)", &self)
        }
        append("}")
    }
}

/// One member of an object: its name, and its check, which writes it.
struct SealedField: Sendable {
    let name: String
    var isOptional = false
    let write: @Sendable (SealedValue, String, inout SealedWriter) throws -> Void

    static func version(_ name: String) -> SealedField {
        SealedField(name: name) { value, what, writer in
            guard value.wholeNumber == 1 else { throw SealedFormatError.invalidValue("\(what) must be 1") }
            writer.append("1")
        }
    }

    static func integer(_ name: String, from minimum: Int64 = 0) -> SealedField {
        SealedField(name: name) { value, what, writer in
            guard let number = value.wholeNumber, minimum...SealedLimits.maxInteger ~= number else {
                throw SealedFormatError.invalidValue("\(what) must be an integer from \(minimum) to 2^53")
            }
            writer.append(String(number))
        }
    }

    static func flag(_ name: String) -> SealedField {
        SealedField(name: name) { value, what, writer in
            guard let flag = value.bool else {
                throw SealedFormatError.invalidValue("\(what) must be true or false")
            }
            writer.append(flag ? "true" : "false")
        }
    }

    /// A string whose check gives it back as it is written, without an escape.
    private static func string(
        _ name: String, _ check: @escaping @Sendable (ArraySlice<UInt8>, String) throws -> Void
    ) -> SealedField {
        SealedField(name: name) { value, what, writer in
            guard let bytes = value.string?.bytes else {
                throw SealedFormatError.invalidValue("\(what) must be a string")
            }
            try check(bytes, what)
            writer.append("\"")
            writer.append(bytes)
            writer.append("\"")
        }
    }

    static func hex(_ name: String, digits: Int) -> SealedField {
        string(name) { _ = try SealedForm.hex($0, $1, digits: digits) }
    }

    static func base64(_ name: String, _ fits: @escaping @Sendable (Int) -> Bool) -> SealedField {
        string(name) { bytes, what in
            guard fits(try SealedForm.base64(bytes, what).count) else {
                throw SealedFormatError.invalidValue("\(what) has the wrong length")
            }
        }
    }

    static func oneOf(_ name: String, _ values: [String]) -> SealedField {
        string(name) { bytes, what in
            guard values.contains(where: { bytes.elementsEqual($0.utf8) }) else {
                throw SealedFormatError.invalidValue("\(what) is not one of its values")
            }
        }
    }

    static func batchId(_ name: String) -> SealedField {
        string(name) { _ = try SealedForm.batchId($0, $1) }
    }

    static func run(_ name: String, allowEmpty: Bool) -> SealedField {
        string(name) { _ = try SealedForm.run($0, $1, allowEmpty: allowEmpty) }
    }

    static func items(_ name: String) -> SealedField {
        string(name) { bytes, _ in _ = try SealedForm.keptItems(bytes) }
    }

    static func object(_ name: String, _ members: [SealedField]) -> SealedField {
        SealedField(name: name) { value, what, writer in try writer.object(value, members, what) }
    }

    /// A list of objects that may be absent and is not empty.
    static func list(_ name: String, _ members: [SealedField]) -> SealedField {
        SealedField(name: name, isOptional: true) { value, what, writer in
            guard let entries = value.list, !entries.isEmpty else {
                throw SealedFormatError.invalidValue("\(what) must be a list")
            }
            for (place, entry) in entries.enumerated() {
                writer.append(place == 0 ? "[" : ",")
                try writer.object(entry, members, "\(what)[\(place)]")
            }
            writer.append("]")
        }
    }

    static func signature(_ name: String) -> SealedField {
        base64(name) { $0 == 64 }
    }

    static func encapsulation(_ name: String) -> SealedField {
        base64(name) { length in SealedSuite.allCases.contains { $0.encapsulation == length } }
    }

    static func ciphertext(_ name: String) -> SealedField {
        base64(name) { $0 >= SealedLimits.ciphertext }
    }

    static func suite(_ name: String) -> SealedField {
        oneOf(name, SealedSuite.allCases.map(\.rawValue))
    }
}

/// An object that is signed or stored: its fields, its size and the rules between its fields.
struct SealedSchema: Sendable {
    let what: String
    let limit: Int
    let fields: [SealedField]
    var rules: @Sendable (SealedValue) throws -> Void = { _ in }

    static let sealBlock = SealedSchema(
        what: "seal", limit: 4096,
        fields: [
            .version("v"), .suite("suite"), .hex("key_id", digits: 32), .encapsulation("enc"),
            .hex("seal_id", digits: 32),
            .object("result_key", [
                .suite("suite"),
                .base64("public_key") { length in SealedSuite.allCases.contains { $0.publicKey == length } }
            ]),
            .integer("count", from: 1)
        ],
        rules: { value in _ = try SealBlock(checked: value) })

    /// The `seal` object in the API's answers.
    static let apiSeal = SealedSchema(
        what: "seal", limit: 4096,
        fields: [.hex("epoch", digits: 32), .hex("header_hash", digits: 64), .signature("receipt")])

    static let signedRefusal = SealedSchema(
        what: "signed refusal", limit: 4096,
        fields: [
            .batchId("batch_id"), .hex("epoch", digits: 32), .oneOf("reason", SealedMessages.refusalReasons),
            .signature("sig")
        ])

    static let sealedDetail = SealedSchema(
        what: "detail", limit: SealedLimits.detail,
        fields: [.encapsulation("enc"), .ciphertext("ciphertext"), .signature("sig")])

    static let returnedAnswer = SealedSchema(
        what: "answer", limit: SealedLimits.answer,
        fields: [
            .integer("index"), .run("run", allowEmpty: true), .encapsulation("enc"), .ciphertext("ciphertext"),
            .signature("sig")
        ])

    static let finalSummary = SealedSchema(
        what: "summary", limit: SealedLimits.summary,
        fields: [
            .version("v"), .batchId("batch_id"), .hex("header_hash", digits: 64), .hex("epoch", digits: 32),
            .oneOf("status", SealedBatchSummary.Status.allCases.map(\.rawValue)),
            .integer("count"), .integer("completed"), .integer("failed"),
            .integer("created_at"), .integer("finalized_at"), .integer("ended_at"),
            .object("usage", [
                .integer("prompt_tokens"), .integer("completion_tokens"), .integer("cost_microdollars"),
                .flag("is_byok")
            ]),
            .list("kept", [.run("run", allowEmpty: false), .items("items")]),
            .signature("sig")
        ],
        rules: { value in
            guard try value.checkedInteger("ended_at") <= value.checkedInteger("finalized_at") else {
                throw SealedFormatError.invalidValue("ended_at is later than finalized_at")
            }
            let kept = value["kept"]?.list
            guard SealedForm.isPoolBatch(try value.checkedString("batch_id")) == (kept != nil) else {
                throw SealedFormatError.invalidValue("kept is present exactly for a Pool job")
            }
            var runs: Set<String> = []
            // The record's order: by the first index that each entry names.
            var previous: Int64 = -1
            for entry in kept ?? [] {
                guard runs.insert(try entry.checkedString("run")).inserted else {
                    throw SealedFormatError.invalidValue("kept names a run twice")
                }
                let items = SealedBytes.utf8(try entry.checkedString("items"))
                guard let first = try SealedForm.keptItems(items[...]).first?.lowerBound, first > previous else {
                    throw SealedFormatError.invalidValue("kept is not in the order of each first index")
                }
                previous = first
            }
        })

    private func tooLarge() -> SealedFormatError {
        SealedFormatError("too_large", "\(what) exceeds \(limit) bytes")
    }

    /// Stored bytes in their one spelling: the size first, then the spelling and the values.
    func read(_ raw: [UInt8]) throws -> SealedValue {
        guard raw.count <= limit else { throw tooLarge() }
        guard raw.allSatisfy({ $0 < 0x80 }) else {
            throw SealedFormatError("not_one_spelling", "\(what) holds a byte that is not ASCII")
        }
        guard let document = SealedJSON.read(raw) else { throw SealedFormatError("not_json", what) }
        guard !document.repeatsAName else {
            throw SealedFormatError("duplicate_field", "a member's name appears twice")
        }
        var writer = SealedWriter(anyOrder: false)
        try writer.object(document.value, fields, what)
        try rules(document.value)
        // Values that passed their checks never need an escape, and their
        // numbers are whole, so this is the one spelling.
        guard writer.out == raw else { throw SealedFormatError("not_one_spelling", what) }
        return document.value
    }

    /// An object taken from an API answer, checked and written again in its one
    /// spelling. Without `withRules` only the fields are checked: the rules
    /// between them, and the size, are left to the check that reads the bytes.
    func rebuild(_ value: SealedValue, withRules: Bool = true) throws -> [UInt8] {
        var writer = SealedWriter(anyOrder: true)
        try writer.object(value, fields, what)
        guard withRules else { return writer.out }
        guard writer.out.count <= limit else { throw tooLarge() }
        guard let document = SealedJSON.read(writer.out) else { throw SealedFormatError("not_json", what) }
        try rules(document.value)
        return writer.out
    }
}

extension SealedValue {
    /// The members of an object that a schema has checked. A member that is not
    /// there is refused here too, so no reader has to trust another one.
    func checkedString(_ name: String) throws -> String {
        guard let text = self[name]?.string else { throw SealedFormatError.invalidValue(name) }
        return text.string
    }

    func checkedInteger(_ name: String) throws -> Int64 {
        guard let number = self[name]?.wholeNumber else { throw SealedFormatError.invalidValue(name) }
        return number
    }

    func checkedBytes(_ name: String) throws -> [UInt8] {
        try SealedForm.base64(self[name]?.string?.bytes ?? [], name)
    }
}

/// The `seal` block of a create.
struct SealBlock: Sendable, Equatable {
    let suite: SealedSuite
    let keyId: String
    let enc: [UInt8]
    let sealId: [UInt8]
    let resultSuite: SealedSuite
    let resultPublic: [UInt8]
    let count: Int64

    fileprivate init(checked value: SealedValue) throws {
        guard let result = value["result_key"] else { throw SealedFormatError.invalidValue("seal.result_key") }
        suite = try SealedSuite.named(value.checkedString("suite"))
        keyId = try value.checkedString("key_id")
        enc = try value.checkedBytes("enc")
        sealId = SealedBytes.unhex(try value.checkedString("seal_id").utf8) ?? []
        resultSuite = try SealedSuite.named(result.checkedString("suite"))
        resultPublic = try result.checkedBytes("public_key")
        count = try value.checkedInteger("count")
        guard enc.count == suite.encapsulation else {
            throw SealedFormatError.invalidValue("seal.enc does not have its suite's length")
        }
        guard resultPublic.count == resultSuite.publicKey else {
            throw SealedFormatError.invalidValue("seal.result_key.public_key does not have its suite's length")
        }
    }

    init(parsing raw: [UInt8]) throws {
        try self.init(checked: SealedSchema.sealBlock.read(raw))
    }
}

// MARK: - Answers of the API

/// An answer as a read returns it, its members checked for their form.
struct SealedReturnedAnswer: Sendable, Equatable {
    var index: Int64
    var run: String
    var enc: [UInt8]
    var ciphertext: [UInt8]
    var sig: [UInt8]
}

enum SealedAnswers {
    /// An API answer: its size first when it has a limit, then its bytes, then ordinary JSON.
    static func read(_ raw: [UInt8], limit: Int?, _ what: String) throws -> SealedValue {
        if let limit, raw.count > limit {
            throw SealedFormatError("too_large", "\(what) exceeds \(limit) bytes")
        }
        guard raw.count <= SealedJSON.maxText else {
            throw SealedFormatError("too_large", "\(what) is larger than this library reads")
        }
        guard SealedJSON.isUTF8(raw) else { throw SealedFormatError("not_utf8", what) }
        guard !raw.starts(with: [0xEF, 0xBB, 0xBF]) else { throw SealedFormatError("byte_order_mark", what) }
        guard let document = SealedJSON.read(raw) else { throw SealedFormatError("not_json", what) }
        return document.value
    }

    /// `error.code` of an error answer, when it is a string.
    static func errorCode(_ document: SealedValue) -> String? {
        document["error"]?["code"]?.string?.string
    }

    private static func errorMember(
        _ raw: [UInt8], limit: Int, code: String, _ name: String, _ schema: SealedSchema, reason: String
    ) throws -> [UInt8] {
        let document = try read(raw, limit: limit, reason.replacingOccurrences(of: "_", with: " "))
        guard errorCode(document) == code, let member = document["error"]?[name] else {
            throw SealedFormatError(reason, "not the body of \(code)")
        }
        return try schema.rebuild(member)
    }

    /// The signed refusal of a `409 sealing_key_expired` body, in its one spelling.
    static func refusal(_ raw: [UInt8]) throws -> [UInt8] {
        try errorMember(
            raw, limit: SealedLimits.refusalAnswer, code: "sealing_key_expired", "refusal", .signedRefusal,
            reason: "refusal_answer")
    }

    /// The sealed detail of a `400 sealed_request_rejected` body, in its one spelling.
    static func detail(_ raw: [UInt8]) throws -> [UInt8] {
        try errorMember(
            raw, limit: SealedLimits.rejectedAnswer, code: "sealed_request_rejected", "detail", .sealedDetail,
            reason: "rejected_answer")
    }

    private static func requireSealed(_ document: SealedValue) throws {
        guard document["sealed"]?.bool == true else {
            throw SealedFormatError("not_sealed", "the answer does not say that the batch is sealed")
        }
    }

    /// The `seal` object of a batch object of this id (the reply to a create, a
    /// read of a running job, a stored receipt handed on), in its one spelling.
    static func seal(_ document: SealedValue, batchId: String) throws -> [UInt8] {
        guard document["id"]?.string?.isSame(as: batchId) == true else {
            throw SealedFormatError("receipt_batch_id", "not an answer about this batch")
        }
        try requireSealed(document)
        guard let seal = document["seal"] else { throw SealedFormatError.invalidValue("seal must be an object") }
        return try SealedSchema.apiSeal.rebuild(seal)
    }

    /// The `final` summary of a read, in its one spelling. Its rules and size are left to check 1.
    static func summary(_ document: SealedValue) throws -> [UInt8] {
        guard document.isObject else { throw SealedFormatError("read_answer", "not a read of a batch") }
        try requireSealed(document)
        guard let final = document["final"], final.isObject else { throw SealedFormatError("read_answer", "final") }
        return try SealedSchema.finalSummary.rebuild(final, withRules: false)
    }

    /// One element of `results`. The signature covers the hashes of the decoded
    /// members, so an answer, which can be large, is checked and measured here
    /// and not written again.
    static func answer(_ value: SealedValue, limit: Int = SealedLimits.answer) throws -> SealedReturnedAnswer {
        let schema = SealedSchema.returnedAnswer
        var writer = SealedWriter(anyOrder: true, keeps: false)
        try writer.object(value, schema.fields, schema.what)
        guard writer.count <= limit else {
            throw SealedFormatError("too_large", "\(schema.what) exceeds \(limit) bytes")
        }
        return SealedReturnedAnswer(
            index: try value.checkedInteger("index"), run: try value.checkedString("run"),
            enc: try value.checkedBytes("enc"), ciphertext: try value.checkedBytes("ciphertext"),
            sig: try value.checkedBytes("sig"))
    }

    /// The summary, in its one spelling, and the answers of a read of a finished job.
    static func finished(_ document: SealedValue) throws -> (summary: [UInt8], answers: [SealedReturnedAnswer]) {
        let final = try summary(document)
        guard let results = document["results"]?.list else {
            throw SealedFormatError("read_answer", "final and results")
        }
        return (final, try results.map { try answer($0) })
    }

    // MARK: - The plaintext of a validation error's detail

    struct Detail: Sendable, Equatable {
        let index: Int
        let rule: String
        let message: String
    }

    /// Ordinary JSON, not in one spelling. Members that it does not know are ignored.
    static func detailPlaintext(_ raw: [UInt8], count: Int) throws -> Detail {
        let value = try read(raw, limit: SealedLimits.detailPlaintext, "detail plaintext")
        guard value.isObject else { throw SealedFormatError.invalidValue("detail plaintext must be an object") }
        for name in ["index", "rule", "message"] where value[name] == nil {
            throw SealedFormatError("invalid_fields", "detail plaintext lacks \(name)")
        }
        guard let index = value["index"]?.wholeNumber, 0..<Int64(count) ~= index else {
            throw SealedFormatError.invalidValue("detail index")
        }
        guard let rule = value["rule"]?.string, 1...64 ~= rule.bytes.count, rule.bytes.allSatisfy({ byte in
            UInt8(ascii: "a")...UInt8(ascii: "z") ~= byte || 0x30...0x39 ~= byte || byte == UInt8(ascii: "_")
        }) else { throw SealedFormatError.invalidValue("detail rule") }
        guard let message = value["message"]?.string else { throw SealedFormatError.invalidValue("detail message") }
        guard message.utf8.count <= SealedLimits.detailMessage else {
            throw SealedFormatError.invalidValue("detail message is longer than 4096 bytes")
        }
        return Detail(index: Int(index), rule: rule.string, message: message.string)
    }
}
