import Foundation

// The body of an encrypted create: written here when a batch is sealed, and
// read back from the disk, as the gateway reads it, before a stored one goes out.

/// The terms of a Pool order. An omitted one stays absent from the body. Only
/// the header writes out what that means.
struct SealedPoolAsSent: Sendable, Equatable {
    let maxPrice: String
    let finishWithin: String
    let onDeadline: String?
    let minPrivacy: String?

    /// Each term checked for its form.
    init(maxPrice: String, finishWithin: String, onDeadline: String?, minPrivacy: String?) throws {
        let checked = { (name: String, value: String) in
            try SealedForm.text(value, "pool.\(name)", limit: SealedLimits.poolText)
        }
        self.maxPrice = try checked("max_price", maxPrice)
        self.finishWithin = try checked("finish_within", finishWithin)
        self.onDeadline = try onDeadline.map { try checked("on_deadline", $0) }
        self.minPrivacy = try minPrivacy.map { try checked("min_privacy", $0) }
    }

    /// The `pool` member of a stored body.
    init(_ value: SealedValue) throws {
        guard value.isObject else { throw SealedFormatError.invalidValue("pool must be an object") }
        let known = ["max_price", "finish_within", "on_deadline", "min_privacy"]
        guard value.names.allSatisfy({ name in known.contains { name.isSame(as: $0) } }) else {
            throw SealedFormatError("invalid_fields", "pool has an unknown field")
        }
        let term = { (name: String) throws -> String? in
            guard let member = value[name] else { return nil }
            guard let text = member.string else {
                throw SealedFormatError.invalidValue("pool.\(name) must be a string")
            }
            return text.string
        }
        guard let price = try term("max_price") else {
            throw SealedFormatError("invalid_fields", "pool.max_price is required")
        }
        guard let finish = try term("finish_within") else {
            throw SealedFormatError("invalid_fields", "pool.finish_within is required")
        }
        try self.init(
            maxPrice: price, finishWithin: finish, onDeadline: try term("on_deadline"),
            minPrivacy: try term("min_privacy"))
    }

    var terms: SealedPoolTerms {
        SealedPoolTerms(
            maxPrice: maxPrice, finishWithin: finishWithin, onDeadline: onDeadline, minPrivacy: minPrivacy)
    }

    /// The terms were checked, so none of them needs an escape.
    var json: String {
        let given = [("max_price", maxPrice), ("finish_within", finishWithin),
                     ("on_deadline", onDeadline), ("min_privacy", minPrivacy)]
        return "{" + given.compactMap { name, value in value.map { "\"\(name)\":\"\($0)\"" } }
            .joined(separator: ",") + "}"
    }
}

/// One create from its header on: how many requests fit, and the body.
struct SealedCreateFrame: Sendable {
    let header: SealedHeader
    /// The header's canonical bytes, which are the `info` of the HPKE context.
    let info: [UInt8]
    private let pool: SealedPoolAsSent?

    init(_ header: SealedHeader, pool: SealedPoolAsSent?) throws {
        self.header = header
        self.pool = pool
        info = try header.encoded()
        guard header.pool == pool?.terms else { throw SealedFormatError.invalidValue("pool") }
    }

    /// The body up to its first request.
    private func beginning(enc: [UInt8]) throws -> [UInt8] {
        guard enc.count == header.suite.encapsulation else {
            throw SealedFormatError.invalidValue("enc does not have its suite's length")
        }
        // Every text was checked by the header, so none needs an escape.
        let result = "{\"suite\":\"\(header.resultSuite.rawValue)\""
            + ",\"public_key\":\"\(SealedBytes.base64(header.resultPublic))\"}"
        let seal = "{\"v\":1,\"suite\":\"\(header.suite.rawValue)\",\"key_id\":\"\(header.keyId)\""
            + ",\"enc\":\"\(SealedBytes.base64(enc))\",\"seal_id\":\"\(SealedBytes.hex(header.sealId))\""
            + ",\"result_key\":\(result),\"count\":\(header.count)}"
        guard seal.utf8.count <= SealedSchema.sealBlock.limit else {
            throw SealedFormatError("too_large", "seal exceeds \(SealedSchema.sealBlock.limit) bytes")
        }
        return SealedBytes.utf8("{\"endpoint\":\"\(header.endpoint)\",\"model\":\"\(header.model)\",\"seal\":" + seal
            + (pool.map { ",\"pool\":" + $0.json } ?? "") + ",\"requests\":[")
    }

    /// A request's base64 text, its quotation marks, and the comma before all but the first.
    private static func size(ofCiphertext bytes: Int, at index: Int) -> Int {
        (index == 0 ? 2 : 3) + (bytes + 2) / 3 * 4
    }

    /// Of requests of these sizes, before they are sealed, how many fit in a
    /// body, from the first. Every encapsulation has the same length.
    func fitting(_ sizes: [Int], limit: Int = SealedLimits.body) throws -> Int {
        var used = try beginning(enc: [UInt8](repeating: 0, count: header.suite.encapsulation)).count + 2
        for (index, size) in sizes.enumerated() {
            guard size <= limit else { return index }
            used += Self.size(ofCiphertext: size + SealedHPKE.tag, at: index)
            guard used <= limit else { return index }
        }
        return sizes.count
    }

    /// The batch's id and its body, from the encapsulation and each request's
    /// ciphertext, which `sealed` gives in order.
    func body(enc: [UInt8], sealed: (Int) throws -> [UInt8]) throws -> (batchId: String, body: [UInt8]) {
        var body = try beginning(enc: enc)
        for index in 0..<header.count {
            let ciphertext = try sealed(index)
            guard ciphertext.count >= SealedLimits.ciphertext,
                  body.count + Self.size(ofCiphertext: ciphertext.count, at: index) + 2 <= SealedLimits.body else {
                throw SealedFormatError("create_too_large", "the create exceeds 10 MiB", index: index)
            }
            body += (index == 0 ? "\"" : ",\"").utf8
            body += SealedBytes.base64(ciphertext).utf8
            body.append(UInt8(ascii: "\""))
        }
        body += "]}".utf8
        return (try SealedMessages.batchId(header: info, enc: enc), body)
    }
}

/// A create with a `seal` block, read as the gateway reads it: the fields in
/// their fixed order, the `seal` block in its one spelling, every request a
/// string without escapes. White space between the other tokens is allowed.
struct SealedCreateBody: Sendable {
    let endpoint: String
    let model: String
    let seal: SealBlock
    let pool: SealedPoolAsSent?
    let requests: [[UInt8]]

    init(parsing raw: [UInt8]) throws {
        guard raw.count <= SealedLimits.body else { throw SealedFormatError("create_too_large") }
        guard SealedJSON.isUTF8(raw), let document = SealedJSON.read(raw) else {
            throw SealedFormatError("create_not_json")
        }
        guard !document.repeatsAName else {
            throw SealedFormatError("duplicate_field", "a member's name appears twice")
        }
        let value = document.value
        let names = ["endpoint", "model", "seal"] + (value["pool"] == nil ? [] : ["pool"]) + ["requests"]
        guard value.isObject, value.names.count == names.count,
              zip(value.names, names).allSatisfy({ $0.isSame(as: $1) }), let entries = value["requests"]?.list else {
            throw SealedFormatError("create_fields", "endpoint, model, seal, pool if any, requests")
        }
        endpoint = try SealedForm.text(value["endpoint"]?.string?.bytes ?? [], "endpoint", limit: SealedLimits.endpoint)
        model = try SealedForm.text(value["model"]?.string?.bytes ?? [], "model", limit: SealedLimits.model)
        seal = try SealBlock(parsing: Array(value.spelling(of: "seal") ?? []))
        pool = try value["pool"].map { try SealedPoolAsSent($0) }
        guard value.spelling(of: "requests")?.contains(UInt8(ascii: "\\")) == false else {
            throw SealedFormatError("invalid_request", "a sealed request has no escapes")
        }
        guard 1...SealedLimits.requests ~= entries.count else {
            throw SealedFormatError("invalid_request", "the number of requests")
        }
        requests = try entries.enumerated().map { index, entry in
            guard let text = entry.string else {
                throw SealedFormatError(
                    "invalid_request", "with a seal block every request is a string", index: index)
            }
            guard let decoded = SealedBytes.unbase64(text.bytes), decoded.count >= SealedLimits.ciphertext else {
                throw SealedFormatError(
                    "invalid_request", "a sealed request is base64 of at least 17 bytes", index: index)
            }
            return decoded
        }
        guard seal.count == Int64(requests.count) else { throw SealedFormatError("count_mismatch") }
    }
}
