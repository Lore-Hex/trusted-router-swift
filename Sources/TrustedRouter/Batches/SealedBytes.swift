import Foundation

// The smallest parts of the byte formats: lengths, hexadecimal, base64 and the
// forms that a text, an id and a run's name may have. Nothing here traps on any
// input, and no error quotes what it refuses.

/// The bounds of every object and text, checked before memory is taken for it.
enum SealedLimits {
    static let maxInteger: Int64 = 1 << 53
    static let requests = 50_000
    static let body = 10 * 1024 * 1024
    static let header = 4096
    static let endpoint = 256
    static let model = 1024
    static let poolText = 128
    static let createReply = 64 * 1024
    static let handedOn = 4096
    static let refusalAnswer = 4096
    static let detail = 16 * 1024
    static let detailPlaintext = 8 * 1024
    static let detailMessage = 4096
    /// The body of 400 sealed_request_rejected: the detail and the 54 bytes around it.
    static let rejectedAnswer = detail + 54
    /// The tag of AES-GCM and one byte.
    static let ciphertext = 17
    static let answer = 256 * 1024 * 1024
    static let summary = 4 * 1024 * 1024
    /// The answer of `GET /sealing-key`.
    static let envelope = 1024 * 1024
    static let jobFile = 64 * 1024 * 1024
}

/// The two suites. This client seals and opens with the first one only.
enum SealedSuite: String, Sendable, CaseIterable {
    case x25519 = "x25519-hkdf-sha256-aes-256-gcm"
    case xwing = "xwing-hkdf-sha256-aes-256-gcm"

    /// The bytes of an encapsulation.
    var encapsulation: Int { self == .x25519 ? 32 : 1120 }
    /// The bytes of a public key.
    var publicKey: Int { self == .x25519 ? 32 : 1216 }

    static func named(_ name: String) throws -> SealedSuite {
        guard let suite = SealedSuite(rawValue: name) else {
            throw SealedFormatError("unknown_suite", "not a suite of sealed batches")
        }
        return suite
    }
}

enum SealedBytes {
    static let hexDigits = Array("0123456789abcdef".utf8)
    private static let base64Digits = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8)
    /// The value of each byte in base64, 255 for one that is not in its alphabet.
    static let base64Values: [UInt8] = {
        var values = [UInt8](repeating: 255, count: 256)
        for (value, digit) in base64Digits.enumerated() { values[Int(digit)] = UInt8(truncatingIfNeeded: value) }
        return values
    }()

    static func hex(_ bytes: some Sequence<UInt8>) -> String {
        var out: [UInt8] = []
        for byte in bytes { out += [hexDigits[Int(byte >> 4)], hexDigits[Int(byte & 0xF)]] }
        return SealedBytes.string(out)
    }

    /// The bytes of lower-case hexadecimal, or nil.
    static func unhex(_ text: some Collection<UInt8>) -> [UInt8]? {
        guard text.count % 2 == 0 else { return nil }
        var out: [UInt8] = []
        out.reserveCapacity(text.count / 2)
        var high: UInt8?
        for digit in text {
            guard let value = hexDigits.firstIndex(of: digit) else { return nil }
            if let first = high {
                out.append(first << 4 | UInt8(truncatingIfNeeded: value))
                high = nil
            } else {
                high = UInt8(truncatingIfNeeded: value)
            }
        }
        return out
    }

    static func base64(_ bytes: [UInt8]) -> String {
        Data(bytes).base64EncodedString()
    }

    /// Standard base64 with its padding, in the one spelling of its bytes, or nil.
    static func unbase64(_ text: ArraySlice<UInt8>) -> [UInt8]? {
        guard !text.isEmpty, text.count % 4 == 0 else { return nil }
        let equals = UInt8(ascii: "=")
        let padding = text[text.endIndex - 1] != equals ? 0 : text[text.endIndex - 2] != equals ? 1 : 2
        return digits(text.dropLast(padding))
    }

    static func unbase64(_ text: String) -> [UInt8]? {
        unbase64(ArraySlice(text.utf8))
    }

    /// Base64url without padding, as a token and a key set have it, or nil.
    static func unbase64url(_ text: ArraySlice<UInt8>) -> [UInt8]? {
        guard !text.isEmpty, text.count % 4 != 1 else { return nil }
        var standard: [UInt8] = []
        standard.reserveCapacity(text.count)
        for byte in text {
            switch byte {
            case UInt8(ascii: "-"): standard.append(UInt8(ascii: "+"))
            case UInt8(ascii: "_"): standard.append(UInt8(ascii: "/"))
            case UInt8(ascii: "+"), UInt8(ascii: "/"): return nil
            default: standard.append(byte)
            }
        }
        return digits(ArraySlice(standard))
    }

    private static func digits(_ text: ArraySlice<UInt8>) -> [UInt8]? {
        var out: [UInt8] = []
        out.reserveCapacity(text.count / 4 * 3 + 2)
        var bits: UInt32 = 0
        var held: UInt32 = 0
        for digit in text {
            let value = base64Values[Int(digit)]
            guard value < 64 else { return nil }
            bits = bits << 6 | UInt32(value)
            held += 6
            if held >= 8 {
                held -= 8
                out.append(UInt8(truncatingIfNeeded: bits >> held))
                bits &= 1 << held - 1
            }
        }
        // What is left over is zero in the one spelling.
        return bits == 0 ? out : nil
    }

    static func utf8(_ text: String) -> [UInt8] {
        Array(text.utf8)
    }

    /// The text of these bytes. What is not UTF-8 in them is shown as U+FFFD:
    /// a caller that has to refuse it asks `SealedJSON.isUTF8` first.
    static func string(_ bytes: some Collection<UInt8>) -> String {
        // Invariant: showing a text never fails, and no check rests on this conversion.
        // swiftlint:disable:next optional_data_string_conversion
        String(decoding: bytes, as: UTF8.self)
    }

    /// 8 bytes, big-endian. No format holds a number below zero.
    static func u64(_ value: Int64) -> [UInt8] {
        let bits = UInt64(clamping: value)
        return stride(from: UInt64(56), through: 0, by: -8).map { UInt8(truncatingIfNeeded: bits >> $0) }
    }

    static func u64(_ value: Int) -> [UInt8] {
        u64(Int64(value))
    }

    static func u32(_ value: Int) -> [UInt8] {
        let bits = UInt32(clamping: value)
        return stride(from: UInt32(24), through: 0, by: -8).map { UInt8(truncatingIfNeeded: bits >> $0) }
    }

    /// ASCII(label) and a zero byte, then each field as its length in 32 bits and its bytes.
    static func labelled(_ label: String, _ fields: [[UInt8]]) -> [UInt8] {
        var out = utf8("trustedrouter-sealed-v1/" + label) + [0]
        for field in fields { out += u32(field.count) + field }
        return out
    }

    /// The structures of a batch have labels of their own.
    static func canonical(_ label: String, _ fields: [UInt8]...) -> [UInt8] {
        labelled("batch-" + label, fields)
    }
}

/// The forms that a text, an id or a run's name may have. `what` names the
/// place for the error's text.
enum SealedForm {
    /// Printable ASCII other than the quotation mark and the backslash.
    static func text(_ bytes: ArraySlice<UInt8>, _ what: String, limit: Int) throws -> String {
        guard !bytes.isEmpty else { throw SealedFormatError.invalidValue("\(what) must not be empty") }
        for byte in bytes where byte < 0x20 || byte > 0x7E || byte == UInt8(ascii: "\"") || byte == UInt8(ascii: "\\") {
            throw SealedFormatError.invalidValue("\(what) holds a character a text may not hold")
        }
        guard bytes.count <= limit else {
            throw SealedFormatError.invalidValue("\(what) is longer than \(limit) bytes")
        }
        return SealedBytes.string(bytes)
    }

    static func text(_ value: String, _ what: String, limit: Int) throws -> String {
        try text(ArraySlice(value.utf8), what, limit: limit)
    }

    static func hex(_ bytes: ArraySlice<UInt8>, _ what: String, digits: Int) throws -> String {
        guard bytes.count == digits, bytes.allSatisfy({ SealedBytes.hexDigits.contains($0) }) else {
            throw SealedFormatError.invalidValue("\(what) must be \(digits) lowercase hex digits")
        }
        return SealedBytes.string(bytes)
    }

    static func hex(_ value: String, _ what: String, digits: Int) throws -> String {
        try hex(ArraySlice(value.utf8), what, digits: digits)
    }

    static func base64(_ bytes: ArraySlice<UInt8>, _ what: String) throws -> [UInt8] {
        guard !bytes.isEmpty else { throw SealedFormatError.invalidValue("\(what) must be non-empty base64") }
        guard let decoded = SealedBytes.unbase64(bytes) else {
            throw SealedFormatError.invalidValue("\(what) is not canonical base64")
        }
        return decoded
    }

    static func base64(_ value: String, _ what: String) throws -> [UInt8] {
        try base64(ArraySlice(value.utf8), what)
    }

    /// `batch_` or, for a Pool order, `batch_pool_`, and 32 lower-case hexadecimal digits.
    static func batchId(_ bytes: ArraySlice<UInt8>, _ what: String = "batch_id") throws -> String {
        for prefix in ["batch_", "batch_pool_"] where bytes.starts(with: prefix.utf8) {
            let digits = bytes.dropFirst(prefix.utf8.count)
            if digits.count == 32, digits.allSatisfy({ SealedBytes.hexDigits.contains($0) }) {
                return SealedBytes.string(bytes)
            }
        }
        throw SealedFormatError.invalidValue("\(what) is not a well-formed batch id")
    }

    static func batchId(_ value: String, _ what: String = "batch_id") throws -> String {
        try batchId(ArraySlice(value.utf8), what)
    }

    static func isPoolBatch(_ batchId: String) -> Bool {
        batchId.utf8.starts(with: "batch_pool_".utf8)
    }

    /// Decimal digits without a leading zero that are at most `limit`, or nil.
    static func decimal(_ digits: ArraySlice<UInt8>, limit: Int64) -> Int64? {
        guard let first = digits.first, digits.count <= 19, digits.allSatisfy({ 0x30...0x39 ~= $0 }),
              first != 0x30 || digits.count == 1,
              let value = Int64(SealedBytes.string(digits)), value <= limit else { return nil }
        return value
    }

    /// A Pool run's name, `<generation>-<n>`. The answers of a managed job have the empty one.
    static func run(_ bytes: ArraySlice<UInt8>, _ what: String, allowEmpty: Bool) throws -> String {
        if bytes.isEmpty, allowEmpty { return "" }
        // Two numbers of 19 digits and a hyphen are 39 characters. A longer text is not even split.
        let parts = bytes.count > 39 ? [] : bytes.split(separator: UInt8(ascii: "-"), omittingEmptySubsequences: false)
        guard parts.count == 2, decimal(parts[0], limit: .max) != nil,
              let count = decimal(parts[1], limit: .max), count >= 1 else {
            throw SealedFormatError.invalidValue("\(what) is not a well-formed run name")
        }
        return SealedBytes.string(bytes)
    }

    /// `items` of a kept entry: ascending `a` or `a-b`, neither overlapping nor
    /// adjacent. Each range is handed on when it is read and none is collected:
    /// the text can be as long as an answer, and the first fault ends the work.
    static func keptItems(_ items: ArraySlice<UInt8>, _ take: (ClosedRange<Int64>) throws -> Void) throws {
        var rest = items
        var previous: Int64 = -2
        while true {
            // Two numbers of 16 digits and a hyphen are 33 characters. A longer part is no range.
            let part = rest.prefix(34).prefix { $0 != UInt8(ascii: ",") }
            let ends = part.split(separator: UInt8(ascii: "-"), omittingEmptySubsequences: false)
            guard ends.count <= 2, let first = ends.first.flatMap({ decimal($0, limit: 9_999_999_999_999_999) }),
                  let last = ends.last.flatMap({ decimal($0, limit: 9_999_999_999_999_999) }) else {
                throw SealedFormatError.invalidValue("kept items")
            }
            guard ends.count == 1 || first < last else { throw SealedFormatError.invalidValue("kept items range") }
            guard first > previous + 1 else { throw SealedFormatError.invalidValue("kept items order") }
            try take(first...last)
            previous = last
            rest = rest.dropFirst(part.count)
            guard !rest.isEmpty else { return }
            rest = rest.dropFirst() // The comma.
        }
    }

    /// The run that `kept` names for each index, each exactly once.
    static func keptRuns(_ kept: SealedValue?, count: Int) throws -> [String] {
        guard let entries = kept?.list else { throw SealedFormatError.invalidValue("kept must be a list") }
        var runs = [String?](repeating: nil, count: count)
        for entry in entries {
            guard entry.isObject else { throw SealedFormatError.invalidValue("kept entry") }
            let name = try run(entry["run"]?.string?.bytes ?? [], "kept run", allowEmpty: false)
            try keptItems(entry["items"]?.string?.bytes ?? []) { range in
                guard range.upperBound < Int64(count) else {
                    throw SealedFormatError.invalidValue("kept names an index beyond count")
                }
                for place in range {
                    let index = Int(place)
                    guard runs[index] == nil else { throw SealedFormatError.invalidValue("kept names an index twice") }
                    runs[index] = name
                }
            }
        }
        return try runs.map { name in
            guard let name else { throw SealedFormatError.invalidValue("kept does not name every index") }
            return name
        }
    }
}
