import Foundation

// DER, read strictly: tags of one byte, definite lengths in their shortest
// form, nothing past the end. Nothing here descends by itself: what is inside
// an element is read where a caller asks for it, so the depth is the caller's.

/// Why the proof of a signed list does not hold. A refusal says these words and
/// gives nothing of what was read.
struct SealedProofFailure: Error, Equatable {
    let rule: String

    init(_ rule: String) {
        self.rule = rule
    }

    static let der = SealedProofFailure("a certificate or a signature is not strict DER")
}

struct SealedDER {
    enum Tag {
        static let boolean: UInt8 = 0x01
        static let integer: UInt8 = 0x02
        static let bitString: UInt8 = 0x03
        static let octetString: UInt8 = 0x04
        static let objectIdentifier: UInt8 = 0x06
        static let utf8String: UInt8 = 0x0C
        static let utcTime: UInt8 = 0x17
        static let generalizedTime: UInt8 = 0x18
        static let sequence: UInt8 = 0x30
    }

    struct Element {
        let tag: UInt8
        /// The tag, the length and the content.
        let whole: ArraySlice<UInt8>
        let content: ArraySlice<UInt8>

        var inside: SealedDER { SealedDER(content) }
    }

    private var rest: ArraySlice<UInt8>

    init(_ bytes: ArraySlice<UInt8>) {
        rest = bytes
    }

    var isAtEnd: Bool { rest.isEmpty }

    /// The one element that these bytes are.
    static func only(_ bytes: ArraySlice<UInt8>, _ tag: UInt8) throws -> Element {
        var reader = SealedDER(bytes)
        let element = try reader.next(tag)
        try reader.end()
        return element
    }

    mutating func next() throws -> Element {
        var reading = rest
        // A tag of more than one byte is not in any form that is read here.
        guard let tag = reading.popFirst(), tag & 0x1F != 0x1F, let first = reading.popFirst() else {
            throw SealedProofFailure.der
        }
        var length = Int(first)
        if first >= 0x80 {
            // 0x80 alone would be the indefinite form. No input here reaches 16 MiB.
            let size = Int(first & 0x7F)
            guard (1...3).contains(size), reading.count >= size, reading.first != 0 else {
                throw SealedProofFailure.der
            }
            length = reading.prefix(size).reduce(0) { $0 << 8 | Int($1) }
            guard length >= 0x80 else { throw SealedProofFailure.der }
            reading = reading.dropFirst(size)
        }
        guard length <= reading.count else { throw SealedProofFailure.der }
        let whole = rest.prefix(rest.count - reading.count + length)
        let content = reading.prefix(length)
        rest = reading.dropFirst(length)
        return Element(tag: tag, whole: whole, content: content)
    }

    mutating func next(_ tag: UInt8) throws -> Element {
        let element = try next()
        guard element.tag == tag else { throw SealedProofFailure.der }
        return element
    }

    /// The next element if it has this tag. Another one stays where it is.
    mutating func next(ifTag tag: UInt8) throws -> Element? {
        rest.first == tag ? try next() : nil
    }

    func end() throws {
        guard isAtEnd else { throw SealedProofFailure.der }
    }

    static func encode(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        [tag] + DER.lengthPrefix(for: content.count) + content
    }
}

extension SealedDER.Element {
    /// TRUE. FALSE is every use's default here, and DER leaves a default out.
    func requireTrue() throws {
        guard content.elementsEqual([0xFF]) else { throw SealedProofFailure.der }
    }

    /// The bytes of an integer that is not below zero, in their shortest form.
    func unsigned() throws -> ArraySlice<UInt8> {
        guard let first = content.first, first < 0x80 else { throw SealedProofFailure.der }
        guard first == 0, content.count > 1 else { return content }
        let digits = content.dropFirst()
        // The zero before a number stands only where its first bit is set.
        guard let next = digits.first, next >= 0x80 else { throw SealedProofFailure.der }
        return digits
    }

    /// The bytes of a BIT STRING that has whole bytes.
    func wholeBytes() throws -> ArraySlice<UInt8> {
        guard content.first == 0 else { throw SealedProofFailure.der }
        return content.dropFirst()
    }

    /// A BIT STRING of named bits, which DER cuts after the last one that is set.
    func namedBits() throws -> ArraySlice<UInt8> {
        guard let unused = content.first, let last = content.last, content.count > 1, unused < 8,
              last.trailingZeroBitCount == Int(unused) else { throw SealedProofFailure.der }
        return content.dropFirst()
    }

    /// A time to the second and in UTC, as certificates have it: with two digits
    /// for the years up to 2049 and with four for later ones.
    func time() throws -> Int64 {
        let short = tag == SealedDER.Tag.utcTime && content.count == 13
        let long = tag == SealedDER.Tag.generalizedTime && content.count == 15
        guard short || long, content.last == UInt8(ascii: "Z") else { throw SealedProofFailure.der }
        var digits = SealedDigits(content.dropLast())
        guard var year = digits.next(short ? 2 : 4) else { throw SealedProofFailure.der }
        if short { year += year < 50 ? 2000 : 1900 }
        guard !long || year >= 2050, let month = digits.next(2), let day = digits.next(2),
              let hour = digits.next(2), let minute = digits.next(2), let second = digits.next(2),
              let time = SealedDate.seconds(year, month, day, hour, minute, second) else {
            throw SealedProofFailure.der
        }
        return time
    }
}

/// Runs of decimal digits, and what stands between them.
struct SealedDigits {
    private var rest: ArraySlice<UInt8>

    init(_ bytes: ArraySlice<UInt8>) {
        rest = bytes
    }

    var isAtEnd: Bool { rest.isEmpty }

    /// The number that the next `count` digits give, or nil. `count` is at most 4.
    mutating func next(_ count: Int) -> Int64? {
        let digits = rest.prefix(count)
        guard digits.count == count, digits.allSatisfy({ 0x30...0x39 ~= $0 }) else { return nil }
        rest = rest.dropFirst(count)
        return digits.reduce(0) { $0 * 10 + Int64($1 - 0x30) }
    }

    /// Passes over one character, if it is the next one.
    mutating func skip(_ character: Character) -> Bool {
        guard let first = rest.first, first == character.asciiValue else { return false }
        rest = rest.dropFirst()
        return true
    }

    /// Passes over a run of 1 to `limit` digits.
    mutating func skipDigits(limit: Int) -> Bool {
        let run = rest.prefix { 0x30...0x39 ~= $0 }
        guard (1...limit).contains(run.count) else { return false }
        rest = rest.dropFirst(run.count)
        return true
    }
}

enum SealedDate {
    /// The last second of the year 9999, past which none of the forms here can name a time.
    static let last: Int64 = 253_402_300_799

    /// Unix seconds of a time in UTC, or nil for a day or an hour that there is not.
    static func seconds(
        _ year: Int64, _ month: Int64, _ day: Int64, _ hour: Int64, _ minute: Int64, _ second: Int64
    ) -> Int64? {
        let isLeap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
        let lengths: [Int64] = [31, isLeap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        guard (1...9999).contains(year), (1...12).contains(month), (1...lengths[Int(month) - 1]).contains(day),
              (0...23).contains(hour), (0...59).contains(minute), (0...59).contains(second) else { return nil }
        let past = year - 1
        let days = past * 365 + past / 4 - past / 100 + past / 400 + lengths.prefix(Int(month) - 1).reduce(0, +)
            + day - 1
        // 719,162 days lie between the first day of year 1 and that of 1970.
        return (days - 719_162) * 86_400 + hour * 3600 + minute * 60 + second
    }

    /// Unix seconds of a time as Sigstore's files write it, `2026-12-26T09:30:00Z`.
    /// A fraction of a second is passed over, as it is in a certificate log's
    /// timestamp. So a period takes the whole second in which it begins and the
    /// whole one in which it ends: less than a second more than is written.
    static func seconds(_ text: SealedText) -> Int64? {
        var digits = SealedDigits(text.bytes)
        guard let year = digits.next(4), digits.skip("-"), let month = digits.next(2), digits.skip("-"),
              let day = digits.next(2), digits.skip("T"), let hour = digits.next(2), digits.skip(":"),
              let minute = digits.next(2), digits.skip(":"), let second = digits.next(2) else { return nil }
        if digits.skip(".") {
            guard digits.skipDigits(limit: 9) else { return nil }
        }
        guard digits.skip("Z"), digits.isAtEnd else { return nil }
        return seconds(year, month, day, hour, minute, second)
    }
}
