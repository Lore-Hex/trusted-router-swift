import Foundation

// JSON of encrypted batches. Foundation's parsers give values and nothing else:
// they do not say that a member was given twice or how a number was spelled.
// This reader keeps both, holds a text to a size, a depth and a number of
// values before it takes memory for them, and says nothing about a text that is
// not JSON: a syntax error can quote the text, which may be an opened answer or
// a job file.
//
// A read value points into its text. So the strings of a large answer are not
// copied, and one value takes 16 bytes, however it was spelled.

/// A string of a JSON text after its escapes were read, or a name.
///
/// The bytes are UTF-8 with one exception: an escape that names half of a
/// surrogate pair stands as the three bytes of its code point, which no valid
/// UTF-8 holds. Two strings are the same when their bytes are. Swift's `String`
/// would also call two spellings of one accented letter the same.
struct SealedText: Sendable, Hashable, ContentNotShown {
    let bytes: ArraySlice<UInt8>

    init(_ bytes: ArraySlice<UInt8>) {
        self.bytes = bytes
    }

    init(_ text: String) {
        bytes = ArraySlice(text.utf8)
    }

    func isSame(as text: String) -> Bool {
        bytes.elementsEqual(text.utf8)
    }

    /// UTF-8 in which half of a surrogate pair is U+FFFD, as Go's parser reads it.
    var utf8: [UInt8] {
        var out = Array(bytes)
        var place = 0
        // 0xED and a byte from 0xA0 on begin a surrogate, and nothing else does.
        while place + 2 < out.count {
            if out[place] == 0xED, out[place + 1] >= 0xA0 {
                out.replaceSubrange(place...(place + 2), with: [0xEF, 0xBF, 0xBD])
                place += 3
            } else {
                place += 1
            }
        }
        return out
    }

    /// The string that a person is shown.
    var string: String {
        SealedBytes.string(bytes.contains(0xED) ? ArraySlice(utf8) : bytes)
    }
}

/// Where a part of a text lies. A text is shorter than 4 GiB (`SealedJSON.maxText`).
struct SealedSpan: Sendable {
    let start: UInt32
    let end: UInt32

    init(_ start: Int, _ end: Int) {
        self.start = UInt32(clamping: start)
        self.end = UInt32(clamping: max(start, end))
    }

    var range: Range<Int> { Int(start)..<Int(end) }
}

enum SealedNode: Sendable, ContentNotShown {
    case null
    case bool(Bool)
    case number(SealedSpan)
    case string(SealedSpan, escaped: Bool)
    case list([SealedNode])
    case object([SealedMember])
}

struct SealedMember: Sendable, ContentNotShown {
    let name: SealedSpan
    let escaped: Bool
    let place: SealedSpan
    let value: SealedNode
}

/// One value of a JSON text. It holds the whole text, so nothing of it is shown.
struct SealedValue: Sendable, ContentNotShown {
    fileprivate let text: [UInt8]
    fileprivate let node: SealedNode

    var isNull: Bool {
        if case .null = node { return true }
        return false
    }

    var bool: Bool? {
        if case .bool(let value) = node { return value }
        return nil
    }

    var string: SealedText? {
        guard case .string(let place, let escaped) = node else { return nil }
        return SealedJSON.string(text, place, escaped: escaped)
    }

    /// The IEEE 754 binary64 value of a number, infinite when it is too large.
    /// A number of more than 1,024 characters is not read: converting one can
    /// take long, and no field of any answer has one.
    var number: Double? {
        guard case .number(let place) = node, place.range.count <= 1024 else { return nil }
        return Double(SealedBytes.string(text[place.range]))
    }

    /// The value of a number whose binary64 value is whole: `3.0` and `0e0` are 3 and 0.
    var wholeNumber: Int64? {
        number.flatMap { Int64(exactly: $0) }
    }

    /// A number that is spelled as an integer and is at most 2^53. One that is
    /// too far below zero for an `Int64` comes as the least of them, if binary64
    /// has it: beyond that JavaScript has no whole number either.
    var spelledInteger: Int64? {
        guard case .number(let place) = node else { return nil }
        let spelled = text[place.range]
        let isNegative = spelled.first == UInt8(ascii: "-")
        guard spelled.dropFirst(isNegative ? 1 : 0).allSatisfy({ 0x30...0x39 ~= $0 }) else { return nil }
        guard spelled.count <= 32, let value = Int64(SealedBytes.string(spelled)) else {
            return isNegative && number?.isFinite == true ? .min : nil
        }
        return value <= SealedLimits.maxInteger ? value : nil
    }

    var list: [SealedValue]? {
        guard case .list(let items) = node else { return nil }
        return items.map { SealedValue(text: text, node: $0) }
    }

    private var members: [SealedMember] {
        if case .object(let members) = node { return members }
        return []
    }

    var isObject: Bool {
        if case .object = node { return true }
        return false
    }

    /// The names of an object's members in the order given, repeated ones too.
    var names: [SealedText] {
        members.map { SealedJSON.string(text, $0.name, escaped: $0.escaped) }
    }

    private func member(_ name: String) -> SealedMember? {
        members.last { SealedJSON.string(text, $0.name, escaped: $0.escaped).isSame(as: name) }
    }

    /// The member of this name. Of one given twice the last counts.
    subscript(name: String) -> SealedValue? {
        member(name).map { SealedValue(text: text, node: $0.value) }
    }

    /// The exact text of a member's value.
    func spelling(of name: String) -> ArraySlice<UInt8>? {
        member(name).map { text[$0.place.range] }
    }

    /// What stands at each place of a value, from its beginning to its end.
    private enum Place: ContentNotShown {
        case begins(isObject: Bool, count: Int)
        /// The name of the member whose value comes next.
        case name(SealedText)
        /// Anything but an object or a list.
        case single(SealedNode)
        case ends(isObject: Bool)
    }

    /// Goes through this value and everything in it. The objects and lists around
    /// a place are a list of their own and not calls within calls: 256 of those
    /// can take more stack than a thread has, which ends the process.
    private func walk(sorted: Bool = false, _ visit: (Place) -> Void) {
        var around: [SealedWalk] = []
        var next = node
        while true {
            if let begun = SealedWalk(next, text: text, sorted: sorted) {
                visit(.begins(isObject: begun.isObject, count: begun.count))
                around.append(begun)
            } else {
                visit(.single(next))
            }
            // The next value is in the innermost of them that is not over yet.
            while true {
                guard let last = around.indices.last else { return }
                if let (name, value) = around[last].next(text) {
                    if let name { visit(.name(name)) }
                    next = value
                    break
                }
                visit(.ends(isObject: around[last].isObject))
                around.removeLast()
            }
        }
    }

    /// The form of JSON that the signatures of The Update Framework cover:
    /// members in the order of their names, no space, whole numbers only, and in
    /// a string nothing but `"` and `\` as an escape. Nil for a number of another kind.
    func canonical() -> [UInt8]? {
        var out: [UInt8] = []
        var isPlain = true
        var isAfterValue = false
        func comma() {
            if isAfterValue { out.append(UInt8(ascii: ",")) }
        }
        walk(sorted: true) { place in
            switch place {
            case .begins(let isObject, _):
                comma()
                out.append(isObject ? UInt8(ascii: "{") : UInt8(ascii: "["))
                isAfterValue = false
            case .name(let name):
                comma()
                Self.canonical(name, to: &out)
                out.append(UInt8(ascii: ":"))
                isAfterValue = false
            case .single(let node):
                comma()
                isPlain = canonical(node, to: &out) && isPlain
                isAfterValue = true
            case .ends(let isObject):
                out.append(isObject ? UInt8(ascii: "}") : UInt8(ascii: "]"))
                isAfterValue = true
            }
        }
        return isPlain ? out : nil
    }

    private func canonical(_ single: SealedNode, to out: inout [UInt8]) -> Bool {
        switch single {
        case .bool(let value): out += Array((value ? "true" : "false").utf8)
        case .number(let place):
            let spelled = text[place.range]
            let digits = spelled.first == UInt8(ascii: "-") ? spelled.dropFirst() : spelled
            guard digits.allSatisfy({ 0x30...0x39 ~= $0 }), digits.count == spelled.count || digits.first != 0x30 else {
                return false
            }
            out += spelled
        case .string(let place, let escaped):
            Self.canonical(SealedJSON.string(text, place, escaped: escaped), to: &out)
        case .null, .list, .object: out += Array("null".utf8) // No object and no list is single.
        }
        return true
    }

    private static func canonical(_ string: SealedText, to out: inout [UInt8]) {
        out.append(UInt8(ascii: "\""))
        for byte in string.bytes {
            if byte == UInt8(ascii: "\"") || byte == UInt8(ascii: "\\") { out.append(UInt8(ascii: "\\")) }
            out.append(byte)
        }
        out.append(UInt8(ascii: "\""))
    }

    /// The members of an object in the order given, each with its value.
    var entries: [(name: SealedText, value: SealedValue)] {
        members.map {
            (SealedJSON.string(text, $0.name, escaped: $0.escaped), SealedValue(text: text, node: $0.value))
        }
    }

    /// This value in the library's public form, as `JSONDecoder` gives it: a
    /// number whose value is whole is an integer, however it was spelled. Of
    /// names that Swift's `String` calls equal the last counts, as of equal ones.
    var publicValue: JSONValue {
        var form = SealedPublicForm()
        walk { place in
            switch place {
            case .begins(let isObject, let count): form.begin(isObject: isObject, count: count)
            case .name(let name): form.name(name.string)
            case .single(let node): form.take(publicValue(node))
            case .ends: form.end()
            }
        }
        return form.whole
    }

    private func publicValue(_ single: SealedNode) -> JSONValue {
        switch single {
        case .bool(let value): return .bool(value)
        case .number(let place):
            let spelled = SealedBytes.string(text[place.range])
            let value = Double(spelled) ?? 0
            return (Int(spelled) ?? Int(exactly: value)).map { .integer($0) } ?? .number(value)
        case .string(let place, let escaped): return .string(SealedJSON.string(text, place, escaped: escaped).string)
        case .null, .list, .object: return .null // No object and no list is single.
        }
    }
}

/// An object or a list, and how far one has gone through it.
private struct SealedWalk: ContentNotShown {
    let isObject: Bool
    let count: Int
    private let items: [SealedNode]
    private let members: [SealedMember]
    private var place = 0

    /// Nil for a value that is neither.
    init?(_ node: SealedNode, text: [UInt8], sorted: Bool) {
        switch node {
        case .list(let items): (isObject, count, self.items, members) = (false, items.count, items, [])
        case .object(let given):
            (isObject, count, items) = (true, given.count, [])
            members = !sorted ? given : given.map { ($0, SealedJSON.string(text, $0.name, escaped: $0.escaped)) }
                .sorted { $0.1.bytes.lexicographicallyPrecedes($1.1.bytes) }.map { $0.0 }
        default: return nil
        }
    }

    mutating func next(_ text: [UInt8]) -> (name: SealedText?, value: SealedNode)? {
        guard place < count else { return nil }
        defer { place += 1 }
        guard isObject else { return (nil, items[place]) }
        let member = members[place]
        return (SealedJSON.string(text, member.name, escaped: member.escaped), member.value)
    }
}

/// Puts the public form of a value together, place by place.
private struct SealedPublicForm: ContentNotShown {
    /// An object or a list that is not over yet.
    private struct Begun: ContentNotShown {
        let isObject: Bool
        /// The name of the member whose value comes next.
        var name = ""
        var list: [JSONValue] = []
        var object: [String: JSONValue] = [:]
    }

    private(set) var whole = JSONValue.null
    private var around: [Begun] = []

    mutating func begin(isObject: Bool, count: Int) {
        var begun = Begun(isObject: isObject)
        if !isObject { begun.list.reserveCapacity(count) }
        around.append(begun)
    }

    mutating func name(_ name: String) {
        guard let last = around.indices.last else { return }
        around[last].name = name
    }

    mutating func take(_ value: JSONValue) {
        guard let last = around.indices.last else { return whole = value }
        if around[last].isObject {
            around[last].object[around[last].name] = value
        } else {
            around[last].list.append(value)
        }
    }

    mutating func end() {
        guard let ended = around.popLast() else { return }
        take(ended.isObject ? .object(ended.object) : .array(ended.list))
    }
}

/// A JSON text that was read.
struct SealedDocument: Sendable, ContentNotShown {
    let value: SealedValue
    /// An object, at any depth, gives a member twice (names after their escapes).
    let repeatsAName: Bool
}

enum SealedJSON {
    /// The longest text that is read, about what a JavaScript runtime takes.
    static let maxText = 512 * 1024 * 1024
    static let maxDepth = 256
    /// How many values a text may hold. What takes far more memory than the few
    /// bytes that can spell it counts as more of them: an object as 21, a list as
    /// 3, and a member's name as 2 beside its value. The gateway's largest answer
    /// is that to a read of 50,000 requests. It comes to some 1,800,000 for a managed
    /// batch, and to some 3,200,000 for a Pool order with a run for each request.
    static let maxValues = 4_000_000
    /// The same for an opened answer, which the gateway has signed: a long list
    /// of embeddings has millions of numbers.
    static let maxOpenedValues = 16_000_000

    /// Valid UTF-8 (`isUTF8`) that is one JSON value, or nil.
    static func read(
        _ text: [UInt8], maxText: Int = SealedJSON.maxText, maxValues: Int = SealedJSON.maxValues
    ) -> SealedDocument? {
        guard text.count <= maxText else { return nil }
        var reader = SealedJSONReader(text: text, valuesLeft: maxValues)
        guard let node = reader.document() else { return nil }
        return SealedDocument(value: SealedValue(text: text, node: node), repeatsAName: reader.repeatsAName)
    }

    /// Whether these are valid UTF-8: each character in its shortest form, no
    /// surrogate, and nothing above U+10FFFF.
    static func isUTF8(_ bytes: [UInt8]) -> Bool {
        var place = 0
        while place < bytes.count {
            let length: Int
            let second: ClosedRange<UInt8>
            switch bytes[place] {
            case 0x00...0x7F:
                place += 1
                continue
            case 0xC2...0xDF: (length, second) = (2, 0x80...0xBF)
            case 0xE0: (length, second) = (3, 0xA0...0xBF)
            case 0xED: (length, second) = (3, 0x80...0x9F)
            case 0xE1...0xEF: (length, second) = (3, 0x80...0xBF)
            case 0xF0: (length, second) = (4, 0x90...0xBF)
            case 0xF1...0xF3: (length, second) = (4, 0x80...0xBF)
            case 0xF4: (length, second) = (4, 0x80...0x8F)
            default: return false
            }
            guard bytes.count - place >= length, second.contains(bytes[place + 1]) else { return false }
            for later in bytes[(place + 1)..<(place + length)] where later & 0xC0 != 0x80 { return false }
            place += length
        }
        return true
    }

    static func string(_ text: [UInt8], _ place: SealedSpan, escaped: Bool) -> SealedText {
        let raw = text[place.range]
        guard escaped, let decoded = unescaped(raw) else { return SealedText(raw) }
        return SealedText(ArraySlice(decoded))
    }

    /// The bytes of a string whose escapes are read, or nil when one is not an escape.
    static func unescaped(_ raw: ArraySlice<UInt8>) -> [UInt8]? {
        var out: [UInt8] = []
        out.reserveCapacity(raw.count)
        var place = raw.startIndex
        while place < raw.endIndex {
            guard raw[place] == UInt8(ascii: "\\") else {
                out.append(raw[place])
                place += 1
                continue
            }
            guard raw.endIndex - place >= 2 else { return nil }
            let kind = raw[place + 1]
            place += 2
            switch kind {
            case UInt8(ascii: "\""), UInt8(ascii: "\\"), UInt8(ascii: "/"): out.append(kind)
            case UInt8(ascii: "b"): out.append(0x08)
            case UInt8(ascii: "f"): out.append(0x0C)
            case UInt8(ascii: "n"): out.append(0x0A)
            case UInt8(ascii: "r"): out.append(0x0D)
            case UInt8(ascii: "t"): out.append(0x09)
            case UInt8(ascii: "u"):
                guard var code = unit(raw, place) else { return nil }
                place += 4
                // Two escapes that make one character are that character.
                if 0xD800...0xDBFF ~= code, raw.endIndex - place >= 6, raw[place] == UInt8(ascii: "\\"),
                   raw[place + 1] == UInt8(ascii: "u"), let low = unit(raw, place + 2), 0xDC00...0xDFFF ~= low {
                    code = 0x10000 + (code - 0xD800) << 10 + (low - 0xDC00)
                    place += 6
                }
                append(code, to: &out)
            default: return nil
            }
        }
        return out
    }

    private static func unit(_ raw: ArraySlice<UInt8>, _ start: Int) -> UInt32? {
        guard raw.endIndex - start >= 4 else { return nil }
        var value: UInt32 = 0
        for byte in raw[start..<(start + 4)] {
            switch byte {
            case UInt8(ascii: "0")...UInt8(ascii: "9"): value = value << 4 | UInt32(byte - UInt8(ascii: "0"))
            case UInt8(ascii: "a")...UInt8(ascii: "f"): value = value << 4 | UInt32(byte - UInt8(ascii: "a") + 10)
            case UInt8(ascii: "A")...UInt8(ascii: "F"): value = value << 4 | UInt32(byte - UInt8(ascii: "A") + 10)
            default: return nil
            }
        }
        return value
    }

    private static func append(_ code: UInt32, to out: inout [UInt8]) {
        let low = { (shift: UInt32) in UInt8(truncatingIfNeeded: 0x80 | (code >> shift & 0x3F)) }
        switch code {
        case 0..<0x80: out.append(UInt8(truncatingIfNeeded: code))
        case 0x80..<0x800: out += [UInt8(truncatingIfNeeded: 0xC0 | code >> 6), low(0)]
        case 0x800..<0x10000: out += [UInt8(truncatingIfNeeded: 0xE0 | code >> 12), low(6), low(0)]
        default: out += [UInt8(truncatingIfNeeded: 0xF0 | code >> 18), low(12), low(6), low(0)]
        }
    }

    /// A string between its quotation marks. With `ascii` every character that
    /// is not printable ASCII is an escape, as a job file has it. Otherwise only
    /// what JSON does not allow in a string is one.
    static func quote(_ text: SealedText, ascii: Bool, to out: inout [UInt8]) {
        let bytes = text.bytes
        out.append(UInt8(ascii: "\""))
        var place = bytes.startIndex
        while place < bytes.endIndex {
            let first = bytes[place]
            let length = first < 0x80 ? 1 : first < 0xE0 ? 2 : first < 0xF0 ? 3 : 4
            let character = bytes[place..<min(place + length, bytes.endIndex)]
            place = character.endIndex
            switch first {
            case UInt8(ascii: "\""), UInt8(ascii: "\\"): out += [UInt8(ascii: "\\"), first]
            case 0x08: out += Array("\\b".utf8)
            case 0x09: out += Array("\\t".utf8)
            case 0x0A: out += Array("\\n".utf8)
            case 0x0C: out += Array("\\f".utf8)
            case 0x0D: out += Array("\\r".utf8)
            case 0x20..<0x7F: out.append(first)
            default:
                let code = codePoint(character)
                if ascii || code < 0x20 || 0xD800...0xDFFF ~= code {
                    escape(code, to: &out)
                } else {
                    out += character
                }
            }
        }
        out.append(UInt8(ascii: "\""))
    }

    private static func codePoint(_ character: ArraySlice<UInt8>) -> UInt32 {
        guard let first = character.first else { return 0xFFFD }
        let kept: UInt8 = character.count == 1 ? 0x7F : character.count == 2 ? 0x1F : character.count == 3 ? 0x0F : 0x07
        return character.dropFirst().reduce(UInt32(first & kept)) { $0 << 6 | UInt32($1 & 0x3F) }
    }

    private static func escape(_ code: UInt32, to out: inout [UInt8]) {
        let units = code < 0x10000 ? [code] : [0xD800 + (code - 0x10000) >> 10, 0xDC00 + (code - 0x10000) & 0x3FF]
        for unit in units {
            out += [UInt8(ascii: "\\"), UInt8(ascii: "u")]
            for shift in [UInt32(12), 8, 4, 0] { out.append(SealedBytes.hexDigits[Int(unit >> shift & 0xF)]) }
        }
    }
}

/// An object or a list that has not been closed yet.
private struct SealedOpenValue: ContentNotShown {
    let isObject: Bool
    var items: [SealedNode] = []
    var members: [SealedMember] = []
    // The member whose value comes next.
    var name = SealedSpan(0, 0)
    var escaped = false
    var start = 0
    // Its names so far, in a set once there are more than a few.
    var names: [SealedText] = []
    var many: Set<SealedText> = []

    var closing: UInt8 { isObject ? UInt8(ascii: "}") : UInt8(ascii: "]") }
    var node: SealedNode { isObject ? .object(members) : .list(items) }

    mutating func take(_ value: SealedNode, end: Int) {
        if isObject {
            members.append(SealedMember(name: name, escaped: escaped, place: SealedSpan(start, end), value: value))
        } else {
            items.append(value)
        }
    }

    /// Notes a name, and says whether an earlier member has it.
    mutating func isRepeated(_ name: SealedText) -> Bool {
        guard names.count < 16 else { return !many.insert(name).inserted }
        let repeated = names.contains(name)
        names.append(name)
        if names.count == 16 { many = Set(names) }
        return repeated
    }
}

// The open objects and lists are a list of their own and not calls within
// calls, so the depth of a text takes no stack.
private struct SealedJSONReader: ContentNotShown {
    let text: [UInt8]
    var valuesLeft: Int
    var repeatsAName = false
    private var offset = 0
    private var open: [SealedOpenValue] = []

    init(text: [UInt8], valuesLeft: Int) {
        self.text = text
        self.valuesLeft = valuesLeft
    }

    private enum Step: ContentNotShown {
        case value(SealedNode)
        case opened
    }

    mutating func document() -> SealedNode? {
        skipSpace()
        while true {
            guard let step = begin() else { return nil }
            guard case .value(var node) = step else { continue }
            // The value is whole. It belongs to what is open, which it may close.
            while true {
                let end = offset
                skipSpace()
                guard let last = open.indices.last else { return offset == text.count ? node : nil }
                open[last].take(node, end: end)
                guard let next = peek() else { return nil }
                offset += 1
                if next == UInt8(ascii: ",") {
                    skipSpace()
                    if open[last].isObject, !beginMember() { return nil }
                    break
                }
                guard next == open[last].closing else { return nil }
                node = open[last].node
                open.removeLast()
            }
        }
    }

    private func peek() -> UInt8? {
        offset < text.count ? text[offset] : nil
    }

    private mutating func skipSpace() {
        while let byte = peek(), byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D { offset += 1 }
    }

    /// Takes these off the values that the rest may have, or says that it may not have them.
    private mutating func count(_ values: Int) -> Bool {
        guard valuesLeft >= values else { return false }
        valuesLeft -= values
        return true
    }

    private mutating func begin() -> Step? {
        guard let first = peek(), count(1) else { return nil }
        switch first {
        case UInt8(ascii: "{"), UInt8(ascii: "["):
            // An empty one counts too, as it does where a request is written.
            guard open.count < SealedJSON.maxDepth else { return nil }
            let value = SealedOpenValue(isObject: first == UInt8(ascii: "{"))
            guard count(value.isObject ? 20 : 2) else { return nil }
            offset += 1
            skipSpace()
            if peek() == value.closing {
                offset += 1
                return .value(value.node)
            }
            open.append(value)
            return value.isObject && !beginMember() ? nil : .opened
        case UInt8(ascii: "\""):
            return string().map { .value(.string($0.place, escaped: $0.escaped)) }
        case UInt8(ascii: "t"): return literal("true", .bool(true))
        case UInt8(ascii: "f"): return literal("false", .bool(false))
        case UInt8(ascii: "n"): return literal("null", .null)
        default: return number().map { .value(.number($0)) }
        }
    }

    /// A member's name and colon, up to its value.
    private mutating func beginMember() -> Bool {
        guard peek() == UInt8(ascii: "\""), count(2), let name = string(), let last = open.indices.last
        else { return false }
        skipSpace()
        guard peek() == UInt8(ascii: ":") else { return false }
        offset += 1
        skipSpace()
        if open[last].isRepeated(SealedJSON.string(text, name.place, escaped: name.escaped)) { repeatsAName = true }
        open[last].name = name.place
        open[last].escaped = name.escaped
        open[last].start = offset
        return true
    }

    private mutating func literal(_ word: String, _ node: SealedNode) -> Step? {
        guard text[offset...].starts(with: word.utf8) else { return nil }
        offset += word.utf8.count
        return .value(node)
    }

    private mutating func string() -> (place: SealedSpan, escaped: Bool)? {
        offset += 1
        let start = offset
        var escaped = false
        while let byte = peek() {
            offset += 1
            switch byte {
            case UInt8(ascii: "\""):
                let place = SealedSpan(start, offset - 1)
                guard !escaped || SealedJSON.unescaped(text[place.range]) != nil else { return nil }
                return (place, escaped)
            case UInt8(ascii: "\\"):
                escaped = true
                offset += 1
            case 0..<0x20: return nil
            default: break
            }
        }
        return nil
    }

    private mutating func digits() -> Int {
        let start = offset
        while let byte = peek(), UInt8(ascii: "0")...UInt8(ascii: "9") ~= byte { offset += 1 }
        return offset - start
    }

    private mutating func number() -> SealedSpan? {
        let start = offset
        if peek() == UInt8(ascii: "-") { offset += 1 }
        let leadingZero = peek() == UInt8(ascii: "0")
        let whole = digits()
        guard whole > 0, whole == 1 || !leadingZero else { return nil }
        if peek() == UInt8(ascii: ".") {
            offset += 1
            guard digits() > 0 else { return nil }
        }
        if peek() == UInt8(ascii: "e") || peek() == UInt8(ascii: "E") {
            offset += 1
            if peek() == UInt8(ascii: "+") || peek() == UInt8(ascii: "-") { offset += 1 }
            guard digits() > 0 else { return nil }
        }
        return SealedSpan(start, offset)
    }
}
