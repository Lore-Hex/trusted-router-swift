import Foundation

/// JSON that a test builds, changes in one place, and writes. Members keep
/// their order. It is written by its own code, not by the reader's.
enum MadeJSON: ExpressibleByStringLiteral, ExpressibleByIntegerLiteral, ExpressibleByBooleanLiteral,
    ExpressibleByNilLiteral, ExpressibleByArrayLiteral, ExpressibleByDictionaryLiteral, Sendable {
    case null
    case bool(Bool)
    case number(Int64)
    case text(String)
    case list([MadeJSON])
    case object([Member])
    /// Written as it is given.
    case spelled(String)

    struct Member: Sendable {
        var name: String
        var value: MadeJSON
    }

    init(stringLiteral value: String) { self = .text(value) }
    init(integerLiteral value: Int64) { self = .number(value) }
    init(booleanLiteral value: Bool) { self = .bool(value) }
    init(nilLiteral: ()) { self = .null }
    init(arrayLiteral elements: MadeJSON...) { self = .list(elements) }
    init(dictionaryLiteral elements: (String, MadeJSON)...) {
        self = .object(elements.map { Member(name: $0.0, value: $0.1) })
    }

    /// A member. A new one goes to the end, and nil takes one away.
    subscript(_ name: String) -> MadeJSON? {
        get {
            guard case .object(let members) = self else { return nil }
            return members.first { $0.name == name }?.value
        }
        set {
            guard case .object(var members) = self else { fatalError("no object for \(name)") }
            if let place = members.firstIndex(where: { $0.name == name }) {
                if let newValue { members[place].value = newValue } else { members.remove(at: place) }
            } else if let newValue {
                members.append(Member(name: name, value: newValue))
            }
            self = .object(members)
        }
    }

    subscript(_ index: Int) -> MadeJSON {
        get { items[index] }
        set {
            var items = self.items
            items[index] = newValue
            self = .list(items)
        }
    }

    var items: [MadeJSON] {
        get {
            guard case .list(let items) = self else { fatalError("no list") }
            return items
        }
        set { self = .list(newValue) }
    }

    var string: String {
        guard case .text(let text) = self else { fatalError("no text") }
        return text
    }

    /// Compact JSON.
    var written: String {
        switch self {
        case .null: return "null"
        case .bool(let value): return value ? "true" : "false"
        case .number(let value): return "\(value)"
        case .text(let value): return Self.quoted(value)
        case .list(let items): return "[" + items.map(\.written).joined(separator: ",") + "]"
        case .object(let members):
            return "{" + members.map { Self.quoted($0.name) + ":" + $0.value.written }.joined(separator: ",") + "}"
        case .spelled(let text): return text
        }
    }

    var utf8: [UInt8] { Array(written.utf8) }

    private static func quoted(_ text: String) -> String {
        let escaped = text.unicodeScalars.map { scalar -> String in
            switch scalar {
            case "\"": return "\\\""
            case "\\": return "\\\\"
            case "\0"..<" ": return String(format: "\\u%04x", scalar.value)
            default: return String(scalar)
            }
        }
        return "\"" + escaped.joined() + "\""
    }
}

func base64(_ bytes: [UInt8]) -> String { Data(bytes).base64EncodedString() }
