import Foundation

/// One request of a batch: your own name for it, and the endpoint's ordinary
/// request body.
///
/// The body is written as JSON right away, so what you change afterwards in the
/// value that you gave changes nothing here. A body that JSON cannot say is
/// refused by the call that takes the requests, which names the request's
/// position. Printing a request shows nothing of it.
public struct BatchRequest: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// Your own name for the request. Its answer carries it.
    public let customId: String
    let item: Item

    /// The request as a batch holds it: `{"custom_id":..,"body":{..}}`.
    enum Item: Sendable {
        case json([UInt8])
        case refused(Refusal)
    }

    /// Why a request has no such form.
    enum Refusal: Error {
        case notJSON
        case tooDeep
        /// Longer than any batch can be, where its writing was given up.
        case tooLong
    }

    /// Creates a request.
    ///
    /// - Parameters:
    ///   - customId: Your own name for it.
    ///   - body: What the endpoint takes, as in a call for one request: texts,
    ///     numbers, booleans, `NSNull`, arrays, dictionaries by `String`, and
    ///     ``JSONValue``. An empty optional is written as `null`.
    public init(customId: String, body: [String: Any]) {
        self.customId = customId
        item = BatchJSON.item(customId, body)
    }

    /// For tests only: an item in a spelling of its own.
    init(customId: String, itemForTests item: [UInt8]) {
        self.customId = customId
        self.item = .json(item)
    }

    /// Nothing of the request is shown.
    public var description: String { "BatchRequest" }
    /// The same as `description`.
    public var debugDescription: String { description }
    /// A mirror without children, since nothing of the request is shown.
    public var customMirror: Mirror { Mirror(self, children: []) }
}

/// The terms of a Pool order, sent as you give them. ``Batches`` says which
/// ones an encrypted order takes.
public struct BatchPool: Sendable, Equatable {
    /// A percentage from `"0.01%"` to `"10000%"`.
    public var maxPrice: String
    /// A time such as `"90s"`, `"4h"` or `"3d"`.
    public var finishWithin: String
    /// Left out, it means `"spot"`, which an encrypted order cannot have.
    public var onDeadline: String?
    /// Left out, it means `"confidential"`.
    public var minPrivacy: String?

    /// Creates the terms of a Pool order.
    public init(maxPrice: String, finishWithin: String, onDeadline: String? = nil, minPrivacy: String? = nil) {
        self.maxPrice = maxPrice
        self.finishWithin = finishWithin
        self.onDeadline = onDeadline
        self.minPrivacy = minPrivacy
    }
}

/// An optional of any type, for a value that is known only as `Any`.
private protocol OptionalValue {
    var held: Any? { get }
}

extension Optional: OptionalValue {
    fileprivate var held: Any? { map { $0 as Any } }
}

/// Writes what a caller gave as compact JSON, an object's members in the order
/// of their names.
///
/// `JSONSerialization` ends the process for a value that it does not know, and
/// so would a deep nesting for any writer that calls itself. So each value is
/// looked at here before it is written, and the depth and the length have limits.
struct BatchJSON {
    /// What a whole create may have, sealed or not.
    static let limit = SealedLimits.body

    private(set) var out: [UInt8] = []

    static func item(_ customId: String, _ body: [String: Any]) -> BatchRequest.Item {
        var json = BatchJSON()
        do {
            json.add("{\"custom_id\":")
            json.write(customId)
            json.add(",\"body\":")
            try json.write(members: body, depth: 1)
            json.add("}")
            guard json.out.count <= limit else { throw BatchRequest.Refusal.tooLong }
            return .json(json.out)
        } catch {
            return .refused(error as? BatchRequest.Refusal ?? .notJSON)
        }
    }

    mutating func add(_ text: String) { out += text.utf8 }

    mutating func write(_ text: String) {
        SealedJSON.quote(SealedText(text), ascii: false, to: &out)
    }

    /// A list of values that are written already.
    mutating func write(list items: [[UInt8]]) {
        add("[")
        for (place, item) in items.enumerated() {
            if place > 0 { add(",") }
            out += item
        }
        add("]")
    }

    /// `depth` is the number of objects and lists around the value.
    private mutating func write(_ value: Any, depth: Int) throws {
        guard out.count <= Self.limit else { throw BatchRequest.Refusal.tooLong }
        // An optional passes as what it holds, and one of Foundation's numbers
        // as several of Swift's (1 as true, for one). So these two come first.
        if let optional = value as? any OptionalValue {
            guard let held = optional.held else { return add("null") }
            return try write(held, depth: depth)
        }
        // These two are asked for by the type. A cast to a class of Foundation first
        // makes the value one of Foundation's, and on Linux that takes a list with
        // everything in it, once more at each level.
        guard !(type(of: value) is NSNumber.Type) else { return try write(number: value) }
        guard !(type(of: value) is NSNull.Type) else { return add("null") }
        switch value {
        case let text as String: write(text)
        case let text as Substring: write(String(text))
        case let flag as Bool: add(flag ? "true" : "false")
        case let number as any FixedWidthInteger: add(String(number, radix: 10))
        case let number as Double: try write(number.isFinite, number.description)
        case let number as Float: try write(number.isFinite, number.description)
        case let number as CGFloat: try write(number.isFinite, Double(number).description)
        case let number as Decimal: try write(number.isFinite, number.description)
        case let value as JSONValue: try write(value, depth: depth)
        case let members as [String: Any]: try write(members: members, depth: depth)
        case let list as [Any]: try write(list: list, depth: depth)
        default: throw BatchRequest.Refusal.notJSON
        }
    }

    private mutating func write(_ value: JSONValue, depth: Int) throws {
        switch value {
        case .null: add("null")
        case .bool(let flag): add(flag ? "true" : "false")
        case .integer(let number): add(String(number))
        case .number(let number): try write(number.isFinite, number.description)
        case .string(let text): write(text)
        case .array(let list): try write(list: list, depth: depth)
        case .object(let members): try write(members: members, depth: depth)
        }
    }

    private mutating func write(members: [String: Any], depth: Int) throws {
        guard depth < SealedJSON.maxDepth else { throw BatchRequest.Refusal.tooDeep }
        add("{")
        let sorted = members.sorted { $0.key.utf8.lexicographicallyPrecedes($1.key.utf8) }
        for (place, member) in sorted.enumerated() {
            if place > 0 { add(",") }
            write(member.key)
            add(":")
            try write(member.value, depth: depth + 1)
        }
        add("}")
    }

    private mutating func write(list: [Any], depth: Int) throws {
        guard depth < SealedJSON.maxDepth else { throw BatchRequest.Refusal.tooDeep }
        add("[")
        for (place, value) in list.enumerated() {
            if place > 0 { add(",") }
            try write(value, depth: depth + 1)
        }
        add("]")
    }

    /// A whole number is written without its ".0", as JSONSerialization does.
    private mutating func write(_ isFinite: Bool, _ digits: String) throws {
        guard isFinite else { throw BatchRequest.Refusal.notJSON }
        add(digits.hasSuffix(".0") ? String(digits.dropLast(2)) : digits)
    }

    /// One of Foundation's numbers, which can be a boolean too.
    private mutating func write(number: Any) throws {
        guard JSONSerialization.isValidJSONObject([number]),
              let list = try? JSONSerialization.data(withJSONObject: [number]), list.count > 2 else {
            throw BatchRequest.Refusal.notJSON
        }
        out += list.dropFirst().dropLast()
    }
}
