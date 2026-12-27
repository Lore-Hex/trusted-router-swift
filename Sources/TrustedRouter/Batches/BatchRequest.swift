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
    enum Item: Sendable, ContentNotShown {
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
/// so does a deep value for a writer that calls itself, once the thread's stack
/// is full. So each value is looked at here before it is written, the depth and
/// the length have limits, and what is open is kept in a list.
struct BatchJSON: ContentNotShown {
    /// What a whole create may have, sealed or not.
    static let limit = SealedLimits.body

    private(set) var out: [UInt8] = []

    static func item(_ customId: String, _ body: [String: Any]) -> BatchRequest.Item {
        var json = BatchJSON()
        do {
            json.add("{\"custom_id\":")
            json.write(customId)
            json.add(",\"body\":")
            try json.write(body, depth: 1)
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

    /// An object or a list that is not written to its end yet.
    private struct Open: ContentNotShown {
        /// The names of an object's members. A list has none.
        let names: [String]?
        let values: [Any]
        var place = 0

        init(_ list: [Any]) {
            (names, values) = (nil, list)
        }

        init(_ members: [String: Any]) {
            let sorted = members.sorted { $0.key.utf8.lexicographicallyPrecedes($1.key.utf8) }
            (names, values) = (sorted.map(\.key), sorted.map(\.value))
        }
    }

    /// Writes a value and everything in it. `depth` is the number of objects and lists around it.
    private mutating func write(_ whole: Any, depth: Int) throws {
        var open: [Open] = []
        var next = whole
        while true {
            guard out.count <= Self.limit else { throw BatchRequest.Refusal.tooLong }
            if let begun = try begin(next) {
                guard depth + open.count < SealedJSON.maxDepth else { throw BatchRequest.Refusal.tooDeep }
                add(begun.names == nil ? "[" : "{")
                open.append(begun)
            }
            // The next value is in the innermost of them that is not over yet.
            while true {
                guard let last = open.indices.last else { return }
                let (inner, place) = (open[last], open[last].place)
                if place < inner.values.count {
                    if place > 0 { add(",") }
                    if let names = inner.names {
                        write(names[place])
                        add(":")
                    }
                    next = inner.values[place]
                    open[last].place += 1
                    break
                }
                add(inner.names == nil ? "]" : "}")
                open.removeLast()
            }
        }
    }

    /// Writes a value that is no object and no list. One of these it gives back.
    private mutating func begin(_ given: Any) throws -> Open? {
        // An optional passes as what it holds, and one of Foundation's numbers
        // as several of Swift's (1 as true, for one). So these two come first.
        var value = given
        while let optional = value as? any OptionalValue {
            guard let held = optional.held else {
                add("null")
                return nil
            }
            value = held
        }
        // These two are asked for by the type. A cast to a class of Foundation first
        // makes the value one of Foundation's, and on Linux that takes a list with
        // everything in it, once more at each level.
        if type(of: value) is NSNumber.Type {
            try write(number: value)
            return nil
        }
        if type(of: value) is NSNull.Type {
            add("null")
            return nil
        }
        switch value {
        case let text as String: write(text)
        case let text as Substring: write(String(text))
        case let flag as Bool: add(flag ? "true" : "false")
        case let number as any FixedWidthInteger: add(String(number, radix: 10))
        case let number as Double: try write(number.isFinite, number.description)
        case let number as Float: try write(number.isFinite, number.description)
        case let number as CGFloat: try write(number.isFinite, Double(number).description)
        case let number as Decimal: try write(number.isFinite, number.description)
        case let value as JSONValue: return try begin(json: value)
        case let members as [String: Any]: return Open(members)
        case let list as [Any]: return Open(list)
        default: throw BatchRequest.Refusal.notJSON
        }
        return nil
    }

    private mutating func begin(json value: JSONValue) throws -> Open? {
        switch value {
        case .null: add("null")
        case .bool(let flag): add(flag ? "true" : "false")
        case .integer(let number): add(String(number))
        case .number(let number): try write(number.isFinite, number.description)
        case .string(let text): write(text)
        case .array(let list): return Open(list)
        case .object(let members): return Open(members)
        }
        return nil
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
