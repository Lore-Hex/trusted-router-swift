import Foundation
import XCTest
@testable import TrustedRouter

/// A value that has a class of Foundation, as a list has. It counts how often it is made one of that class.
private struct Convertible: _ObjectiveCBridgeable {
    static let conversions = SealedCounter()

    func _bridgeToObjectiveC() -> NSNumber {
        Self.conversions.next()
        return 1
    }

    static func _forceBridgeFromObjectiveC(_ source: NSNumber, result: inout Convertible?) { result = Convertible() }

    static func _conditionallyBridgeFromObjectiveC(_ source: NSNumber, result: inout Convertible?) -> Bool {
        result = Convertible()
        return true
    }

    static func _unconditionallyBridgeFromObjectiveC(_ source: NSNumber?) -> Convertible { Convertible() }
}

// How a request that a caller gives becomes JSON: what each value is written as,
// what is refused, and that no value ends the process.
final class BatchRequestTests: XCTestCase {
    private enum Failure: Error { case refused(BatchRequest.Refusal) }

    /// The request as a batch holds it.
    private func item(_ body: [String: Any], _ customId: String = "a") throws -> [UInt8] {
        switch BatchRequest(customId: customId, body: body).item {
        case .json(let bytes): return bytes
        case .refused(let refusal): throw Failure.refused(refusal)
        }
    }

    /// One value as it is written.
    private func written(_ value: Any) throws -> String {
        let text = String(decoding: try item(["v": value]), as: UTF8.self)
        let (before, after) = (#"{"custom_id":"a","body":{"v":"#, "}}")
        XCTAssertTrue(text.hasPrefix(before) && text.hasSuffix(after), text)
        return String(text.dropFirst(before.count).dropLast(after.count))
    }

    private func refusal(_ body: [String: Any]) -> BatchRequest.Refusal? {
        guard case .refused(let refusal) = BatchRequest(customId: "a", body: body).item else { return nil }
        return refusal
    }

    func testEachValueIsWrittenAsWhatItIs() throws {
        for (value, text) in [
            ("a", #""a""#), ("a b"[...].prefix(1), #""a""#), ("", #""""#), (true, "true"), (false, "false"), (0, "0"), (1, "1"),
            (-7, "-7"), (Int.min, "-9223372036854775808"), (UInt64.max, "18446744073709551615"), (UInt8(1), "1"),
            (Int8(-1), "-1"), (Int32(3), "3"), (0.5, "0.5"), (0.1, "0.1"), (1.0, "1"), (-0.0, "-0"), (1e-7, "1e-07"),
            (1e300, "1e+300"), (Double.leastNonzeroMagnitude, "5e-324"), (Float(0.1), "0.1"), (Float(2), "2"),
            (CGFloat(2.5), "2.5"), (CGFloat(3), "3"), (Decimal(string: "0.10")!, "0.1"), (Decimal(12), "12"),
            (NSNull(), "null"), ([Any](), "[]"), ([String: Any](), "{}"), ([1, 2], "[1,2]"), (["b": 1, "a": 2], #"{"a":2,"b":1}"#),
            ([["x": [true]], NSNull(), "y"] as [Any], #"[{"x":[true]},null,"y"]"#), ([Int: Int](), "{}")
        ] as [(Any, String)] {
            XCTAssertEqual(try written(value), text, text)
            XCTAssertNotNil(SealedJSON.read(Array(text.utf8)), "\(text) is JSON")
        }
    }

    /// 1 and true are one thing for some of Foundation's types, and two for JSON.
    func testANumberOfFoundationsStaysWhatItWas() throws {
        for (value, text) in [
            (NSNumber(value: 1), "1"), (NSNumber(value: 0), "0"), (NSNumber(value: true), "true"),
            (NSNumber(value: false), "false"), (NSNumber(value: 0.25), "0.25"), (NSNumber(value: Int64.max), "9223372036854775807"),
            (NSDecimalNumber(string: "2.5"), "2.5")
        ] {
            XCTAssertEqual(try written(value), text)
            XCTAssertEqual(try written(Optional(value) as Any), text)
        }
    }

    func testAnOptionalIsWhatItHoldsAndAnEmptyOneIsNull() throws {
        XCTAssertEqual(try written(Optional<Int>.none as Any), "null")
        XCTAssertEqual(try written(Optional<Int>.some(1) as Any), "1")
        XCTAssertEqual(try written(Optional<Bool>.some(true) as Any), "true")
        XCTAssertEqual(try written(Optional<Int?>.some(.none) as Any), "null")
        XCTAssertEqual(try written(Optional<[String: Double?]>.some(["a": nil, "b": 2]) as Any), #"{"a":null,"b":2}"#)
        XCTAssertEqual(try written([1, nil, 3] as [Int?]), "[1,null,3]")
    }

    func testAJSONValueIsWrittenAsItStands() throws {
        let value: [String: JSONValue] = [
            "text": .string("caf\u{e9}"), "whole": .integer(3), "number": .number(0.5), "even": .number(2), "no": .bool(false),
            "none": .null, "list": .array([.integer(1), .object(["a": .null])])
        ]
        let text = "{\"even\":2,\"list\":[1,{\"a\":null}],\"no\":false,\"none\":null,\"number\":0.5,\"text\":\"caf\u{e9}\",\"whole\":3}"
        XCTAssertEqual(String(decoding: try item(value), as: UTF8.self), "{\"custom_id\":\"a\",\"body\":\(text)}")
        XCTAssertEqual(try written(JSONValue.object(value)), text)
    }

    func testTextsKeepEveryCharacterAndEscapeOnlyWhatJSONDoes() throws {
        let text = "\u{0}\u{1}\u{8}\t\n\u{c}\r\u{1f} \"\\/<>&' \u{7f}\u{80}\u{e9}\u{2028}\u{2029}\u{fffd}\u{feff}\u{1f600}e\u{301}"
        let request = try item([text: [text]], text)
        let read = try XCTUnwrap(SealedJSON.read(request)).value
        XCTAssertEqual(try XCTUnwrap(read["custom_id"]?.string).utf8, Array(text.utf8))
        XCTAssertEqual(read["body"]?.names.map(\.utf8), [Array(text.utf8)])
        XCTAssertEqual(read["body"]?[text]?.list?.first?.string?.utf8, Array(text.utf8))
        XCTAssertEqual(try written("\n\u{1}/\u{2028}\""), "\"\\n\\u0001/\u{2028}\\\"\"")
        // Two spellings of one letter are two names, in the order of their bytes.
        XCTAssertEqual(try written(["b": 1, "a": 2, "B": 3, "\u{e9}": 4, "ab": 5]), "{\"B\":3,\"a\":2,\"ab\":5,\"b\":1,\"\u{e9}\":4}")
    }

    func testABodyThatFoundationReadIsWrittenWithTheSameMeaning() throws {
        let given = #"{"messages":[{"role":"user","content":[{"type":"text","text":"H\u00e9\ud83d\ude00"}]}],"n":1,"on":true,"off":false,"#
            + #""temperature":0.7,"seed":-12,"big":12345678901234567890,"small":1e-9,"stop":null,"tools":[],"schema":{"a":{"b":[[]]}}}"#
        let read = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(given.utf8)) as? [String: Any])
        let raw = try item(read)
        let again = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(raw)) as? [String: Any])
        XCTAssertEqual(try XCTUnwrap(again["body"] as? [String: Any]) as NSDictionary, read as NSDictionary)
        let body = try XCTUnwrap(SealedJSON.read(raw)?.value["body"])
        XCTAssertEqual(body["n"]?.wholeNumber, 1)
        XCTAssertEqual(body["on"]?.bool, true)
        XCTAssertEqual(body["off"]?.bool, false)
        XCTAssertEqual(body["stop"]?.isNull, true)
    }

    func testWhatJSONCannotSayIsRefused() {
        final class Own {}
        struct Pair { let left = 1 }
        enum Word: String { case one }
        for value in [
            Double.nan, Double.infinity, -Double.infinity, Float.nan, Float.infinity, CGFloat.nan, Decimal.nan,
            NSNumber(value: Double.nan), NSNumber(value: Double.infinity), NSDecimalNumber.notANumber, Date(), Data([1]),
            URL(string: "https://unit.test")!, Own(), Pair(), Word.one, Set([1]), [1: 2], ["a": Date()], [1, Own()] as [Any],
            (1, 2), { 1 }, Int.self, Character("a"), JSONValue.number(.nan), JSONValue.array([.number(.infinity)]),
            Optional(Date()) as Any
        ] as [Any] {
            guard case .notJSON? = refusal(["v": value]) else { return XCTFail("not refused: \(value)") }
        }
    }

    func testAValueCanHave256ObjectsAndListsAroundItAndNoMore() throws {
        // The request, its body, and lists.
        let nested = { (lists: Int) in (0..<lists).reduce(1 as Any) { inner, _ in [inner] } }
        let deepest = try item(["v": nested(SealedJSON.maxDepth - 2)])
        XCTAssertNotNil(SealedJSON.read(deepest))
        guard case .tooDeep? = refusal(["v": nested(SealedJSON.maxDepth - 1)]) else { return XCTFail("not refused") }
        let objects = (0..<SealedJSON.maxDepth).reduce(JSONValue.null) { inner, _ in .object(["a": inner]) }
        guard case .tooDeep? = refusal(["v": objects]) else { return XCTFail("not refused") }
        // An empty list or object is one of them, here as where it is read.
        for empty in [[Any](), [String: Any](), JSONValue.array([]), JSONValue.object([:])] as [Any] {
            let around = { (lists: Int) in (0..<lists).reduce(empty) { inner, _ in [inner] } }
            XCTAssertNotNil(SealedJSON.read(try item(["v": around(SealedJSON.maxDepth - 3)])))
            guard case .tooDeep? = refusal(["v": around(SealedJSON.maxDepth - 2)]) else { return XCTFail("not refused") }
        }
    }

    /// On Linux a list that is made one of Foundation's takes everything in it along. So no question may do that.
    func testNoValueIsMadeOneOfFoundationsOnItsWay() {
        let values: [Any] = [Convertible(), [Convertible()], [[Convertible() as Any]], Optional(Convertible()) as Any]
        for value in values {
            guard case .notJSON? = refusal(["v": value]) else { return XCTFail("not refused") }
        }
        XCTAssertEqual(Convertible.conversions.count, 0)
    }

    func testARequestIsWrittenNoFurtherThanABatchCanBe() throws {
        // Each list holds the one before twice: written out, this would never end. So another thread writes it.
        // The text in the innermost list is long enough that some thousand of them reach the limit.
        let refused = expectation(description: "given up")
        let text = String(repeating: "x", count: 4096)
        Thread.detachNewThread {
            let grown = (0..<200).reduce(text as Any) { inner, _ in [inner, inner] }
            if case .refused(.tooLong) = BatchRequest(customId: "a", body: ["v": grown]).item { refused.fulfill() }
        }
        wait(for: [refused], timeout: 30)
        let room = BatchJSON.limit - (try item(["v": ""])).count
        XCTAssertEqual(try item(["v": String(repeating: "x", count: room)]).count, BatchJSON.limit)
        guard case .tooLong? = refusal(["v": String(repeating: "x", count: room + 1)]) else { return XCTFail("not refused") }
    }

    #if canImport(Darwin)
    func testAValueOfFoundationsThatHoldsItselfIsRefused() {
        let list = NSMutableArray()
        list.add(list)
        guard case .tooDeep? = refusal(["v": list]) else { return XCTFail("not refused") }
        let members = NSMutableDictionary()
        members["a"] = members
        guard case .tooDeep? = refusal(["v": members]) else { return XCTFail("not refused") }
        list.removeAllObjects()
        members.removeAllObjects()
    }

    func testAChangeOfWhatWasGivenChangesNothing() throws {
        let list = NSMutableArray(array: ["one", NSString("two")])
        let request = BatchRequest(customId: "a", body: ["v": list])
        list.add("three")
        guard case .json(let bytes) = request.item else { return XCTFail("refused") }
        XCTAssertEqual(String(decoding: bytes, as: UTF8.self), #"{"custom_id":"a","body":{"v":["one","two"]}}"#)
    }
    #endif

    func testNothingOfARequestIsPrinted() {
        let request = BatchRequest(customId: "unit name", body: ["content": "unit words"])
        var dumped = ""
        dump([request], to: &dumped)
        for text in ["\(request)", String(reflecting: request), String(describing: [request]), dumped] {
            XCTAssertFalse(text.contains("unit"), text)
        }
        XCTAssertEqual(request.customId, "unit name")
    }
}
