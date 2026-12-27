import XCTest
@testable import TrustedRouter

// The strict JSON reader of encrypted batches. It needs no cryptography, so
// these tests run on every platform.
final class SealedJSONTests: XCTestCase {
    private func read(_ text: String) -> SealedDocument? {
        SealedJSON.read(Array(text.utf8))
    }

    /// Whether a member is given twice, and the exact text of each member.
    private func facts(_ text: String, line: UInt = #line) throws -> (repeats: Bool, members: [String: String]) {
        let document = try XCTUnwrap(read(text), text, line: line)
        var members: [String: String] = [:]
        for name in document.value.names {
            members[name.string] = String(decoding: try XCTUnwrap(document.value.spelling(of: name.string)), as: UTF8.self)
        }
        return (document.repeatsAName, members)
    }

    func testWhatIsNotJSONIsRefused() {
        for text in ["", " ", "{", "{\"a\":1}x", "NaN", "{\"a\":Infinity}", "\u{feff}{}", "\"a\nb\"", "01", "[1,]", "-", "1.",
                     ".5", "1e", "+1", "[1 2]", "{\"a\" 1}", "{a:1}", "{\"a\":1,}", "{,}", "[,]", "\"\\x\"", "\"\\u12G4\"",
                     "\"\\u12", "\"\\", "\"", "tru", "True", "[}", "{]", "{\"a\":1]", "[1}", "1 1", "'a'", "--1", "0x1", "1_0"] {
            XCTAssertNil(read(text), text)
        }
        XCTAssertEqual(read("null")?.value.isNull, true)
        XCTAssertEqual(read(" [ ] ")?.value.list?.count, 0)
    }

    func testMembersAndRepeatedNamesAtAnyDepth() throws {
        let found = try facts(#"{"a": {"b":[1, 2]} , "c":"}\"," , "d":-0,"e":true}"#)
        XCTAssertFalse(found.repeats)
        XCTAssertEqual(found.members, ["a": #"{"b":[1, 2]}"#, "c": #""}\",""#, "d": "-0", "e": "true"])
        for text in [#"{"a":1,"b":{"a":1}}"#, #"[{"a":1},{"a":1}]"#, "{}"] {
            XCTAssertFalse(try facts(text).repeats, text)
        }
        for text in [#"{"a":1,"a":1}"#, #"{"a":1,"\u0061":2}"#, #"[0,{"x":[{"k":1 , "k" : 2}]}]"#, #"{"\\":1,"\\":2}"#] {
            XCTAssertTrue(try facts(text).repeats, text)
        }
        XCTAssertEqual(try facts(#" {"a" :[ ] } "#).members, ["a": "[ ]"])
        // Of a name given twice the last counts.
        XCTAssertEqual(read(#"{"a":1,"a":2}"#)?.value["a"]?.wholeNumber, 2)
        // Many names are kept in a set and few in a list. Both notice a repeat.
        for count in [2, 15, 16, 17, 40] {
            let names = (0..<count).map { "\"n\($0)\":0" }
            XCTAssertFalse(try facts("{" + names.joined(separator: ",") + "}").repeats)
            for again in [0, count - 1] {
                XCTAssertTrue(try facts("{" + (names + ["\"n\(again)\":1"]).joined(separator: ",") + "}").repeats)
            }
        }
    }

    func testANameAndAStringAreTheSameByTheirBytes() throws {
        // One accented letter in two spellings: Swift's String calls them equal.
        let value = try XCTUnwrap(read("{\"\u{e9}\":1,\"e\u{301}\":2}"))
        XCTAssertFalse(value.repeatsAName)
        XCTAssertEqual(value.value["\u{e9}"]?.wholeNumber, 1)
        XCTAssertEqual(value.value["e\u{301}"]?.wholeNumber, 2)
        XCTAssertFalse(SealedText("\u{e9}").isSame(as: "e\u{301}"))
        XCTAssertEqual(read(#""\u00e9""#)?.value.string, SealedText("\u{e9}"))
    }

    func testNumbers() {
        let number = { (text: String) in self.read(text)?.value }
        for (text, value) in [("1", 1), ("-0", 0), ("-7", -7), ("9007199254740992", 1 << 53), ("0", 0)] as [(String, Int64)] {
            XCTAssertEqual(number(text)?.spelledInteger, value, text)
            XCTAssertEqual(number(text)?.wholeNumber, value, text)
        }
        for text in ["1.0", "1e0", "10E-1", "9007199254740993", "123456789012345678901234567890", "\"1\"", "true", "null"] {
            XCTAssertNil(number(text)?.spelledInteger, text)
        }
        // Too large is no number of a field. Too far below zero is one below zero, as far as binary64 goes.
        let long = String(repeating: "9", count: 308)
        XCTAssertNil(number(long)?.spelledInteger)
        XCTAssertEqual(number("-9223372036854775808")?.spelledInteger, .min)
        for text in ["-9223372036854775809", "-" + long] { XCTAssertEqual(number(text)?.spelledInteger, .min, text) }
        for text in ["-1.5", "-1e3", "-\(long).5", "-\(long)e1", "-9\(long)", "-" + String(repeating: "9", count: 400),
                     "-" + String(repeating: "9", count: 2000)] { XCTAssertNil(number(text)?.spelledInteger, text) }
        XCTAssertEqual(number("1.0")?.wholeNumber, 1)
        XCTAssertEqual(number("10E-1")?.wholeNumber, 1)
        for text in ["0.5", "1e400", "-1e400", "1e19", "\"1\"", "false", "[1]"] {
            XCTAssertNil(number(text)?.wholeNumber, text)
        }
        // A number of any length is JSON, and one of more than 1,024 characters is no field's value.
        let zeros = { (count: Int) in "1." + String(repeating: "0", count: count) }
        XCTAssertEqual(number(zeros(1022))?.wholeNumber, 1)
        XCTAssertNotNil(number(zeros(1023)))
        XCTAssertNil(number(zeros(1023))?.number)
        XCTAssertEqual(number(zeros(1023))?.publicValue, .integer(1))
    }

    func testHalfASurrogatePairIsKeptAndShownAsAReplacement() throws {
        let text = try XCTUnwrap(read(#""a\ud83dz\ude00\ud83d\ude00\ud83d""#)?.value.string)
        XCTAssertEqual(text.string, "a\u{fffd}z\u{fffd}\u{1f600}\u{fffd}")
        XCTAssertEqual(text.utf8, Array("a\u{fffd}z\u{fffd}\u{1f600}\u{fffd}".utf8))
        var out: [UInt8] = []
        SealedJSON.quote(text, ascii: true, to: &out)
        XCTAssertEqual(String(decoding: out, as: UTF8.self), #""a\ud83dz\ude00\ud83d\ude00\ud83d""#)
        // An escape of half a pair stays one where a string may hold every other character.
        out = []
        SealedJSON.quote(text, ascii: false, to: &out)
        XCTAssertEqual(String(decoding: out, as: UTF8.self), "\"a\\ud83dz\\ude00\u{1f600}\\ud83d\"")
        // A first half beside something that is no second half.
        for (escapes, shown) in [("\\ud83d\\u0041", "\u{fffd}A"), ("\\ud83d\\ue000", "\u{fffd}\u{e000}"),
                                 ("\\ud83d\\ud83d", "\u{fffd}\u{fffd}"), ("\\ud83d\\uffff", "\u{fffd}\u{ffff}")] {
            XCTAssertEqual(read("\"\(escapes)\"")?.value.string?.string, shown, escapes)
        }
        // Two halves of different pairs are not the same name.
        XCTAssertEqual(read(#"{"\ud83d":1,"\ud83e":2}"#)?.repeatsAName, false)
    }

    func testTheSpellingOfAString() {
        let quoted = { (text: String, ascii: Bool) -> String in
            var out: [UInt8] = []
            SealedJSON.quote(SealedText(text), ascii: ascii, to: &out)
            return String(decoding: out, as: UTF8.self)
        }
        let text = "a\"b\\c/\u{8}\t\n\u{c}\r\u{0}\u{1f}\u{7f}\u{e9}\u{20ac}\u{1f600}"
        XCTAssertEqual(
            quoted(text, true), #""a\"b\\c/\b\t\n\f\r\u0000\u001f\u007f\u00e9\u20ac\ud83d\ude00""#)
        XCTAssertEqual(
            quoted(text, false), "\"a\\\"b\\\\c/\\b\\t\\n\\f\\r\\u0000\\u001f\u{7f}\u{e9}\u{20ac}\u{1f600}\"")
        for ascii in [true, false] {
            XCTAssertEqual(read(quoted(text, ascii))?.value.string, SealedText(text))
        }
    }

    func testValidUTF8() {
        let isValid = { (bytes: [UInt8]) -> Bool in
            var codec = UTF8()
            var rest = bytes.makeIterator()
            while true {
                switch codec.decode(&rest) {
                case .scalarValue: continue
                case .emptyInput: return true
                case .error: return false
                }
            }
        }
        let edges: [UInt8] = [0x00, 0x41, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xC1, 0xC2, 0xDF, 0xE0, 0xE1, 0xEC,
                              0xED, 0xEE, 0xEF, 0xF0, 0xF1, 0xF3, 0xF4, 0xF5, 0xFF]
        XCTAssertTrue(SealedJSON.isUTF8([]))
        var valid = 0
        for first in edges {
            XCTAssertEqual(SealedJSON.isUTF8([first]), isValid([first]))
            for second in edges {
                XCTAssertEqual(SealedJSON.isUTF8([first, second]), isValid([first, second]))
                for third in edges {
                    XCTAssertEqual(SealedJSON.isUTF8([first, second, third]), isValid([first, second, third]))
                    let four = [first, second, third, 0x80]
                    XCTAssertEqual(SealedJSON.isUTF8(four), isValid(four), "\(four)")
                    if SealedJSON.isUTF8(four) { valid += 1 }
                }
            }
        }
        XCTAssertGreaterThan(valid, 10)
    }

    /// The gateway's answer to a read of a finished Pool order of so many requests, each kept from a run of its own,
    /// with its long texts left empty.
    private func readOfPoolOrder(_ requests: Int) throws -> [UInt8] {
        let cases = SealedVectors.file("answers.json")["cases"].entries
        let order = try XCTUnwrap(cases.first { $0["name"].text == "pool-x25519" })["read_response_json"].text
        let short = order.replacingOccurrences(of: #""[^"]{40,}""#, with: "\"\"", options: .regularExpression)
        var read = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(short.utf8)) as? [String: Any])
        var summary = try XCTUnwrap(read["final"] as? [String: Any])
        summary["kept"] = [Any](repeating: try XCTUnwrap((summary["kept"] as? [Any])?.first), count: requests)
        read["final"] = summary
        read["results"] = [Any](repeating: try XCTUnwrap((read["results"] as? [Any])?.first), count: requests)
        return Array(try JSONSerialization.data(withJSONObject: read))
    }

    func testLengthDepthAndNumberOfValuesAreBounded() throws {
        let nested = { (depth: Int) in String(repeating: "[", count: depth) + "1" + String(repeating: "]", count: depth) }
        XCTAssertNotNil(read(nested(SealedJSON.maxDepth)))
        XCTAssertNil(read(nested(SealedJSON.maxDepth + 1)))
        XCTAssertNil(read(nested(200_000)))
        XCTAssertNil(read(String(repeating: "{\"a\":", count: 200_000)))
        // An empty list or object is a level like any other.
        for empty in ["[]", "{}", "[ ]", "{\n}"] {
            let around = { (depth: Int) in String(repeating: "[", count: depth) + empty + String(repeating: "]", count: depth) }
            XCTAssertNotNil(read(around(SealedJSON.maxDepth - 1)), empty)
            XCTAssertNil(read(around(SealedJSON.maxDepth)), empty)
        }
        // An object counts as 21 values, a list as 3, a member's name as 2, and all else as one.
        let small = Array(repeating: "{\"\":0}", count: 1000).joined(separator: ",")
        let members = Array(repeating: "\"\":0", count: 1000).joined(separator: ",")
        let counts: [(text: String, values: Int)] = [
            ("0", 1), ("[]", 3), ("{}", 21), ("{\"\":0}", 24), ("[1,[2],3]", 9), ("[true,\"a\",null]", 6),
            ("{\"a\":{\"b\":null},\"c\":[]}", 52), ("{\"a\":0,\"a\":0}", 27), (nested(200), 601),
            ("[\(small)]", 24_003), ("{\(members)}", 3021)
        ]
        for (text, values) in counts {
            XCTAssertNotNil(SealedJSON.read(Array(text.utf8), maxValues: values), "\(values)")
            XCTAssertNil(SealedJSON.read(Array(text.utf8), maxValues: values - 1), "\(values)")
        }
        // The gateway's largest answer is read: all of a Pool order with as many requests as a batch can have.
        for requests in [100, SealedLimits.requests] {
            let order = try readOfPoolOrder(requests)
            let values = 63 * requests + 134
            XCTAssertNotNil(SealedJSON.read(order, maxValues: values))
            XCTAssertNil(SealedJSON.read(order, maxValues: values - 1))
            let read = try SealedAnswers.read(order, "read answer")
            XCTAssertEqual(read["final"]?["kept"]?.list?.count, requests)
            XCTAssertEqual(read["results"]?.list?.count, requests)
        }
        let list = Array("[1,[2],3]".utf8)
        XCTAssertNotNil(SealedJSON.read(list, maxText: list.count))
        XCTAssertNil(SealedJSON.read(list, maxText: list.count - 1))
        // The README gives the numbers of levels and of values.
        XCTAssertEqual(SealedJSON.maxText, 536_870_912)
        XCTAssertEqual(SealedJSON.maxDepth, 256)
        XCTAssertEqual([SealedJSON.maxValues, SealedJSON.maxOpenedValues], [4_000_000, 16_000_000])
    }

    func testThePublicForm() throws {
        let value = try XCTUnwrap(read(#"{"a":[1,-2.5,true,null,"\u00e9"],"b":{},"c":1e2,"d":18446744073709551616}"#)).value
        XCTAssertEqual(value.publicValue, .object([
            "a": .array([.integer(1), .number(-2.5), .bool(true), .null, .string("\u{e9}")]), "b": .object([:]),
            "c": .integer(100), "d": .number(18_446_744_073_709_551_616)
        ]))
        // Swift's String calls these two names equal, and a dictionary has only the last.
        let names = try XCTUnwrap(read("{\"\u{e9}\":1,\"e\u{301}\":2}")).value.publicValue
        XCTAssertEqual(names, .object(["\u{e9}": .integer(2)]))
    }

    // MARK: - Made texts

    /// A fixed sequence, so a failure can be repeated.
    private struct Draws {
        var state: UInt32
        mutating func below(_ bound: Int) -> Int {
            state = state &* 1_103_515_245 &+ 12_345
            return Int(state >> 8) % bound
        }
        mutating func pick<T>(_ values: [T]) -> T { values[below(values.count)] }
    }

    private struct Made {
        var repeats = false
        var members: [String: String] = [:]
    }

    private static let names = ["a", "b", "status", "", "\\", "\"", "\u{e9}", "{", "}:,[", "__proto__", "1"]

    private func spell(_ text: String, _ draws: inout Draws) -> String {
        if draws.below(3) == 0 {
            return "\"" + text.utf16.map { String(format: "\\u%04x", Int($0)) }.joined() + "\""
        }
        var out: [UInt8] = []
        SealedJSON.quote(SealedText(text), ascii: draws.below(2) == 0, to: &out)
        return String(decoding: out, as: UTF8.self)
    }

    private func value(_ depth: Int, _ draws: inout Draws, _ made: inout Made) -> String {
        let space = { (draws: inout Draws) in draws.pick(["", "", "", " ", "\n", "\t \r\n"]) }
        switch draws.below(depth > 3 ? 5 : 8) {
        case 0: return draws.pick(["true", "false", "null"])
        case 1: return spell(draws.pick(Self.names), &draws)
        case 2: return draws.pick(["0", "-0", "17", "-9007199254740993"])
        case 3: return draws.pick(["1.0", "-0.5", "1e3", "2E-7", "0.10e+2"])
        case 4: return draws.pick(["[]", "{}", "[ ]", "{ }"])
        case 5:
            let items = (0...draws.below(3)).map { _ in
                space(&draws) + value(depth + 1, &draws, &made) + space(&draws)
            }
            return "[" + items.joined(separator: ",") + "]"
        default:
            var seen: Set<String> = []
            let members = (0...draws.below(4)).map { _ -> String in
                let name = draws.pick(Self.names)
                if !seen.insert(name).inserted { made.repeats = true }
                let text = value(depth + 1, &draws, &made)
                if depth == 0 { made.members[name] = text }
                return space(&draws) + spell(name, &draws) + space(&draws) + ":" + space(&draws) + text + space(&draws)
            }
            return "{" + members.joined(separator: ",") + "}"
        }
    }

    /// Texts made at random, each with its facts known from how it was made.
    func testTheReaderAgreesWithMadeTexts() throws {
        var draws = Draws(state: 20_261_224)
        var (repeats, members) = (0, 0)
        for _ in 0..<3000 {
            var made = Made()
            let text = " " + value(0, &draws, &made) + "\n"
            let found = try facts(text)
            XCTAssertEqual(found.repeats, made.repeats, text)
            XCTAssertEqual(found.members, made.members, text)
            #if canImport(Darwin)
            // Foundation's parser, for the values. It keeps the first of a name given twice.
            if !made.repeats {
                let other = try JSONDecoder().decode(JSONValue.self, from: Data(text.utf8))
                XCTAssertEqual(read(text)?.value.publicValue, other, text)
            }
            #endif
            repeats += made.repeats ? 1 : 0
            members += found.members.count
        }
        XCTAssertGreaterThan(repeats, 100)
        XCTAssertGreaterThan(members, 1000)
    }

    /// Texts that were cut or changed in one place: each is read or refused, and
    /// what `JSONDecoder` refuses is refused. (It takes some texts that were cut
    /// after a whole token, so the other direction is left to the test above. An
    /// `e` is not put in: it can make a number that no `Double` holds.)
    func testCutAndChangedTexts() {
        var draws = Draws(state: 7)
        let bytes = Array("{}[],:\"\\u01-+. ntfa\u{e9}".utf8)
        var (taken, refused) = (0, 0)
        for _ in 0..<4000 {
            var made = Made()
            var text = Array(value(0, &draws, &made).utf8)
            switch draws.below(4) {
            case 0: text.removeLast(min(text.count, 1 + draws.below(3)))
            case 1: text.insert(draws.pick(bytes), at: draws.below(text.count + 1))
            case 2: text[draws.below(text.count)] = draws.pick(bytes)
            default: text.remove(at: draws.below(text.count))
            }
            let isRead = SealedJSON.read(text) != nil
            if isRead { taken += 1 } else { refused += 1 }
            #if canImport(Darwin)
            guard SealedJSON.isUTF8(text) else { continue }
            if (try? JSONDecoder().decode(JSONValue.self, from: Data(text))) == nil {
                XCTAssertFalse(isRead, String(decoding: text, as: UTF8.self))
            }
            #endif
        }
        XCTAssertGreaterThan(taken, 300)
        XCTAssertGreaterThan(refused, 300)
    }
}
