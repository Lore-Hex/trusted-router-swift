import XCTest
@testable import TrustedRouter

// The rules of the byte formats and of the checks, one at a time: each case is
// right but for one thing. The shared vectors (SealedVectorTests) give whole
// objects, and do not reach every rule alone.
final class SealedFormatTests: XCTestCase {
    /// Refused as a format error with this reason, and a text that names this place.
    private func refuses<T>(
        _ reason: String, _ place: String = "", _ name: String = "", line: UInt = #line, _ run: () throws -> T
    ) {
        let error = refused(reason, name, line: line, run)
        XCTAssertTrue(error is SealedFormatError, name, line: line)
        if !place.isEmpty {
            XCTAssertTrue(error?.message.contains(place) == true, "\(name): \(String(describing: error))", line: line)
        }
    }

    // MARK: - Values

    private let id = "batch_" + String(repeating: "0123456789abcdef", count: 2)
    private var poolId: String { id.replacingOccurrences(of: "batch_", with: "batch_pool_") }

    func testEachValueIsTakenInItsOneForm() throws {
        for (name, read, right, wrong) in [
            ("a text", { try SealedForm.text($0, "text", limit: 5) }, [" ", "~a/b,", "12345"],
             ["", "a\"", "a\\", "a\n", "a\u{7f}", "\u{e9}", "123456"]),
            ("base64", { SealedBytes.base64(try SealedForm.base64($0, "bytes")) }, ["YQ==", "YWI=", "YWJj", "+/+/"],
             ["", "YQ", "YQ=", "YR==", "YWJ=", "YQ==\n", " YQ==", "-_-_", "Y===", "====", "=AAA", "A=AA", "AA=A", "YQ==YQ=="]),
            ("hexadecimal", { try SealedForm.hex($0, "id", digits: 32) }, [String(repeating: "0123456789abcdef", count: 2)],
             ["", String(repeating: "0", count: 31), String(repeating: "0", count: 33), String(repeating: "A", count: 32),
              String(repeating: "g", count: 32)]),
            ("a batch id", { try SealedForm.batchId($0) }, [id, poolId],
             ["", String(id.dropLast()), id + "0", "x" + id, id.uppercased(), "batch_" + id.dropFirst(6).uppercased(),
              poolId.dropLast() + "g",
              id.replacingOccurrences(of: "_", with: "_other_"), "batch_", "batch_pool_"])
        ] as [(String, (String) throws -> String, [String], [String])] {
            for value in right { XCTAssertEqual(try read(value), value, name) }
            for value in wrong { refuses("invalid_value", "", "\(name) \(value)") { try read(value) } }
        }
        XCTAssertTrue(SealedForm.isPoolBatch(poolId))
        XCTAssertFalse(SealedForm.isPoolBatch(id))
    }

    func testBase64InBothAlphabets() {
        for count in 0..<70 {
            let bytes = (0..<count).map { UInt8(truncatingIfNeeded: $0 &* 37 &+ count &* 11) }
            let text = Data(bytes).base64EncodedString()
            XCTAssertEqual(SealedBytes.base64(bytes), text)
            XCTAssertEqual(SealedBytes.unbase64(text), count == 0 ? nil : bytes)
            let url = text.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
            XCTAssertEqual(SealedBytes.unbase64url(url.utf8.map { $0 }[...]), count == 0 ? nil : bytes)
        }
        // The other alphabet's letters, where nothing else is wrong.
        XCTAssertEqual(SealedBytes.unbase64url(Array("-_-_".utf8)[...]), SealedBytes.unbase64("+/+/"))
        for text in ["YQ==", "YR", "Y", "Y+", "Y/", "YQ ", "YQ\n", "Y\u{e9}", "+/+/", "-/-/", "+_+_"] {
            XCTAssertNil(SealedBytes.unbase64url(Array(text.utf8)[...]), text)
        }
        XCTAssertEqual(SealedBytes.unhex("00ff10".utf8), [0, 255, 16])
        for text in ["0", "0G", "FF", " 0", "0x"] { XCTAssertNil(SealedBytes.unhex(text.utf8), text) }
    }

    func testIntegersInBytesNeverTrap() {
        XCTAssertEqual(SealedBytes.u64(Int64.max), [0x7F] + [UInt8](repeating: 0xFF, count: 7))
        XCTAssertEqual(SealedBytes.u64(Int64(-1)), [UInt8](repeating: 0, count: 8))
        XCTAssertEqual(SealedBytes.u32(258), [0, 0, 1, 2])
        XCTAssertEqual(SealedBytes.u32(-1), [0, 0, 0, 0])
        XCTAssertEqual(SealedBytes.u32(.max), [255, 255, 255, 255])
    }

    func testTheKeptItemsOfARunAreAscendingAndNeitherOverlapNorTouch() throws {
        let read = { (items: String) -> [ClosedRange<Int64>] in
            var ranges: [ClosedRange<Int64>] = []
            try SealedForm.keptItems(Array(items.utf8)[...]) { ranges.append($0) }
            return ranges
        }
        XCTAssertEqual(try read("0"), [0...0])
        XCTAssertEqual(try read("0-2,4,6-9007199254740993"), [0...2, 4...4, 6...9_007_199_254_740_993])
        for items in ["", "a", "01", "1-", "-1", "1,,3", "0 ", "10000000000000000", "2-1", "1-1", "3,1", "0,1", "0-2,2",
                      "0-2,3-4", "1-2-3", ",", "0,", "99999999999999999999"] {
            refuses("invalid_value", "", items) { try read(items) }
        }
    }

    /// Each is handed on when it is read, so nothing after the first fault is looked at.
    func testTheKeptItemsEndAtTheFirstFault() {
        for (items, taken) in [
            ("0-2,4,4,6", [0...2, 4...4]), ("7,,9", [7...7]), ("1,2-", [1...1]), ("x,1", [])
        ] as [(String, [ClosedRange<Int64>])] {
            var seen: [ClosedRange<Int64>] = []
            refuses("invalid_value", "", items) {
                try SealedForm.keptItems(Array(items.utf8)[...]) { seen.append($0) }
            }
            XCTAssertEqual(seen, taken, items)
        }
        struct Enough: Error {}
        var count = 0
        XCTAssertThrowsError(try SealedForm.keptItems(Array("0,2,4".utf8)[...]) { _ in
            count += 1
            if count == 2 { throw Enough() }
        }) { XCTAssertTrue($0 is Enough) }
        XCTAssertEqual(count, 2)
    }

    /// Whoever answers can make these two texts as long as an answer. Cut in parts, one of
    /// 32 MiB takes a gigabyte, and in a test build some seconds.
    func testARunAndKeptItemsOfAnyLengthAreRefusedAtOnce() {
        for text in ["--", ",,", "11", "1-", "-,"] {
            let pair = text.utf8.reversed().reduce(UInt16(0)) { $0 << 8 | UInt16($1) }
            let given = [UInt16](repeating: pair.littleEndian, count: 16 << 20).withUnsafeBytes { Array($0) }
            XCTAssertTrue(given.count == 32 << 20 && given.starts(with: text.utf8))
            let start = Date()
            refuses("invalid_value", "", text) { try SealedForm.run(given[...], "run", allowEmpty: true) }
            refuses("invalid_value", "", text) { try SealedForm.keptItems(given[...]) { _ in } }
            XCTAssertLessThan(Date().timeIntervalSince(start), 0.5, text)
        }
    }

    func testTheKeptRunsNameEachIndexOnce() throws {
        let read = { (kept: String) in
            try SealedForm.keptRuns(SealedJSON.read(Array("{\"kept\":\(kept)}".utf8))?.value["kept"], count: 3)
        }
        XCTAssertEqual(try read(#"[{"run":"1-1","items":"0,2"},{"run":"2-1","items":"1"}]"#), ["1-1", "2-1", "1-1"])
        for (kept, place) in [
            ("{}", "list"), ("[1]", "entry"), (#"[{"items":"0-2"}]"#, "run name"),
            (#"[{"run":"1-1","items":"0-3"}]"#, "beyond"),
            (#"[{"run":"1-1","items":"0-2"},{"run":"2-1","items":"3"}]"#, "beyond"),
            // Far beyond: refused before anything is counted through.
            (#"[{"run":"1-1","items":"0-9999999999999999"}]"#, "beyond"),
            (#"[{"run":"1-1","items":"0-1"},{"run":"2-1","items":"1-2"}]"#, "twice"),
            (#"[{"run":"1-1","items":"0-1"}]"#, "every index")
        ] { refuses("invalid_value", place, kept) { try read(kept) } }
        refuses("invalid_value", "list") { try SealedForm.keptRuns(nil, count: 3) }
    }

    func testTheNameOfARun() {
        let read = { (run: String, allowEmpty: Bool) in
            try SealedForm.run(Array(run.utf8)[...], "run", allowEmpty: allowEmpty)
        }
        XCTAssertEqual(try read("", true), "")
        for run in ["0-1", "9223372036854775807-9223372036854775807"] { XCTAssertEqual(try read(run, false), run) }
        for run in ["", "1", "1-0", "01-1", "1-01", "1-1-1", "-1", "1-", "9223372036854775808-1", "1-99999999999999999999",
                    "+1-1", "1- 1", "9223372036854775807-9223372036854775807-", "9223372036854775807-92233720368547758070"] {
            refuses("invalid_value", "run name", run) { try read(run, false) }
        }
    }

    // MARK: - The header

    private static let headers = SealedVectors.file("header-and-id.json")["cases"].entries
    private var poolCase: Vector { get throws {
        try XCTUnwrap(Self.headers.first { $0["name"].text.contains("pool") })
    } }

    /// The header of the Pool case with some of its fields replaced.
    private func fields(_ changes: [Int: [UInt8]] = [:]) throws -> [UInt8] {
        let parsed = try SealedHeader(parsing: try poolCase["header_b64"].base64)
        var all: [[UInt8]] = [
            SealedBytes.u64(1), Array(parsed.suite.rawValue.utf8), Array(parsed.keyId.utf8), Array(parsed.endpoint.utf8),
            Array(parsed.model.utf8), SealedBytes.u64(parsed.count), Array(parsed.owner.utf8), parsed.sealId,
            Array(parsed.resultSuite.rawValue.utf8), parsed.resultPublic, try XCTUnwrap(parsed.pool).encoded()
        ]
        for (place, field) in changes { all[place] = field }
        return SealedBytes.labelled("batch-header", all)
    }

    func testAHeaderIsRefusedForEachField() throws {
        let header = try poolCase["header_b64"].base64
        XCTAssertEqual(try fields(), header)
        let short = SealedBytes.canonical("header-pool", Array("1".utf8), Array("1h".utf8), Array("spot".utf8))
        for (name, raw, place) in [
            ("another label", [0x78] + header.dropFirst(), "label"),
            ("a length that is cut", Array(try fields([10: []]).dropLast()), "truncated length"),
            ("a field that is cut", Array(header.dropLast()), "truncated field"),
            ("a byte after its end", header + [0], "trailing"),
            ("another version", try fields([0: SealedBytes.u64(2)]), ": v"),
            ("a version of one byte", try fields([0: [1]]), "8 bytes"),
            ("a count of no requests", try fields([5: SealedBytes.u64(0)]), "breaks its rule"),
            ("a count over the limit", try fields([5: SealedBytes.u64(50_001)]), "breaks its rule"),
            ("a count beyond every integer", try fields([5: [UInt8](repeating: 0xFF, count: 8)]), "breaks its rule"),
            ("another suite", try fields([1: Array("x25519".utf8)]), "breaks its rule"),
            ("a key id in capitals", try fields([2: [UInt8](repeating: 0x41, count: 32)]), "breaks its rule"),
            ("an endpoint with a quotation mark", try fields([3: Array("/v1\"".utf8)]), "breaks its rule"),
            ("a model outside ASCII", try fields([4: Array("\u{e9}".utf8)]), "breaks its rule"),
            ("a model of one byte that is no text", try fields([4: [0xE9]]), "breaks its rule"),
            ("a short owner", try fields([6: [UInt8](repeating: 0x30, count: 63)]), "breaks its rule"),
            ("a seal id of 15 bytes", try fields([7: [UInt8](repeating: 0, count: 15)]), "breaks its rule"),
            ("a result key of 31 bytes", try fields([9: [UInt8](repeating: 9, count: 31)]), "breaks its rule"),
            ("a term of the pool too few", try fields([10: short]), "truncated")
        ] as [(String, [UInt8], String)] {
            refuses("invalid_header", place, name) { try SealedHeader(parsing: raw) }
        }
        refuses("header_too_large") { try SealedHeader(parsing: header + [UInt8](repeating: 0, count: 4096)) }
        // Every beginning of a header is refused, and so is a length that names more than there is.
        for count in 0..<header.count { refuses("invalid_header", "", "\(count)") { try SealedHeader(parsing: Array(header.prefix(count))) } }
        var far = header
        let start = SealedBytes.labelled("batch-header", []).count
        far.replaceSubrange(start..<(start + 4), with: [0xFF, 0xFF, 0xFF, 0xFF])
        refuses("invalid_header", "truncated field") { try SealedHeader(parsing: far) }
    }

    func testAHeaderIsWrittenWithinItsSizeOnly() throws {
        var header = try SealedHeader(parsing: try poolCase["header_b64"].base64)
        header.model = String(repeating: "m", count: SealedLimits.model)
        XCTAssertNoThrow(try header.encoded())
        header.model += "m"
        refuses("invalid_value", "longer than 1024 bytes") { try header.encoded() }
    }

    func testARefusalHasOneOfTwoReasons() {
        refuses("invalid_value", "refusal reason") {
            try SealedMessages.refusal(id, String(repeating: "0", count: 64), reason: "other")
        }
    }

    // MARK: - Objects in one spelling

    private static func sample(_ object: String) -> String {
        guard let entry = SealedVectors.file("spelling.json")["objects"].entries.first(where: { $0["object"].text == object })
        else { fatalError("no \(object)") }
        return entry["valid_json"].text
    }

    private let summary = SealedFormatTests.sample("final summary")
    private let seal = SealedFormatTests.sample("seal block of a create")
    private let answer = SealedFormatTests.sample("answer as returned")

    /// The text with one part replaced, which is in it once.
    private func changed(_ text: String, _ from: String, _ to: String, line: UInt = #line) -> String {
        XCTAssertEqual(text.components(separatedBy: from).count, 2, from, line: line)
        return text.replacingOccurrences(of: from, with: to)
    }

    /// The text with the value of one member replaced.
    private func changed(_ text: String, member: String, _ value: String, line: UInt = #line) throws -> String {
        let read = try XCTUnwrap(SealedJSON.read(Array(text.utf8)), line: line).value
        let old = String(decoding: try XCTUnwrap(read.spelling(of: member), member, line: line), as: UTF8.self)
        return changed(text, "\"\(member)\":\(old)", "\"\(member)\":\(value)", line: line)
    }

    func testAnObjectIsRefusedForEachRule() throws {
        let wide = "\"\(SealedBytes.base64([UInt8](repeating: 0, count: 1120)))\""
        let finalized = try XCTUnwrap(SealedJSON.read(Array(summary.utf8))?.value["finalized_at"]?.wholeNumber)
        for (name, schema, text, place) in [
            ("another version", .finalSummary, try changed(summary, member: "v", "2"), "v must be 1"),
            ("a number over 2^53", .finalSummary, try changed(summary, member: "completed", "9007199254740994"), "completed"),
            ("a number below zero", .finalSummary, try changed(summary, member: "failed", "-1"), "failed"),
            ("a part of a number", .finalSummary, try changed(summary, member: "failed", "0.5"), "failed"),
            ("another status", .finalSummary, try changed(summary, member: "status", "\"running\""), "status"),
            ("a status that is no string", .finalSummary, try changed(summary, member: "status", "1"), "status"),
            ("a flag that is no flag", .finalSummary, changed(summary, "\"is_byok\":false", "\"is_byok\":1"), "is_byok"),
            ("usage that is no object", .finalSummary, try changed(summary, member: "usage", "[]"), "usage must be an object"),
            ("an empty list of runs", .finalSummary, try changed(summary, member: "kept", "[]"), "kept must be a list"),
            ("an end after its record", .finalSummary, try changed(summary, member: "ended_at", "\(finalized + 1)"), "ended_at"),
            ("runs that no Pool job has", .finalSummary, try changed(summary, member: "batch_id", "\"\(id)\""),
             "exactly for a Pool job"),
            ("a run named twice", .finalSummary,
             try changed(summary, member: "kept", #"[{"run":"1-1","items":"0"},{"run":"1-1","items":"2"}]"#), "run twice"),
            ("runs out of their order", .finalSummary,
             try changed(summary, member: "kept", #"[{"run":"1-1","items":"2"},{"run":"2-1","items":"0"}]"#), "order"),
            ("another suite's encapsulation", .sealBlock, try changed(seal, member: "enc", wide), "enc does not have"),
            ("another suite's result key", .sealBlock,
             try changed(seal, member: "result_key",
                         "{\"suite\":\"\(SealedVectors.x25519)\",\"public_key\":\"\(SealedBytes.base64([UInt8](repeating: 0, count: 1216)))\"}"),
             "public_key does not have"),
            ("no requests", .sealBlock, try changed(seal, member: "count", "0"), "count"),
            ("an encapsulation of no suite", .returnedAnswer,
             try changed(answer, member: "enc", "\"\(SealedBytes.base64([UInt8](repeating: 0, count: 33)))\""), "wrong length"),
            ("a signature of 63 bytes", .returnedAnswer,
             try changed(answer, member: "sig", "\"\(SealedBytes.base64([UInt8](repeating: 0, count: 63)))\""), "wrong length"),
            ("a signature of 65 bytes", .returnedAnswer,
             try changed(answer, member: "sig", "\"\(SealedBytes.base64([UInt8](repeating: 0, count: 65)))\""), "wrong length"),
            ("a ciphertext of its tag alone", .returnedAnswer,
             try changed(answer, member: "ciphertext", "\"\(SealedBytes.base64([UInt8](repeating: 0, count: 16)))\""), "wrong length")
        ] as [(String, SealedSchema, String, String)] {
            let value = try XCTUnwrap(SealedJSON.read(Array(text.utf8)), name).value
            refuses("invalid_value", place, name) { try schema.rebuild(value) }
            refuses("invalid_value", place, name) { try schema.read(Array(text.utf8)) }
        }
    }

    func testStoredBytesAreRefusedByWhatBreaksTheirSpelling() throws {
        let read = { (text: String) in try SealedSchema.finalSummary.read(Array(text.utf8)) }
        XCTAssertNoThrow(try read(summary))
        refuses("not_one_spelling", "not ASCII") { try read(changed(summary, "completed\":", "complet\u{e9}\":")) }
        refuses("not_json") { try read(String(summary.dropFirst())) }
        refuses("duplicate_field") { try read(changed(summary, "\"v\":1", "\"v\":1,\"v\":1")) }
        let batch = "\"batch_id\":\"\(try XCTUnwrap(SealedJSON.read(Array(summary.utf8))?.value["batch_id"]?.string).string)\""
        refuses("invalid_fields") { try read(changed(summary, "\"v\":1,\(batch)", "\(batch),\"v\":1")) }
        refuses("invalid_fields") { try read(changed(summary, "\"v\":1", "\"v\":1,\"w\":1")) }
        refuses("invalid_fields") { try read(changed(summary, "\"v\":1,", "")) }
        for (from, to) in [("\"v\":1", "\"v\":1.0"), ("\"v\":1", "\"v\":1e0"), ("\"failed\":1", "\"failed\":-0"),
                           ("\"v\":1,", "\"v\":1, "), ("\"completed\":", "\"\\u0063ompleted\":")] {
            refuses("not_one_spelling", "", to) { try read(changed(summary, from, to)) }
        }
    }

    /// An answer of the API may give an object's members in any order, but the ones that it has and no others.
    func testAnObjectOfAnAnswerHasItsMembersInAnyOrder() throws {
        let rebuilt = { (text: String) in
            try SealedSchema.returnedAnswer.rebuild(try XCTUnwrap(SealedJSON.read(Array(text.utf8))).value)
        }
        let read = try XCTUnwrap(SealedJSON.read(Array(answer.utf8))).value
        let members = read.names.map { "\"\($0.string)\":" + String(decoding: read.spelling(of: $0.string)!, as: UTF8.self) }
        let object = { (members: [String]) in "{ " + members.joined(separator: " , ") + " }" }
        XCTAssertEqual(members.count, 5)
        XCTAssertEqual(try rebuilt(object(members.reversed())), Array(answer.utf8))
        // Of a member given twice the last counts.
        XCTAssertEqual(try rebuilt(object(["\"index\":\"x\""] + members)), Array(answer.utf8))
        refuses("invalid_fields") { try rebuilt(object(members + ["\"note\":1"])) }
        for place in members.indices {
            var fewer = members
            fewer.remove(at: place)
            refuses("invalid_fields", "", members[place]) { try rebuilt(object(fewer)) }
        }
    }

    /// Whether a member is missing is told before any value is looked at, wherever the two stand.
    func testAMissingMemberIsToldBeforeAWrongValue() throws {
        for schema in [SealedSchema.apiSeal, .signedRefusal, .sealedDetail, .returnedAnswer, .finalSummary] {
            let names = schema.fields.filter { !$0.isOptional }.map(\.name)
            // A list is the value of none of them.
            let rebuilt = { (names: [String]) in
                let text = "{" + names.map { "\"\($0)\":[]" }.joined(separator: ",") + "}"
                return try schema.rebuild(try XCTUnwrap(SealedJSON.read(Array(text.utf8))).value, withRules: false)
            }
            XCTAssertGreaterThan(names.count, 2)
            refuses("invalid_value", "", schema.what) { try rebuilt(names) }
            for missing in names {
                refuses("invalid_fields", "", "\(schema.what) without \(missing)") { try rebuilt(names.filter { $0 != missing }) }
            }
        }
    }

    func testAnObjectThatIsWrittenAgainHasItsSizeAsWell() throws {
        let detail = try changed(
            Self.sample("sealed detail of a validation error"), member: "ciphertext",
            "\"\(SealedBytes.base64([UInt8](repeating: 0, count: 13 * 1024)))\"")
        let value = try XCTUnwrap(SealedJSON.read(Array(detail.utf8))).value
        refuses("too_large") { try SealedSchema.sealedDetail.rebuild(value) }
    }

    func testASummaryHasOneSignature() {
        for text in [#"{"v":1,"sig":"a","sig":"b"}"#, #"{"v":1}"#, "", ","] {
            refuses("invalid_value", "sig field", text) { try SealedMessages.unsigned(Array(text.utf8)) }
        }
        XCTAssertEqual(try SealedMessages.unsigned(Array(#"{"v":1,"sig":"a"}"#.utf8)), Array(#"{"v":1}"#.utf8))
    }

    // MARK: - Answers of the API

    func testAnErrorAnswerIsReadForItsOwnCode() throws {
        let refusal = Self.sample("signed refusal")
        let body = { (code: String) in Array("{\"error\":{\"code\":\"\(code)\",\"refusal\":\(refusal)}}".utf8) }
        XCTAssertEqual(try SealedAnswers.refusal(body("sealing_key_expired")), Array(refusal.utf8))
        refuses("refusal_answer") { try SealedAnswers.refusal(body("other")) }
        refuses("rejected_answer") { try SealedAnswers.detail(body("sealed_request_rejected")) }
        refuses("too_large", "refusal answer exceeds 4096 bytes") {
            try SealedAnswers.refusal(body("sealing_key_expired") + [UInt8](repeating: 0x20, count: 4096))
        }
    }

    func testAReadHasASummaryAndAListOfAnswers() throws {
        let read = { (sealed: String, final: String, results: String) in
            try SealedAnswers.finished(try SealedAnswers.read(
                Array("{\"sealed\":\(sealed),\"final\":\(final),\"results\":\(results)}".utf8), "read"))
        }
        XCTAssertEqual(try read("true", summary, "[\(answer)]").answers.count, 1)
        refuses("read_answer", "", "no list") { try read("true", summary, "{}") }
        refuses("read_answer", "", "no summary") { try read("true", "[]", "[]") }
        refuses("not_sealed") { try read("1", summary, "[]") }
        refuses("read_answer", "", "no object") { try SealedAnswers.summary(try SealedAnswers.read([0x31], "")) }
    }

    func testAnAnswerIsReadWithinItsSizeAndAsUTF8() {
        let read = { (raw: [UInt8]) in try SealedAnswers.read(raw, limit: 4, "answer") }
        XCTAssertNoThrow(try read(Array("[ ] ".utf8)))
        refuses("too_large") { try read(Array("[ ]  ".utf8)) }
        refuses("not_utf8") { try read([0x22, 0xFF, 0x22]) }
        refuses("byte_order_mark") { try read([0xEF, 0xBB, 0xBF, 0x31]) }
        refuses("not_json") { try read(Array("[".utf8)) }
        // The size comes first. An answer without a limit of its own has the library's, and
        // since its size alone is looked at, this one needs no memory for its bytes.
        refuses("too_large") { try read([0xFF, 0xFF, 0xFF, 0xFF, 0xFF]) }
        let size = SealedJSON.maxText + 1
        let long = [UInt8](unsafeUninitializedCapacity: size) { _, count in count = size }
        refuses("too_large", "read answer exceeds 536870912 bytes") { try SealedAnswers.read(long, "read answer") }
    }

    func testAnAnswerToARequestHasASizeLimitToo() throws {
        let value = try XCTUnwrap(SealedJSON.read(Array(answer.utf8))).value
        XCTAssertEqual(try SealedAnswers.answer(value, limit: answer.utf8.count).index, value["index"]?.wholeNumber)
        refuses("too_large") { try SealedAnswers.answer(value, limit: answer.utf8.count - 1) }
        XCTAssertEqual(SealedLimits.answer, 268_435_456)
    }

    // MARK: - The create

    private static let create = SealedVectors.file("sealing.json")["cases"].entries[0]["create_body_json"].text

    func testTheTermsOfAPoolOrderAreKnownAndComplete() throws {
        let read = { (pool: String) in
            try SealedPoolAsSent(try XCTUnwrap(SealedJSON.read(Array(pool.utf8))).value)
        }
        let pool = try read(#"{"finish_within":"1h","max_price":"1"}"#)
        XCTAssertEqual(pool.json, #"{"max_price":"1","finish_within":"1h"}"#)
        XCTAssertEqual(pool.terms.onDeadline, "spot")
        XCTAssertEqual(pool.terms.minPrivacy, "confidential")
        refuses("invalid_fields", "unknown field") { try read(#"{"max_price":"1","finish_within":"1h","note":"x"}"#) }
        refuses("invalid_fields", "finish_within is required") { try read(#"{"max_price":"1"}"#) }
        refuses("invalid_fields", "max_price is required") { try read(#"{"finish_within":"1h"}"#) }
        refuses("invalid_value", "min_privacy") { try read(#"{"max_price":"1","finish_within":"1h","min_privacy":""}"#) }
        refuses("invalid_value", "max_price") { try read(#"{"max_price":1,"finish_within":"1h"}"#) }
        refuses("invalid_value", "object") { try read("[]") }
        refuses("invalid_value", "128") {
            try read(#"{"max_price":"1","finish_within":"\#(String(repeating: "1", count: 129))"}"#)
        }
    }

    func testACreateIsRefusedByItsSizeAndByEachRequestsForm() throws {
        let read = { (text: String) in try SealedCreateBody(parsing: Array(text.utf8)) }
        XCTAssertEqual(try read(Self.create).requests.count, 3)
        refuses("create_too_large") { try read(Self.create + String(repeating: " ", count: SealedLimits.body)) }
        let requests = try XCTUnwrap(SealedJSON.read(Array(Self.create.utf8))?.value["requests"]?.list)
            .map { "\"" + ($0.string?.string ?? "") + "\"" }
        let with = { (second: String) in
            self.changed(Self.create, requests[1], second)
        }
        for (name, request) in [
            ("16 bytes", "\"\(SealedBytes.base64([UInt8](repeating: 0, count: 16)))\""),
            ("another spelling", "\"\(String(repeating: "A", count: 22))B=\""), ("a number", "7"),
            ("an escape", "\"\\u0041\(requests[1].dropFirst(2))")
        ] { refuses("invalid_request", "", name) { try read(with(request)) } }
        for (reason, text) in [
            ("create_not_json", String(Self.create.dropLast())),
            ("duplicate_field", changed(Self.create, "{\"endpoint\"", "{\"endpoint\":\"/v1/x\",\"endpoint\"")),
            ("create_fields", changed(Self.create, "{\"endpoint\"", "{\"note\":1,\"endpoint\"")),
            ("create_fields", "[]"),
            ("count_mismatch", with(requests[1] + "," + requests[1])),
            ("not_one_spelling", changed(Self.create, "{\"v\":1,", "{\"v\":1, ")),
            ("invalid_value", changed(Self.create, "\"/v1/chat/completions\"", "\"/v1/\\\\chat\""))
        ] { refuses(reason, "", reason) { try read(text) } }
        refuses("create_not_json") { try SealedCreateBody(parsing: Array(Self.create.utf8) + [0xFF]) }
    }

    func testACreateIsWrittenWithinItsSize() throws {
        let body = try SealedCreateBody(parsing: Array(Self.create.utf8))
        var header = SealedHeader(
            suite: .x25519, keyId: body.seal.keyId, endpoint: body.endpoint, model: body.model, count: 3,
            owner: String(repeating: "0", count: 64), sealId: body.seal.sealId, result: (.x25519, body.seal.resultPublic),
            pool: nil)
        let frame = try SealedCreateFrame(header, pool: nil)
        // The whole body and its parts have the size that is counted before anything is sealed.
        let sizes = body.requests.map { $0.count - SealedHPKE.tag }
        XCTAssertEqual(frame.fitting(sizes, limit: Self.create.utf8.count), 3)
        XCTAssertEqual(frame.fitting(sizes, limit: Self.create.utf8.count - 1), 2)
        XCTAssertEqual(frame.fitting([.max], limit: SealedLimits.body), 0)
        header.pool = SealedPoolTerms(maxPrice: "1", finishWithin: "1h", onDeadline: nil, minPrivacy: nil)
        refuses("invalid_value", "pool") { try SealedCreateFrame(header, pool: nil) }
        #if canImport(CryptoKit)
        let enc = body.seal.enc
        XCTAssertEqual(try frame.body(enc: enc) { body.requests[$0] }.body, Array(Self.create.utf8))
        refuses("invalid_value", "enc") { try frame.body(enc: Array(enc.dropLast())) { body.requests[$0] } }
        refuses("create_too_large") {
            try frame.body(enc: enc) { _ in [UInt8](repeating: 0, count: SealedLimits.body / 4) }
        }
        #endif
    }

    // MARK: - The checks, on what an epoch signed

    #if canImport(CryptoKit)
    private let epoch = String(repeating: "0", count: 32)

    func testABatchIdIsOnlyForAnEncapsulationOfTheSuitesLength() throws {
        let header = try poolCase["header_b64"].base64
        let enc = try poolCase["enc_b64"].base64
        XCTAssertEqual(try SealedMessages.batchId(header: header, enc: enc), try poolCase["batch_id"].text)
        refuses("invalid_value", "enc") { try SealedMessages.batchId(header: header, enc: Array(enc.dropFirst())) }
    }

    func testAdditionalDataIsOnlyForARequestThatABatchCanHold() throws {
        XCTAssertEqual(try SealedMessages.item(0), SealedBytes.canonical("item", SealedBytes.u64(0)))
        XCTAssertEqual(try SealedMessages.item(49_999), SealedBytes.canonical("item", SealedBytes.u64(49_999)))
        for index in [-1, 50_000, Int.min, Int.max] {
            refuses("invalid_value", "index", "\(index)") { try SealedMessages.item(index) }
        }
    }

    private func view(_ batch: Vector, _ signer: SignerForTests) throws -> SealedBatchView {
        try SealedBatchView(
            header: batch["header_b64"].base64, enc: batch["enc_b64"].base64, epoch: epoch, signingKey: signer.publicKey)
    }

    private var managedCase: Vector { get throws {
        try XCTUnwrap(Self.headers.first {
            !$0["name"].text.contains("pool") && $0["inputs"]["suite"].text == SealedVectors.x25519
        })
    } }

    func testAReceiptAndARefusalNameTheJobsEpochWhichTheirSignaturesDoNotCover() throws {
        let signer = SignerForTests()
        let managed = try view(try managedCase, signer)
        let receipt = SealedBytes.base64(try signer.sign(SealedMessages.receipt(managed.batchId, managed.headerHash)))
        let read = { (epoch: String) in
            try SealedReply.batchObject(managed.binding, try SealedAnswers.read(Array(
                ("{\"id\":\"\(managed.batchId)\",\"sealed\":true,\"seal\":{\"epoch\":\"\(epoch)\","
                    + "\"header_hash\":\"\(managed.headerHash)\",\"receipt\":\"\(receipt)\"}}").utf8), "reply"))
        }
        XCTAssertEqual(try read(epoch), receipt)
        let other = String(repeating: "1", count: 32)
        refuses("receipt_epoch") { try read(other) }
        let reason = SealedMessages.refusalReasons[0]
        let sig = SealedBytes.base64(
            try signer.sign(SealedMessages.refusal(managed.batchId, managed.headerHash, reason: reason)))
        let stored = { (epoch: String) in
            Data("{\"batch_id\":\"\(managed.batchId)\",\"epoch\":\"\(epoch)\",\"reason\":\"\(reason)\",\"sig\":\"\(sig)\"}".utf8)
                .base64EncodedString()
        }
        XCTAssertEqual(try SealedReply.storedRefusal(managed.binding, stored(epoch)), reason)
        refuses("refusal_epoch") { try SealedReply.storedRefusal(managed.binding, stored(other)) }
    }

    func testTheEpochsKeyHas32Bytes() throws {
        refuses("invalid_value", "32 bytes") {
            try SealedBatchView(
                header: try managedCase["header_b64"].base64, enc: try managedCase["enc_b64"].base64, epoch: epoch,
                signingKey: [UInt8](repeating: 1, count: 31))
        }
    }

    func testOneAnswerIsEvidenceOnlyAtAnIndexAndInARunThatTheJobCanHave() throws {
        let signer = SignerForTests()
        let managed = try view(try managedCase, signer)
        let pool = try view(try poolCase, signer)
        let check = { (view: SealedBatchView, index: Int, run: String) in
            let enc = [UInt8](repeating: 1, count: view.parsed.resultSuite.encapsulation)
            let ciphertext = [UInt8](repeating: 0, count: 17)
            let place = SealedMessages.Place(
                batchId: view.batchId, headerHash: view.headerHash, index: index, count: view.count, run: run)
            let sig = try signer.sign(SealedMessages.answer(place, enc: enc, ciphertext: ciphertext))
            try SealedResults.checkSingle(
                SealedReturnedAnswer(index: Int64(index), run: run, enc: enc, ciphertext: ciphertext, sig: sig), view)
        }
        XCTAssertNoThrow(try check(managed, managed.count - 1, ""))
        XCTAssertNoThrow(try check(pool, 0, "1-1"))
        for (view, index, run, number, reason) in [
            (managed, managed.count, "", 2, "answer_index"), (managed, .max, "", 2, "answer_index"),
            (managed, 0, "1-1", 3, "answer_run"), (pool, 0, "", 3, "answer_run")
        ] as [(SealedBatchView, Int, String, Int, String)] {
            let error = refused(reason) { try check(view, index, run) } as? SealedCheckError
            XCTAssertEqual(error?.check, number)
        }
    }
    #endif
}
