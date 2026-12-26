import XCTest
@testable import TrustedRouter

// The job file: the shared vectors, each member changed alone, and how one is
// changed on the disk.
final class SealedJobTests: XCTestCase {
    private static let cases = SealedVectors.file("job-file.json")["cases"].entries

    static func text(_ variant: String) -> String {
        guard let entry = cases.first(where: { $0["variant"].text == variant }) else { fatalError("no \(variant)") }
        return entry["job_file_json"].text
    }

    private func refuses<T>(
        _ reason: String, _ place: String = "", _ name: String = "", line: UInt = #line, _ run: () throws -> T
    ) {
        let error = refused(reason, name, line: line, run)
        XCTAssertTrue(error is SealedJobFileError, "\(name) \(String(describing: error))", line: line)
        XCTAssertTrue(
            place.isEmpty || error?.message.contains(place) == true, "\(name): \(String(describing: error))", line: line)
    }

    // MARK: - The spelling, which needs no cryptography

    func testTheFormsAndTheSpellingOfTheSharedFiles() throws {
        var written = 0
        for entry in Self.cases {
            let text = entry["job_file_json"].text
            guard entry["expect"]["accepted"].flag else { continue }
            let job = try SealedJobRecord(form: Array(text.utf8))
            let expected = entry["expect"]["written_as_read"].flag ? text : entry["expect"]["writer_json"].text
            XCTAssertEqual(String(decoding: job.encoded(), as: UTF8.self), expected, entry["variant"].text)
            written += 1
        }
        XCTAssertEqual(written, 13)
    }

    func testCustomIdsKeepWhatNoTextHolds() throws {
        // Half of a surrogate pair stays what it is, so the file is written back as it was.
        let text = Self.text("x25519_sealed")
        let ids = try XCTUnwrap(SealedJSON.read(Array(text.utf8))?.value.spelling(of: "custom_ids"))
        let changed = text.replacingOccurrences(
            of: String(decoding: ids, as: UTF8.self), with: #"["\ud83d","\u0000\u007f\u00e9\"\\/","\ud83d\ude00"]"#)
        let job = try SealedJobRecord(form: Array(changed.utf8))
        XCTAssertEqual(String(decoding: job.encoded(), as: UTF8.self), changed)
        XCTAssertEqual(job.customIds?.map(\.string), ["\u{fffd}", "\0\u{7f}\u{e9}\"\\/", "\u{1f600}"])
    }

    /// Another program can read the file in any encoding that has ASCII in it.
    func testWhatIsWrittenIsASCII() throws {
        let path = "/data/Auftr\u{e4}ge \u{2603}/\u{1f600}\u{7f}.json"
        var job = try SealedJobRecord(form: Array(Self.text("x25519_sealed").utf8))
        job.replaces = SealedJobRecord.Replaces(
            batchId: job.batchId, header: job.header, enc: job.enc, epochId: job.epoch.id,
            resultSigningKey: job.epoch.resultSigningKey, jobFile: SealedText(path))
        job.customIds = (0..<job.count).map { SealedText("\($0) \u{e9}") }
        let written = job.encoded()
        XCTAssertTrue(written.allSatisfy { $0 < 0x80 })
        XCTAssertTrue(String(decoding: written, as: UTF8.self).contains(#"/data/Auftr\u00e4ge \u2603/\ud83d\ude00"#))
        XCTAssertEqual(try SealedJobRecord(form: written).replaces?.jobFile, SealedText(path))
    }

    func testAJobFileThatDoesNotParseCarriesNothingOfItself() throws {
        let raw = Array(Self.text("x25519_sealed").utf8)
        for damaged in [Array(raw.dropLast()), raw.prefix(40) + [0xFF] + raw.dropFirst(40), [0xEF, 0xBB, 0xBF] + raw] {
            refuses("job_file_invalid", "not JSON") { try SealedJobRecord(form: damaged) }
        }
        refuses("job_file_invalid", "an object") { try SealedJobRecord(form: Array("[]".utf8)) }
        refuses("job_file_invalid", "too large") {
            try SealedJobRecord(form: [UInt8](repeating: 0x20, count: SealedLimits.jobFile + 1))
        }
        for version in ["1e0", "1.0", "\"1\"", "true", "0", "9007199254740993"] {
            refuses("job_file_version", "of version 1", version) {
                try SealedJobRecord(form: Array("{\"v\":\(version)}".utf8))
            }
        }
        refuses("job_file_version", "version 2, newer") { try SealedJobRecord(form: Array(#"{"v":2}"#.utf8)) }
        refuses("job_file_invalid", "must hold v") { try SealedJobRecord(form: Array("{}".utf8)) }
    }

    /// Nothing that holds a job shows it, whichever way it is printed.
    func testAJobPrintsNothingOfWhatItHolds() throws {
        let job = try SealedJobRecord(form: Array(Self.text("x25519_sealed").utf8))
        guard case .seed(let seed) = job.holder else { return XCTFail("no seed") }
        let hidden = [SealedBytes.base64(seed), "\(seed)", "\(seed.prefix(4))".replacingOccurrences(of: "]", with: ""),
                      job.model, job.batchId]
        var dumped = ""
        dump(job, to: &dumped)
        dump(job.holder, to: &dumped)
        for text in [dumped, "\(job)", String(reflecting: job), "\(job.holder)", String(reflecting: job.holder)] {
            for value in hidden { XCTAssertFalse(text.contains(value), text) }
        }
        XCTAssertEqual(Mirror(reflecting: job).children.count, 0)
    }

    #if canImport(CryptoKit)

    /// The same for what a text goes through before it is a job, a request or an answer, and for a part of it:
    /// each part is a place in the whole text.
    func testNothingInsideTheLibraryShowsTheTextThatItHolds() throws {
        let folder = try SealedFolder(self)
        let (words, file) = ("unit words", Self.text("x25519_sealed"))
        try folder.write("orders.sealed.json", file)
        let reading = SealedFiles().readRegularFile(folder.file("orders.sealed.json"), limit: SealedLimits.jobFile)
        guard case .read(let bytes, _) = reading else { return XCTFail("not read") }
        let job = try SealedJobRecord(parsing: bytes)
        guard case .seed(let seed) = job.holder else { return XCTFail("no seed") }
        let document = try XCTUnwrap(SealedJSON.read(bytes))
        let key = try XCTUnwrap(document.value["result_key"])
        let stored = try XCTUnwrap(key["private_seed"])
        let request = BatchRequest(customId: "a", body: ["content": words])
        let sent = SealedRequest(path: "/", headers: ["x-unit": words], body: Array(words.utf8))
        let answer = SealedHTTPAnswer(status: 200, retryAfter: nil, body: Array(words.utf8))
        let detail = try SealedAnswers.detailPlaintext(
            Array("{\"index\":0,\"rule\":\"unit\",\"message\":\"\(words)\"}".utf8), count: 1)
        // What waits for a shared secret or for the rest of an answer holds it for a moment.
        let first = FirstOutcome<Data>()
        first.settle(.success(Data(seed)))
        let exchange = SealedExchange(limit: 64, reads: .every)
        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }
        let notSent = session.dataTask(with: try XCTUnwrap(URL(string: "http://127.0.0.1/")))
        exchange.urlSession(session, dataTask: notSent, didReceive: Data(words.utf8))
        var writer = SealedWriter(anyOrder: true)
        writer.append(words)
        let values: [Any] = [
            reading, document, document.value, try XCTUnwrap(document.value["endpoint"]), key, stored,
            try XCTUnwrap(stored.string), job, job.holder, request, request.item, sent, answer,
            SealedReceived.answer(answer), detail, first, exchange, writer
        ]
        // As a text, and as its bytes one after another, whatever a dump puts between them.
        let numbers = { (text: String) in "," + text.split { !("0"..."9" ~= $0) }.joined(separator: ",") + "," }
        for value in values {
            var dumped = ""
            dump(value, to: &dumped)
            let children = Mirror(reflecting: value).children.map { "\($0)" }
            if !(value is SealedReceived) { XCTAssertEqual(children, [], "\(type(of: value))") }
            for text in [dumped, "\(value)", String(reflecting: value), "\([value])", "\(Optional(value) as Any)"] + children {
                for held in [seed, Array(base64(seed).utf8), Array(words.utf8)] {
                    XCTAssertFalse(text.contains(String(decoding: held, as: UTF8.self)), "\(type(of: value))")
                    XCTAssertFalse(numbers(text).contains(numbers("\(held)")), "\(type(of: value))")
                }
            }
        }
    }

    // MARK: - The shared vectors

    private static let reasons = [
        "json": "job_file_invalid", "members": "job_file_invalid", "forms": "job_file_invalid", "state": "job_file_invalid",
        "receipt": "job_file_invalid", "refusal": "job_file_invalid", "custom_ids": "job_file_invalid",
        "seed": "job_file_seed_mismatch", "version": "job_file_version", "batch_id": "job_file_mismatch",
        "header_fields": "job_file_mismatch", "result_key": "job_file_mismatch", "epoch": "job_file_mismatch",
        "replaces": "job_file_mismatch"
    ]

    func testTheSharedJobFiles() async throws {
        try await runVectors("job-file.json", sets: ["cases": { try await self.sharedFile($0) }], leftOut: [
            "cases": Dictionary(uniqueKeysWithValues: [
                "6 xwing_sealed", "7 xwing_accepted", "8 xwing_refused", "9 xwing_external", "10 xwing_replaces",
                "11 xwing_seed_not_of_its_public_key"
            ].map { ($0, SealedVectors.noXWing) })
        ])
        XCTAssertEqual(Self.cases.count, 41)
        XCTAssertEqual(
            Set(Self.cases.compactMap { $0["expect"].has("rule") ? $0["expect"]["rule"].text : nil }), Set(Self.reasons.keys))
    }

    private func sharedFile(_ entry: Vector) async throws -> String? {
        let (name, text) = (entry["variant"].text, entry["job_file_json"].text)
        let read = { try SealedJobRecord(parsing: Array(text.utf8)) }
        if text.range(of: #""result_key":\{"suite":"xwing[^}]*"private_seed""#, options: .regularExpression) != nil {
            // The seed's key pair needs ML-KEM-768, so even a wrong one is not noticed here.
            XCTAssertTrue(refused("xwing_unavailable", name) { try read() } is SealedCryptoUnavailableError)
            return SealedVectors.noXWing
        }
        guard entry["expect"]["accepted"].flag else {
            refuses(try XCTUnwrap(Self.reasons[entry["expect"]["rule"].text]), "", name) { try read() }
            return nil
        }
        let job = try read()
        XCTAssertEqual(try job.checkedBytes(), job.encoded(), name)
        guard entry.has("answer") else { return nil }
        guard job.resultSuite == .x25519 else { return SealedVectors.noXWing }
        let returned = try SealedAnswers.answer(
            try XCTUnwrap(SealedJSON.read(entry["answer"]["returned_json"].utf8)).value)
        let open: SealedOpen
        switch job.holder {
        case .seed(let seed): open = try SealedRecipient.opens(job.resultSuite, seed: seed)
        case .external: open = SealedVectors.opens(with: entry["result_key"]["private_hex"].hex)
        }
        let opened = try await SealedResults.open(returned, try job.view(), open)
        XCTAssertEqual(opened, entry["answer"]["plaintext"].utf8, name)
        return nil
    }

    // MARK: - One member changed in a file that is otherwise whole

    /// The file with the value of one member of an object replaced, by its path
    /// of names. Nil takes the member away, and one that is not there is added.
    static func changed(_ variant: String, _ path: [String], _ value: String?) -> String {
        changed(text: text(variant), path[...], value)
    }

    private static func changed(text: String, _ path: ArraySlice<String>, _ value: String?) -> String {
        guard let name = path.first, let read = SealedJSON.read(Array(text.utf8))?.value else { fatalError("no \(path)") }
        guard let old = read.spelling(of: name).map({ String(decoding: $0, as: UTF8.self) }) else {
            guard path.count == 1, let value else { fatalError("no \(path)") }
            return "{\"\(name)\":\(value)," + text.dropFirst()
        }
        let member = "\"\(name)\":\(old)"
        precondition(text.components(separatedBy: member).count == 2)
        guard path.count == 1, value == nil else {
            let new = path.count == 1 ? value ?? "" : changed(text: old, path.dropFirst(), value)
            return text.replacingOccurrences(of: member, with: "\"\(name)\":\(new)")
        }
        return text.replacingOccurrences(of: "," + member, with: "").replacingOccurrences(of: member + ",", with: "")
    }

    private func member(_ variant: String, _ name: String) throws -> SealedText {
        try XCTUnwrap(SealedJSON.read(Array(Self.text(variant).utf8))?.value[name]?.string)
    }

    private func quoted(_ bytes: some Sequence<UInt8>) -> String {
        "\"\(SealedBytes.base64(Array(bytes)))\""
    }

    func testEachMemberChangedAloneIsRefused() throws {
        let refusal = String(
            decoding: try XCTUnwrap(SealedBytes.unbase64(try member("x25519_refused", "refusal").bytes)), as: UTF8.self)
        let receipt = "\"\(try member("x25519_accepted", "receipt").string)\""
        let sealed = try SealedJobRecord(form: Array(Self.text("x25519_sealed").utf8))
        let document = String(decoding: sealed.evidence.document, as: UTF8.self)
        let key = try XCTUnwrap(SealingDocument(parsing: sealed.evidence.document).epochs.first {
            $0.epochId == sealed.epoch.id
        }?.keys.first { $0.suite.isSame(as: SealedVectors.x25519) })
        let otherKey = document.replacingOccurrences(
            of: SealedBytes.base64(key.publicKey), with: SealedBytes.base64([UInt8](repeating: 9, count: 32)))
        XCTAssertNotEqual(document, otherKey)
        let resultKey = "{\"suite\":\"\(SealedVectors.x25519)\",\"public_key\":\(quoted(sealed.resultPublic))"
        guard case .seed(let seed) = sealed.holder else { return XCTFail("no seed") }
        let otherHalf = sealed.resultPublic.dropLast() + [sealed.resultPublic[31] ^ 1]
        for (name, variant, path, value, reason, place) in [
            ("a fraction for the count", "x25519_sealed", ["count"], "3.0", "job_file_invalid", "whole number"),
            ("a count above 2^53", "x25519_sealed", ["count"], "9007199254740993", "job_file_invalid", "whole number"),
            ("another count", "x25519_sealed", ["count"], "4", "job_file_mismatch", "count"),
            ("a count of more than 31 bits", "x25519_sealed", ["count"], "2147483648", "job_file_mismatch", "count"),
            ("a count below zero", "x25519_sealed", ["count"], "-3", "job_file_mismatch", "count"),
            ("one below what 64 bits hold", "x25519_sealed", ["count"], "-9223372036854775809", "job_file_mismatch", "count"),
            ("the longest that binary64 has", "x25519_sealed", ["count"], "-" + String(repeating: "9", count: 308),
             "job_file_mismatch", "count"),
            ("one that it has not", "x25519_sealed", ["count"], "-" + String(repeating: "9", count: 309),
             "job_file_invalid", "whole number"),
            ("a longer one", "x25519_sealed", ["count"], "-" + String(repeating: "9", count: 400), "job_file_invalid",
             "whole number"),
            ("another endpoint", "x25519_sealed", ["endpoint"], "\"/v1/responses\"", "job_file_mismatch", "endpoint"),
            ("an unknown member of result_key", "x25519_sealed", ["result_key"],
             "\(resultKey),\"private_seed\":\(quoted(seed)),\"note\":1}", "job_file_invalid", "result_key must hold"),
            ("neither a seed nor an external name", "x25519_sealed", ["result_key", "private_seed"], nil,
             "job_file_invalid", "exactly one"),
            ("both of them", "x25519_sealed", ["result_key"],
             "\(resultKey),\"private_seed\":\(quoted(seed)),\"external\":\"x\"}", "job_file_invalid", "exactly one"),
            ("an empty external name", "x25519_external", ["result_key", "external"], "\"\"", "job_file_invalid", "external"),
            ("a short seed", "x25519_sealed", ["result_key", "private_seed"], "\"AAAA\"", "job_file_invalid", "32 bytes"),
            // The seed does not give this public half, and that says more than that the header has another.
            ("a changed byte of the public half", "x25519_sealed", ["result_key", "public_key"], quoted(otherHalf),
             "job_file_seed_mismatch", "private_seed does not give"),
            ("another public half of an outside key", "x25519_external", ["result_key", "public_key"], quoted(otherHalf),
             "job_file_mismatch", "the result key is not the header's"),
            ("another suite of the result key", "x25519_sealed", ["result_key", "suite"], "\"other\"", "job_file_invalid", "suite"),
            ("an unknown state", "x25519_sealed", ["state"], "\"Accepted\"", "job_file_invalid", "state must be"),
            ("a sealed job without its body", "x25519_sealed", ["body"], nil, "job_file_invalid", "sealed job file"),
            ("a refused job without its body", "x25519_refused", ["body"], nil, "job_file_invalid", "refused job file"),
            ("a refused job with a receipt", "x25519_refused", ["refusal"],
             "\"\(try member("x25519_refused", "refusal").string)\",\"receipt\":\(receipt)", "job_file_invalid", "refused job file"),
            ("a refusal of another epoch", "x25519_refused", ["refusal"],
             quoted(refusal.replacingOccurrences(of: "\"epoch\":\"6", with: "\"epoch\":\"f").utf8), "job_file_mismatch",
             "another epoch"),
            ("a refusal in another spelling", "x25519_refused", ["refusal"],
             quoted(refusal.replacingOccurrences(of: ",\"epoch\"", with: ", \"epoch\"").utf8), "job_file_invalid", "one spelling"),
            ("a receipt of 63 bytes", "x25519_accepted", ["receipt"], quoted([UInt8](repeating: 1, count: 63)),
             "job_file_invalid", "64 bytes"),
            ("a body outside the folder", "x25519_sealed", ["body"], "\"../orders.sealed.body\"", "job_file_invalid", "bare file name"),
            ("a body that names a folder", "x25519_sealed", ["body"], "\"..\"", "job_file_invalid", "bare file name"),
            ("a body with a zero in its name", "x25519_sealed", ["body"], "\"orders\\u0000\"", "job_file_invalid", "bare file name"),
            ("a body with a backslash", "x25519_sealed", ["body"], "\"a\\\\b\"", "job_file_invalid", "bare file name"),
            ("an epoch time as text", "x25519_sealed", ["epoch", "seal_not_after"], "\"1\"", "job_file_invalid", "whole number"),
            ("an epoch time below zero", "x25519_sealed", ["epoch", "seal_not_after"], "-1", "job_file_invalid", "whole number"),
            ("another end of sealing", "x25519_sealed", ["epoch", "seal_not_after"], "1", "job_file_mismatch", "times"),
            ("another end of opening", "x25519_sealed", ["epoch", "open_not_after"], "1", "job_file_mismatch", "times"),
            ("another key of the epoch", "x25519_sealed", ["epoch", "result_signing_key"],
             quoted([UInt8](repeating: 1, count: 32)), "job_file_mismatch", "result_signing_key"),
            ("an epoch that the document does not name", "x25519_sealed", ["epoch", "id"],
             "\"\(String(repeating: "0", count: 32))\"", "job_file_mismatch", "not named"),
            ("an epoch that is no id", "x25519_sealed", ["epoch", "id"], "\"\(sealed.epoch.id.uppercased())\"",
             "job_file_invalid", "hex digits"),
            ("a sealing key that its id does not name", "x25519_sealed", ["key_evidence", "document"],
             quoted(otherKey.utf8), "job_file_mismatch", "does not match its key_id"),
            ("an empty attestation", "x25519_sealed", ["key_evidence", "att"], "\"\"", "job_file_invalid", "att"),
            ("a key document that is none", "x25519_sealed", ["key_evidence", "document"], "\"e30=\"", "job_file_invalid",
             "not a sealing-key document"),
            ("base64 without its padding", "x25519_sealed", ["enc"],
             quoted(sealed.enc).replacingOccurrences(of: "=", with: ""), "job_file_invalid", "standard base64"),
            ("a custom id that is no string", "x25519_sealed", ["custom_ids"], #"["a",1,"c"]"#, "job_file_invalid", "custom_ids"),
            ("custom ids that are no list", "x25519_sealed", ["custom_ids"], "{}", "job_file_invalid", "custom_ids"),
            ("an unnamed replaced file", "x25519_replaces", ["replaces", "job_file"], "\"\"", "job_file_invalid", "job_file"),
            ("a replaced batch without a header", "x25519_replaces", ["replaces", "header"], "\"AAAA\"", "job_file_invalid",
             "header and enc"),
            ("a replaced batch with an unknown member", "x25519_replaces", ["replaces", "job_file"], "\"a\",\"note\":1",
             "job_file_invalid", "replaces must hold")
        ] as [(String, String, [String], String?, String, String)] {
            refuses(reason, place, name) {
                try SealedJobRecord(parsing: Array(Self.changed(variant, path, value).utf8))
            }
        }
    }

    /// On a watch an `Int` has 32 bits. A count that does not fit there is still held against the header's first.
    func testTheCountIsHeldAgainstTheHeadersBeforeItIsNarrowed() throws {
        XCTAssertEqual(try SealedJobRecord.narrowed(3, header: Int32(3)), 3)
        XCTAssertEqual(try SealedJobRecord.narrowed(50_000, header: Int32?.none), 50_000)
        for count in [4, 2_147_483_648, .min] as [Int64] {
            refuses("job_file_mismatch", "is not the header's") { try SealedJobRecord.narrowed(count, header: Int32(3)) }
        }
        for count in [2_147_483_648, .min] as [Int64] {
            refuses("job_file_invalid", "whole number") { try SealedJobRecord.narrowed(count, header: Int32?.none) }
        }
    }

    /// One fault in the file `x25519_replaces`: a member with another value, without one, or added.
    struct Fault {
        let path: [String]
        let value: String?
        let reason: String
        let place: String

        init(_ path: [String], _ value: String?, _ place: String, _ reason: String = "job_file_invalid") {
            (self.path, self.value, self.place, self.reason) = (path, value, place, reason)
        }

        /// Whether both can be in one file.
        func isBeside(_ other: Fault) -> Bool {
            !path.starts(with: other.path) && !other.path.starts(with: path)
        }
    }

    /// Faults in the order in which every client of encrypted batches looks for them.
    static func faults() throws -> [Fault] {
        let bytes = { (value: UInt8, count: Int) in "\"\(SealedBytes.base64([UInt8](repeating: value, count: count)))\"" }
        let (short, digits) = ("\"AAAA\"", String(repeating: "0", count: 32))
        let other = [UInt8](repeating: 7, count: 32)
        let otherKey = "{\"suite\":\"\(SealedVectors.x25519)\",\"public_key\":\"\(SealedBytes.base64(try SealedRecipient.publicHalf(.x25519, seed: other)))\""
            + ",\"private_seed\":\(bytes(7, 32))}"
        let mismatch = "job_file_mismatch"
        return [
            Fault(["v"], "2", "version 2, newer", "job_file_version"),
            Fault(["note"], "1", "the job file must hold v"),
            Fault(["header"], "\"x\"", "header must be standard base64"),
            Fault(["enc"], "\"x\"", "enc must be standard base64"),
            Fault(["header"], short, "not a sealed batch's"),
            Fault(["enc"], short, "not a sealed batch's"),
            Fault(["batch_id"], "1", "batch_id must be a string"),
            Fault(["batch_id"], "\"batch_\(digits)\"", "batch_id is not the hash", mismatch),
            Fault(["count"], "3.5", "a whole number"),
            Fault(["count"], "4", "the endpoint, model or count", mismatch),
            Fault(["result_key", "note"], "1", "result_key must hold"),
            Fault(["result_key", "suite"], "\"other\"", "result_key.suite"),
            Fault(["result_key", "public_key"], short, "result_key.public_key must be 32 bytes"),
            Fault(["result_key", "external"], "\"x\"", "exactly one"),
            Fault(["result_key", "private_seed"], short, "result_key.private_seed must be 32 bytes"),
            Fault(["result_key", "private_seed"], bytes(7, 32), "does not give its public_key", "job_file_seed_mismatch"),
            Fault(["result_key"], otherKey, "the result key is not the header's", mismatch),
            Fault(["epoch", "note"], "1", "epoch must hold"),
            Fault(["epoch", "id"], "\"x\"", "epoch.id must be 32"),
            Fault(["epoch", "result_signing_key"], short, "epoch.result_signing_key must be 32 bytes"),
            Fault(["epoch", "seal_not_after"], "-1", "epoch.seal_not_after must be"),
            Fault(["epoch", "open_not_after"], "-1", "epoch.open_not_after must be"),
            Fault(["key_evidence", "note"], "1", "key_evidence must hold"),
            Fault(["key_evidence", "document"], "\"x\"", "key_evidence.document must be"),
            Fault(["key_evidence", "att"], "\"\"", "key_evidence.att must be"),
            Fault(["key_evidence", "custody_list"], "\"x\"", "key_evidence.custody_list must be"),
            Fault(["key_evidence", "custody_bundle"], "\"x\"", "key_evidence.custody_bundle must be"),
            Fault(["key_evidence", "document"], short, "not a sealing-key document"),
            Fault(["epoch", "id"], "\"\(digits)\"", "epoch is not named", mismatch),
            Fault(["epoch", "result_signing_key"], bytes(1, 32), "epoch.result_signing_key is not", mismatch),
            Fault(["epoch", "seal_not_after"], "1", "epoch times", mismatch),
            Fault(["state"], "\"x\"", "state must be"),
            Fault(["body"], "\"../x\"", "body must be a bare file name"),
            Fault(["receipt"], short, "receipt must be 64 bytes"),
            Fault(["refusal"], "\"x\"", "refusal must be standard base64"),
            Fault(["receipt"], bytes(1, 64), "a sealed job file must hold"),
            Fault(["custom_ids"], "[\"a\"]", "custom_ids must be"),
            Fault(["replaces", "note"], "1", "replaces must hold"),
            Fault(["replaces", "header"], "\"x\"", "replaces.header must be"),
            Fault(["replaces", "enc"], "\"x\"", "replaces.enc must be"),
            Fault(["replaces", "enc"], short, "replaces does not hold"),
            Fault(["replaces", "batch_id"], "\"batch_\(digits)\"", "replaces.batch_id is not the hash", mismatch),
            Fault(["replaces", "epoch", "note"], "1", "replaces.epoch must hold"),
            Fault(["replaces", "epoch", "id"], "\"x\"", "replaces.epoch.id must be"),
            Fault(["replaces", "epoch", "result_signing_key"], short, "replaces.epoch.result_signing_key must be"),
            Fault(["replaces", "job_file"], "\"\"", "replaces.job_file must be")
        ]
    }

    static func text(with faults: [Fault]) -> String {
        faults.reduce(text("x25519_replaces")) { changed(text: $0, $1.path[...], $1.value) }
    }

    func testOfTwoFaultsTheFirstIsNamedThatEveryClientLooksFor() throws {
        let faults = try Self.faults()
        var pairs = 0
        for (place, first) in faults.enumerated() {
            let alone = Self.text(with: [first])
            refuses(first.reason, first.place, "\(first.path)") { try SealedJobRecord(parsing: Array(alone.utf8)) }
            // The next few: one that is looked for too early is found before those that it has passed.
            for second in faults[(place + 1)...].filter(first.isBeside).prefix(4) {
                let both = Self.text(with: [first, second])
                refuses(first.reason, first.place, "\(first.path) before \(second.path)") {
                    try SealedJobRecord(parsing: Array(both.utf8))
                }
                pairs += 1
            }
        }
        XCTAssertGreaterThan(pairs, 170)
    }

    func testTheModelIsTheHeadersByItsBytes() throws {
        var job = try sealed()
        let read = { (job: SealedJobRecord) in try SealedJobRecord(parsing: job.encoded()) }
        // U+212A is a K to Swift's String, and three other bytes to everybody else.
        var header = try SealedHeader(parsing: job.header)
        header.model = "unit/K"
        job.header = try header.encoded()
        job.batchId = try SealedMessages.batchId(header: job.header, enc: job.enc)
        job.model = "unit/K"
        XCTAssertEqual(try read(job), job)
        job.model = "unit/\u{212a}"
        XCTAssertTrue(job.model == "unit/K")
        refuses("job_file_mismatch", "model") { try read(job) }
    }

    // MARK: - Writing

    private func sealed() throws -> SealedJobRecord {
        try SealedJobRecord(parsing: Array(Self.text("x25519_sealed").utf8))
    }

    private func accepted(_ job: SealedJobRecord) -> SealedJobRecord {
        var after = job
        (after.state, after.body) = (.accepted, nil)
        return after
    }

    func testAJobThatWouldNotOpenAgainAsItselfIsNotWritten() throws {
        let job = try sealed()
        for (reason, place, edit) in [
            ("job_file_invalid", "would not reopen (result_key.external", { $0.holder = .external(SealedText("")) }),
            ("job_file_invalid", "accepted job file", { $0.state = .accepted }),
            ("job_file_mismatch", "count", { $0.count += 1 }),
            ("job_file_mismatch", "epoch times", { $0.epoch.sealNotAfter = 0 }),
            // It would open, and as another value: two halves in a row are one character when they are read.
            ("job_file_invalid", "as it was written", {
                $0.evidence.att = SealedText([0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80])
            })
        ] as [(String, String, (inout SealedJobRecord) -> Void)] {
            var other = job
            edit(&other)
            refuses(reason, place, place) { try other.checkedBytes() }
        }
    }

    func testNoErrorShowsWhatADamagedJobFileHolds() throws {
        let folder = try SealedFolder(self)
        let place = try folder.place("orders.sealed.json")
        var shown = 0
        for entry in Self.cases where !entry["expect"]["accepted"].flag {
            let text = entry["job_file_json"].text
            // The seed, keys, hashes and names, and everything else that is long enough to be told apart.
            let held = text.components(separatedBy: "\"").filter { $0.utf8.count > 20 }
            try folder.write("orders.sealed.json", text)
            XCTAssertThrowsError(try SealedFiles().readJobFile(place), entry["variant"].text) { error in
                var dumped = ""
                dump(error, to: &dumped)
                for words in [dumped, "\(error)", String(reflecting: error), error.localizedDescription] {
                    for value in held { XCTAssertFalse(words.contains(value), "\(entry["variant"].text): \(words)") }
                }
            }
            shown += held.count
        }
        XCTAssertGreaterThan(shown, 200)
    }

    private func write(_ job: SealedJobRecord, _ name: String = "orders.sealed.json", in folder: SealedFolder) throws -> SealedPlace {
        var job = job
        if job.body != nil { job.body = SealedText(SealedPlace.bodyName(name)) }
        let place = try folder.place(name)
        try SealedFiles().writeNewJobFile(place, try job.checkedBytes())
        return place
    }

    func testAJobFileIsChangedWholeAndOnlyWhileItHoldsItsOwnJob() throws {
        let folder = try SealedFolder(self)
        let files = SealedFiles()
        let place = try write(try sealed(), in: folder)
        let job = try files.readJobFile(place, expected: try sealed().batchId)
        let after = accepted(job)
        let change = try files.updateJobFile(place, batchId: job.batchId) { _ in after }
        XCTAssertTrue(change == (job, after))
        XCTAssertEqual(try files.readJobFile(place), after)
        XCTAssertEqual(try folder.mode("orders.sealed.json"), 0o600)
        // Nothing to change, so nothing is written.
        let info = try SealedFileInfo(named: place.file)
        let same = try files.updateJobFile(place, batchId: job.batchId) { _ in nil }
        XCTAssertTrue(same == (after, after))
        XCTAssertEqual(try SealedFileInfo(named: place.file), info)

        var other = job
        other.enc = [UInt8](repeating: 9, count: 32)
        other.batchId = try SealedMessages.batchId(header: job.header, enc: other.enc)
        refuses("job_file_changed", "another batch") { try files.updateJobFile(place, batchId: other.batchId) { _ in other } }
        refuses("job_file_changed", "another batch") { try files.readJobFile(place, expected: other.batchId) }
        refuses("job_file_invalid", "refused job file") {
            try files.updateJobFile(place, batchId: job.batchId) { _ in
                var broken = job
                broken.state = .refused
                return broken
            }
        }
        XCTAssertEqual(try files.readJobFile(place), after)
        XCTAssertEqual(folder.names, ["orders.sealed.json"])
        // A copy under another name has lost its body.
        try folder.write("renamed.json", job.encoded())
        let error = refused("job_file_invalid") { try files.readJobFile(try folder.place("renamed.json")) }
        XCTAssertTrue(error?.message.contains("companion name") == true)
        XCTAssertEqual((error as? SealedJobFileError)?.path, folder.file("renamed.json"))
    }

    func testWhatAnotherProgramSavesWhileTheNewFileIsWrittenCountsInTheChange() throws {
        let folder = try SealedFolder(self)
        let place = try write(try sealed(), in: folder)
        let job = try SealedFiles().readJobFile(place)
        let accept = { (current: SealedJobRecord) in current.state == .accepted ? nil : self.accepted(current) }
        // It saves that the job is accepted: then nothing is left to change.
        var theirs = accepted(job)
        theirs.customIds = nil
        let saved = theirs.encoded()
        let first = try SealedFiles(calls: .meanwhile { try? folder.write("orders.sealed.json", saved) })
            .updateJobFile(place, batchId: job.batchId, accept)
        XCTAssertTrue(first == (theirs, theirs))
        XCTAssertEqual(try SealedFiles().readJobFile(place), theirs)
        // It saves something else: then the change is made to that.
        try folder.write("orders.sealed.json", job.encoded())
        var without = job
        without.customIds = nil
        let other = without.encoded()
        let second = try SealedFiles(calls: .meanwhile { try? folder.write("orders.sealed.json", other) })
            .updateJobFile(place, batchId: job.batchId, accept)
        XCTAssertTrue(second == (without, theirs))
        XCTAssertEqual(try SealedFiles().readJobFile(place), theirs)
        XCTAssertEqual(folder.names, ["orders.sealed.json"])
    }

    func testAJobFileThatAnotherProgramChangesAgainAndAgainIsLeftToIt() throws {
        let folder = try SealedFolder(self)
        let place = try write(try sealed(), in: folder)
        let job = try SealedFiles().readJobFile(place)
        var without = job
        without.customIds = nil
        let versions = [without.encoded(), job.encoded()]
        let saved = SealedCounter()
        let files = SealedFiles(calls: .meanwhile(times: 100) {
            try? folder.write("orders.sealed.json", versions[saved.next() % 2])
        })
        refuses("job_file_changed", "keeps changing") {
            try files.updateJobFile(place, batchId: job.batchId) { self.accepted($0) }
        }
        XCTAssertEqual(saved.count, 10)
        XCTAssertEqual(try SealedFiles().readJobFile(place), job)
        XCTAssertEqual(folder.names, ["orders.sealed.json"])
    }

    /// Two calls of one process change one file at once: neither loses what the other saved.
    func testTwoCallsThatChangeAFileAtOnceBothCount() async throws {
        let folder = try SealedFolder(self)
        let place = try write(try sealed(), in: folder)
        let batchId = try sealed().batchId
        await withTaskGroup(of: Void.self) { group in
            for turn in 0..<16 {
                group.addTask {
                    _ = try? SealedFiles().updateJobFile(place, batchId: batchId) { current in
                        var next = current
                        next.customIds?[turn % 3] = SealedText((current.customIds?[turn % 3].string ?? "") + "+")
                        return next
                    }
                }
            }
        }
        let ids = try XCTUnwrap(try SealedFiles().readJobFile(place).customIds).map(\.string).joined()
        XCTAssertEqual(ids.filter { $0 == "+" }.count, 16)
    }

    func testAnEmptyJobFileIsNamedAsOne() throws {
        let folder = try SealedFolder(self)
        try folder.write("orders.sealed.json", "")
        let place = try folder.place("orders.sealed.json")
        let error = refused("job_file_empty") { try SealedFiles().readJobFile(place) }
        XCTAssertEqual((error as? SealedJobFileError)?.path, place.given)
        // The whole text: that nothing was sent, and that the files can go, is said on one condition only.
        XCTAssertEqual(error?.message, "orders.sealed.json is empty, and nothing in it says why. If a new batch was being "
            + "made at this name when its process ended, and nothing else has touched the file, nothing of that batch was "
            + "sent, and orders.sealed.json and orders.sealed.body can both go. If the file may ever have held a job (a "
            + "copy that broke off, a disk that was full, a name used before), keep both files and look for a copy first.")
        // A job that was open had its file, so for that one this is damage.
        refuses("job_file_invalid", "not JSON") { try SealedFiles().readJobFile(place, expected: try sealed().batchId) }
    }
    #endif
}
