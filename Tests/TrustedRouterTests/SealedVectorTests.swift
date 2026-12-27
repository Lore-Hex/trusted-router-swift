import XCTest
@testable import TrustedRouter

// The shared vectors, run by this library. Every file, every set in it and
// every case of a set is run or named with the reason. One that this file does
// not know fails (`runVectors`, `testEveryFileIsRunOrNamed`).
#if canImport(CryptoKit)
import CryptoKit

final class SealedVectorTests: XCTestCase {
    private static let elsewhere = [
        "README.md": "the vectors' documentation",
        "deletion-marker.json": "a stored object that only the gateway reads",
        "gateway/pool-job.json": "SealedPoolTests",
        "job-file.json": "SealedJobTests",
        "sealing-document.json": "SealedCustodyTests",
        "tool.json": "SealedToolVectorTests",
        "primitives/hpke-rfc9180.json": "SealedHPKETests",
        "primitives/hpke-pq.json": "ML-KEM-768 and X-Wing, which this library does not carry",
        "primitives/mlkem768-accumulated.json": "ML-KEM-768, which this library does not carry"
    ]

    func testTheCopyIsTheRecordedOneWhole() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "sealed-batches.source", withExtension: "json"))
        let record = Vector(raw: try JSONSerialization.jsonObject(with: Data(contentsOf: url)), path: "source")
        XCTAssertNotNil(record["commit"].text.range(of: "^[0-9a-f]{40}$", options: .regularExpression))
        let found = Dictionary(uniqueKeysWithValues: SealedVectors.files().map { name in
            (name, hexText(Array(SHA256.hash(data: SealedVectors.bytes(name)))))
        })
        XCTAssertEqual(found, record["files"].raw as? [String: String])
    }

    func testEveryFileIsRunOrNamed() async throws {
        XCTAssertEqual(SealedVectors.files(), (Array(runners.keys) + Array(Self.elsewhere.keys)).sorted())
        let named = Self.elsewhere.values.filter { $0.hasSuffix("Tests") }
        XCTAssertEqual(named.count, 5)
        for name in named { XCTAssertNotNil(NSClassFromString("TrustedRouterTests.\(name)"), name) }
        for file in runners.keys.sorted() { try await run(file) }
        // So many sets and cases there are, with those inside of a case, by a count that nothing here made.
        let run = Array(runners.keys) + ["gateway/pool-job.json", "job-file.json", "sealing-document.json", "tool.json"]
        let held = try run.map(SealedVectors.inventory)
        XCTAssertEqual(held.map(\.count).reduce(0, +), 21 + 92)
        XCTAssertEqual(held.flatMap(\.values).map(\.count).reduce(0, +), 324 + 581)
    }

    func testEpochs() async throws { try await run("epochs.json") }
    func testHeadersAndIds() async throws { try await run("header-and-id.json") }
    func testSealing() async throws { try await run("sealing.json") }
    func testReceiptsRefusalsAndDetails() async throws { try await run("receipt-refusal-detail.json") }
    func testAnswers() async throws { try await run("answers.json") }
    func testSpelling() async throws { try await run("spelling.json") }

    private func run(_ file: String) async throws {
        try await runVectors(
            file, sets: try XCTUnwrap(runners[file]), leftOut: Self.leftOut[file] ?? [:],
            inside: Self.leftOutInside[file] ?? [])
    }

    private var runners: [String: [String: VectorRunner]] {
        [
            "epochs.json": ["epochs": { try self.epoch($0) }],
            "header-and-id.json": [
                "cases": runsWhole { try self.header($0) }, "refused_inputs": runsWhole { self.refusedHeader($0) }
            ],
            "sealing.json": [
                "cases": { try self.sealing($0) }, "bodies_that_are_refused": { try self.refusedBody($0) }
            ],
            "receipt-refusal-detail.json": [
                "cases": { entry in
                    try self.receiptsAndRefusals(entry)
                    return try await self.validationDetail(entry)
                },
                "detail_plaintexts": runsWhole { try self.detailPlaintext($0) },
                "answers_as_received": { try await self.answerAsReceived($0) },
                "replies_as_received": { try await self.answerAsReceived($0) }
            ],
            "answers.json": [
                "cases": { entry in
                    try self.answerMessages(entry)
                    try self.readsOfFinishedJob(entry)
                    return try await self.finishedJob(entry)
                },
                "run_names": runsWhole { try self.runName($0) },
                "reads_as_received": runsWhole { try self.readAsReceived($0) },
                "partial_read.expect.opened": runsWhole { try await self.partialReadOpened($0) },
                "partial_read.expect.reported": runsWhole { try self.partialReadReported($0) }
            ],
            "spelling.json": ["objects": { try self.spelling($0) }]
        ]
    }

    /// The cases of which this library leaves something out, as the runners say it too.
    private static let leftOut: [String: [String: [String: String]]] = {
        let noXWing = { (ids: [String]) in Dictionary(uniqueKeysWithValues: ids.map { ($0, SealedVectors.noXWing) }) }
        return [
            // The rest of a case is run: its header, its ids and its signatures.
            "epochs.json": ["epochs": noXWing(["0 epoch", "1 other-epoch"])],
            "sealing.json": [
                "cases": noXWing(["1 managed-xwing", "3 pool-xwing", "4 managed-xwing-result-x25519"]),
                "bodies_that_are_refused": noXWing([
                    "11 result_key_xwing_mlkem_not_reduced", "12 result_key_xwing_x25519_half_of_small_order"
                ])
            ],
            "receipt-refusal-detail.json": [
                "cases": noXWing(["1 managed-xwing", "3 pool-xwing"]),
                "answers_as_received": noXWing([
                    "39 400_with_another_member", "43 400_with_an_escape_in_a_member_name",
                    "44 400_in_its_one_spelling", "45 400_in_another_order", "46 400_sig_given_twice_last_right"
                ])
            ],
            "answers.json": ["cases": noXWing(["1 managed-xwing", "3 pool-xwing"])],
            "spelling.json": ["objects": Dictionary(uniqueKeysWithValues: [
                "2 stored receipt", "5 manifest, v 2", "6 stored answer", "9 deletion marker"
            ].map { ($0, SealedVectors.gatewaysOwn) })]
        ]
    }()

    /// What those cases have inside and is not run at all: nothing opens there, or only the gateway reads it.
    private static let leftOutInside = ["sealing.json": ["bodies_that_must_not_open"], "spelling.json": ["invalid"]]

    // MARK: - Epochs, headers and ids

    private func epoch(_ epoch: Vector) throws -> String? {
        let record = epoch["record"]
        let encoded = SealedBytes.labelled("epoch", [
            SealedBytes.u64(record["version"].number), record["epoch_id"].hex,
            SealedBytes.u64(record["created_at"].number), SealedBytes.u64(record["seal_not_after"].number),
            SealedBytes.u64(record["open_not_after"].number), record["rule"].utf8, record["genesis_digest"].utf8,
            SealedBytes.u64(record["genesis_list_issued_at"].number)
        ])
        XCTAssertEqual(hexText(encoded), epoch["record_canonical_hex"].text)
        XCTAssertEqual(epoch["suites"].names, [SealedVectors.x25519, SealedVectors.xwing])
        for (name, key) in zip(epoch["suites"].names, epoch.inside("suites")) {
            let suite = try SealedSuite.named(name)
            XCTAssertEqual(try SealedMessages.keyId(suite, key["public_b64"].base64), key["id"].text)
            if suite == .xwing {
                refused("xwing_unavailable") { try SealedRecipient.publicHalf(suite, seed: key["derive_ikm_hex"].hex) }
                continue
            }
            XCTAssertEqual(try SealedHPKE.privateHalf(seed: key["derive_ikm_hex"].hex), key["private_hex"].hex)
            XCTAssertEqual(
                try SealedRecipient.publicHalf(suite, seed: key["derive_ikm_hex"].hex), key["public_b64"].base64)
        }
        return SealedVectors.noXWing
    }

    private func headerOf(_ inputs: Vector) throws -> SealedHeader {
        let sent = inputs["pool_as_sent"].isNull
            ? nil
            : try SealedPoolAsSent(try XCTUnwrap(SealedJSON.read(Array(
                try JSONSerialization.data(withJSONObject: inputs["pool_as_sent"].raw)))).value)
        return SealedHeader(
            suite: try SealedSuite.named(inputs["suite"].text), keyId: inputs["key_id"].text,
            endpoint: inputs["endpoint"].text, model: inputs["model"].text, count: inputs["count"].number,
            owner: inputs["owner"].text, sealId: inputs["seal_id"].hex,
            result: (try SealedSuite.named(inputs["result_suite"].text), inputs["result_public_b64"].base64),
            pool: sent?.terms)
    }

    private func header(_ entry: Vector) throws {
        let inputs = entry["inputs"]
        let header = try headerOf(inputs).encoded()
        XCTAssertEqual(header, entry["header_hex"].hex)
        XCTAssertEqual(SealedBytes.base64(header), entry["header_b64"].text)
        XCTAssertEqual(try SealedCrypto.sha256(header), entry["header_hash_hex"].hex)
        XCTAssertEqual(try SealedCrypto.sha256(inputs["api_key_preimage"].utf8), inputs["owner"].hex)
        let enc = entry["enc_b64"].base64
        XCTAssertEqual(
            try SealedCrypto.sha256(SealedBytes.canonical("id", header, enc)), entry["batch_id_input_sha256_hex"].hex)
        XCTAssertEqual(try SealedMessages.batchId(header: header, enc: enc), entry["batch_id"].text)
        let parsed = try SealedHeader(parsing: header)
        XCTAssertEqual(parsed, try headerOf(inputs))
        XCTAssertEqual(try parsed.encoded(), header)
        guard !entry["pool_terms"].isNull else { return XCTAssertNil(parsed.pool) }
        let terms = entry["pool_terms"]
        XCTAssertEqual(parsed.pool?.maxPrice, terms["max_price"].text)
        XCTAssertEqual(parsed.pool?.finishWithin, terms["finish_within"].text)
        XCTAssertEqual(parsed.pool?.onDeadline, terms["on_deadline"].text)
        XCTAssertEqual(parsed.pool?.minPrivacy, terms["min_privacy"].text)
        XCTAssertEqual(try parsed.pool?.encoded(), entry["pool_block_hex"].hex)
    }

    private func refusedHeader(_ entry: Vector) {
        XCTAssertEqual(entry["expect"].text, "refused")
        refused(nil, entry["variant"].text) { try headerOf(entry["inputs"]).encoded() }
    }

    // MARK: - Sealing

    private func sealing(_ entry: Vector) throws -> String? {
        let info = entry["info_hex"].hex
        let parsed = try SealedHeader(parsing: info)
        let raw = entry["create_body_json"].utf8
        XCTAssertEqual(try SealedCrypto.sha256(info), entry["header_hash_hex"].hex)
        XCTAssertEqual(try SealedMessages.batchId(header: info, enc: entry["enc_b64"].base64), entry["batch_id"].text)
        let body = try SealedCreateBody(parsing: raw)
        let requests = Array(entry.inside("requests"))
        XCTAssertEqual(body.requests, requests.map { $0["ciphertext_b64"].base64 })
        XCTAssertEqual(body.seal, try SealBlock(parsing: entry["seal_block_json"].utf8))
        XCTAssertEqual(body.seal.enc, entry["enc_b64"].base64)
        XCTAssertEqual(
            SealedHeader(
                suite: body.seal.suite, keyId: body.seal.keyId, endpoint: body.endpoint, model: body.model,
                count: Int(body.seal.count), owner: parsed.owner, sealId: body.seal.sealId,
                result: (body.seal.resultSuite, body.seal.resultPublic), pool: body.pool?.terms),
            parsed)
        // It is not sealed again, and what must not open is not tried.
        let recipient = entry["recipient"]
        guard recipient["suite"].text == SealedVectors.x25519 else { return SealedVectors.noXWing }
        let frame = try SealedCreateFrame(parsed, pool: body.pool)
        XCTAssertEqual(frame.info, info)
        XCTAssertEqual(frame.fitting(requests.map { $0["plaintext"].utf8.count }), requests.count)
        var sender = try SealedSender(
            recipient: recipient["public_b64"].base64, info: frame.info,
            ephemeralSeedForTests: entry["sender_randomness"]["ikm_e_hex"].hex)
        let again = try frame.body(enc: sender.enc) { index in
            XCTAssertEqual(requests[index]["index"].number, index)
            XCTAssertEqual(try SealedMessages.item(index), requests[index]["aad_hex"].hex)
            return try sender.seal(requests[index]["plaintext"].utf8, aad: SealedMessages.item(index))
        }
        XCTAssertEqual(again.batchId, entry["batch_id"].text)
        XCTAssertEqual(again.body, raw)
        // What must not open, by the index that fails first.
        let opened = { (raw: [UInt8], owner: String) in
            try SealedVectors.open(create: raw, owner: owner, privateHalf: recipient["private_hex"].hex)
        }
        XCTAssertEqual(try opened(raw, entry["owner"].text), requests.map { $0["plaintext"].utf8 })
        for other in entry.inside("bodies_that_must_not_open") {
            let found = try opened(other["body_json"].utf8, other["owner"].text)
            XCTAssertFalse(other["expect"]["opens"].flag)
            XCTAssertEqual(
                found.firstIndex(of: nil), other["expect"]["first_failing_index"].number, other["variant"].text)
        }
        return nil
    }

    private func refusedBody(_ entry: Vector) throws -> String? {
        let reason = entry["expect"]["refused"].text
        let read = { try SealedCreateBody(parsing: entry["body_json"].utf8) }
        guard reason == "result_key_unusable" else {
            refused(reason, entry["variant"].text) { try read() }
            return nil
        }
        let seal = try read().seal
        let isXWing = seal.resultSuite == .xwing
        refused(isXWing ? "xwing_unavailable" : "public_key_unusable", entry["variant"].text) {
            try SealedRecipient.checkPublicHalf(seal.resultSuite, seal.resultPublic)
        }
        return isXWing ? SealedVectors.noXWing : nil
    }

    // MARK: - Receipts, refusals and validation details

    private static let details = SealedVectors.file("receipt-refusal-detail.json")
    private static let answers = SealedVectors.file("answers.json")

    /// The private half of a case's result key, where this library can use it.
    private func resultHalf(_ name: String) throws -> [UInt8]? {
        let entry = try XCTUnwrap(Self.answers["cases"].entries.first { $0["name"].text == name })
        let key = entry["result_key"]
        return key["suite"].text == SealedVectors.x25519 ? key["private_hex"].hex : nil
    }

    /// What is derived for one HPKE message: from its enc the shared secret, and the key schedule from that. Only where
    /// the vectors do not give the private half of the message's key does the schedule start from their secret alone.
    private func expectSchedule(_ hpke: Vector, enc: [UInt8], info: [UInt8], _ privateHalf: [UInt8]?) throws {
        let given = hpke["shared_secret_hex"].hex
        if let privateHalf {
            XCTAssertEqual(try SealedHPKE.decapsulate(enc, privateHalf: privateHalf), given, hpke.path)
        }
        let schedule = try SealedHPKE.schedule(shared: given, info: info)
        XCTAssertEqual(schedule.key, hpke["key_hex"].hex, hpke.path)
        XCTAssertEqual(schedule.baseNonce, hpke["base_nonce_hex"].hex, hpke.path)
        XCTAssertEqual(schedule.exporter, hpke["exporter_secret_hex"].hex, hpke.path)
    }

    private func receiptsAndRefusals(_ entry: Vector) throws {
        let batch = entry["this_batch"]
        let view = try SealedVectors.view(batch)
        XCTAssertEqual(view.batchId, batch["batch_id"].text)
        XCTAssertEqual(view.headerHash, batch["header_hash_hex"].text)
        XCTAssertEqual(try SealedMessages.receipt(view.batchId, view.headerHash), entry["receipt"]["message_hex"].hex)
        let receipt = entry["receipt"]["receipt_b64"].text
        XCTAssertEqual(try SealedReply.storedReceipt(view.binding, receipt), receipt)
        let checked = { (other: Vector) in
            var binding = view.binding
            binding.batchId = other["batch_id"].text
            binding.headerHash = other["header_hash_hex"].text
            binding.signingKey = SealedVectors.signingKey(other["signing_key"].text)
            return binding
        }
        for other in entry.inside("receipts_that_must_not_verify") {
            refused("receipt_signature", other["variant"].text) {
                try SealedReply.storedReceipt(checked(other), other["receipt_b64"].text)
            }
        }
        let object = "{\"id\":\"\(view.batchId)\",\"sealed\":true,\"seal\":\(entry["api_seal_json"].text)}"
        XCTAssertEqual(try receiptIn(view, 202, Array(object.utf8)), receipt)
        for name in ["handed_on_json", "handed_on_out_of_order_json"] {
            XCTAssertEqual(try receiptIn(view, 200, entry["stored_receipt"][name].utf8), receipt)
        }
        for refusal in entry.inside("refusals") {
            let reason = refusal["reason"].text
            let encoded = refusal["job_file_refusal_b64"]
            XCTAssertEqual(
                try SealedMessages.refusal(view.batchId, view.headerHash, reason: reason), refusal["message_hex"].hex)
            XCTAssertEqual(encoded.base64, refusal["json"].utf8)
            XCTAssertEqual(try SealedReply.storedRefusal(view.binding, encoded.text), reason)
            for name in ["answer_409_json", "answer_409_out_of_order_json"] {
                guard case let .refusal(found, stored) = try SealedReply.read(view, status: 409, refusal[name].utf8)
                else { return XCTFail("no refusal") }
                XCTAssertEqual([found, stored], [reason, encoded.text])
            }
        }
        for other in entry.inside("handed_on_that_must_not_be_accepted") {
            expect(other["expect"], other["variant"].text) {
                _ = try SealedReply.read(view, status: 200, other["handed_on_json"].utf8)
            }
        }
        for other in entry.inside("answers_with_a_member_given_twice") {
            expect(other["expect"], other["variant"].text) {
                _ = try SealedReply.read(view, status: other["answer"].text == "409" ? 409 : 200, other["json"].utf8)
            }
        }
        for other in entry.inside("refusal_signatures_that_must_not_verify") {
            let raw = "{\"batch_id\":\"\(other["batch_id"].text)\",\"epoch\":\"\(SealedVectors.epochId)\","
                + "\"reason\":\"\(other["reason"].text)\",\"sig\":\"\(other["sig_b64"].text)\"}"
            refused("refusal_signature", other["variant"].text) {
                try SealedReply.refusalReason(checked(other), Array(raw.utf8))
            }
        }
        for other in entry.inside("refusals_that_must_not_be_accepted") {
            let signed = try SealedVectors.view(batch, signer: other["signing_key"].text)
            refused(other["expect"]["reason"].text, other["variant"].text) {
                try SealedReply.refusalReason(signed.binding, other["json"].utf8)
            }
        }
    }

    private func receiptIn(_ view: SealedBatchView, _ status: Int, _ raw: [UInt8]) throws -> String? {
        guard case .receipt(let receipt) = try SealedReply.read(view, status: status, raw) else { return nil }
        return receipt
    }

    /// `expect` as the vectors write it: accepted, or a reason, a check and an index.
    private func expect(_ expected: Vector, _ name: String, line: UInt = #line, _ run: () throws -> Void) {
        guard !expected["accepted"].flag else {
            XCTAssertNoThrow(try run(), name, line: line)
            return
        }
        guard let error = refused(expected["reason"].text, name, line: line, run) as? SealedFormatError else {
            return XCTFail("\(name): no format error", line: line)
        }
        XCTAssertEqual((error as? SealedCheckError)?.check, expected.has("check") ? expected["check"].number : nil,
                       name, line: line)
        XCTAssertEqual(error.index, expected.has("index") ? expected["index"].number : nil, name, line: line)
    }

    private func validationDetail(_ entry: Vector) async throws -> String? {
        let detail = entry["validation_detail"]
        let view = try SealedVectors.view(entry["this_batch"])
        for name in ["answer_400_json", "answer_400_out_of_order_json"] {
            guard case .detail = try SealedReply.read(view, status: 400, detail[name].utf8) else {
                XCTFail("no detail")
                return nil
            }
        }
        let raw = detail["detail_json"].utf8
        let value = try SealedSchema.sealedDetail.read(raw)
        XCTAssertEqual(try SealedMessages.detailInfo(view.batchId, view.headerHash), detail["info_hex"].hex)
        XCTAssertEqual(
            try SealedMessages.detail(
                view.batchId, view.headerHash, enc: value.checkedBytes("enc"),
                ciphertext: value.checkedBytes("ciphertext")),
            detail["signature_message_hex"].hex)
        let enc = try value.checkedBytes("enc")
        XCTAssertEqual(enc, detail["hpke"]["enc_b64"].base64)
        let resultKey = try resultHalf(entry["name"].text)
        let open = resultKey.map(SealedVectors.opens)
        let verified = try SealedReply.detail(view, raw)
        if let open {
            try expectSchedule(detail["hpke"], enc: enc, info: detail["info_hex"].hex, resultKey)
            let shown = try verified.open(try await open(verified.enc))
            XCTAssertEqual(shown, SealedAnswers.Detail(
                index: detail["index"].number, rule: detail["rule"].text, message: detail["message"].text))
        }
        for other in entry.inside("validation_detail.details_that_must_not_be_shown") {
            let (batch, reason) = (entry[other["checked_by"].text], other["expect"]["reason"].text)
            if other.has("hpke") {
                let enc = try SealedSchema.sealedDetail.read(other["detail_json"].utf8).checkedBytes("enc")
                XCTAssertEqual(enc, other["hpke"]["enc_b64"].base64, other["variant"].text)
                // One is the detail of another batch of the same client, as it was made for that batch.
                let made = entry[other["variant"].text == "detail_of_another_batch" ? "another_batch" : "this_batch"]
                let info = try SealedMessages.detailInfo(made["batch_id"].text, made["header_hash_hex"].text)
                if let resultKey { try expectSchedule(other["hpke"], enc: enc, info: info, resultKey) }
            }
            let read = { try SealedReply.detail(try SealedVectors.view(batch), other["detail_json"].utf8) }
            // Only a wrong plaintext is found by opening it. All else is refused before.
            guard reason == "detail_plaintext" else {
                refused(reason, other["variant"].text) { try read() }
                continue
            }
            let signed = try read()
            guard let message = try await open?(signed.enc) else { continue }
            refused(reason, other["variant"].text) { try signed.open(message) }
        }
        return open == nil ? SealedVectors.noXWing : nil
    }

    private func detailPlaintext(_ entry: Vector) throws {
        let read = {
            try SealedAnswers.detailPlaintext(entry["plaintext_b64"].base64, count: entry["count"].number)
        }
        let expected = entry["expect"]
        guard expected["shown"].flag else {
            refused(nil, entry["variant"].text) { try read() }
            return
        }
        XCTAssertEqual(try read(), SealedAnswers.Detail(
            index: expected["index"].number, rule: expected["rule"].text, message: expected["message"].text),
            entry["variant"].text)
    }

    private func answerAsReceived(_ entry: Vector) async throws -> String? {
        let name = entry["case"].text
        let batch = try XCTUnwrap(Self.details["cases"].entries.first { $0["name"].text == name })["this_batch"]
        let view = try SealedVectors.view(batch)
        let statuses = ["409": 409, "400": 400, "handed_on": 200]
        let status = try entry.has("status") ? entry["status"].number : XCTUnwrap(statuses[entry["answer"].text])
        let read = { try SealedReply.read(view, status: status, entry["body_b64"].base64) }
        guard entry["expect"]["accepted"].flag else {
            refused(entry["expect"]["reason"].text, entry["variant"].text) { try read() }
            return nil
        }
        let checked = try read()
        if entry["expect"].has("code") {
            guard case .unsigned(let code) = checked else {
                XCTFail("signed")
                return nil
            }
            XCTAssertEqual(code, entry["expect"]["code"].text)
        }
        guard case .detail(let detail) = checked else { return nil }
        guard let open = try resultHalf(name).map(SealedVectors.opens) else { return SealedVectors.noXWing }
        let shown = try detail.open(try await open(detail.enc))
        XCTAssertFalse(shown.rule.isEmpty)
        return nil
    }

    // MARK: - Answers: the four checks

    private func answerMessages(_ entry: Vector) throws {
        let view = try SealedVectors.view(entry, signer: entry["signing_key"].text)
        XCTAssertEqual(view.batchId, entry["batch_id"].text)
        XCTAssertEqual(view.headerHash, entry["header_hash_hex"].text)
        XCTAssertEqual(view.count, entry["count"].number)
        XCTAssertEqual(view.binding.epoch, entry["epoch"].text)
        let key = entry["result_key"]
        let resultKey = try resultHalf(entry["name"].text)
        if let resultKey {
            XCTAssertEqual(try SealedHPKE.privateHalf(seed: key["seed_hex"].hex), resultKey)
            XCTAssertEqual(try SealedCrypto.x25519Public(resultKey), key["public_b64"].base64)
        }
        let summary = entry["summary"]
        XCTAssertEqual(
            try SealedMessages.summary(view.batchId, summary["json"].utf8), summary["signature_message_hex"].hex)
        XCTAssertEqual(try SealedMessages.unsigned(summary["json"].utf8), summary["unsigned_json"].utf8)
        for answer in entry.inside("answers") {
            let returned = try SealedAnswers.answer(
                try XCTUnwrap(SealedJSON.read(answer["returned_json"].utf8)).value)
            let place = SealedMessages.Place(
                batchId: view.batchId, headerHash: view.headerHash, index: answer["index"].number,
                count: entry["count"].number, run: answer["run"].text)
            XCTAssertEqual(try SealedMessages.answerInfo(place), answer["info_hex"].hex)
            XCTAssertEqual(
                try SealedMessages.answer(place, enc: returned.enc, ciphertext: returned.ciphertext),
                answer["signature_message_hex"].hex)
            XCTAssertEqual(returned.enc, answer["hpke"]["enc_b64"].base64)
            guard let resultKey else { continue }
            try expectSchedule(answer["hpke"], enc: returned.enc, info: answer["info_hex"].hex, resultKey)
        }
        let other = entry["extra_summaries"]["summary-of-another-batch"]
        let otherBatch = Vector(raw: try JSONSerialization.jsonObject(with: Data(other.utf8)), path: other.path)
        for (name, hpke) in zip(entry["extra_answers_hpke"].names, entry.inside("extra_answers_hpke")) {
            let extra = try SealedAnswers.answer(
                try XCTUnwrap(SealedJSON.read(entry["extra_answers"][name].utf8)).value)
            XCTAssertEqual(extra.enc, hpke["enc_b64"].base64, name)
            guard let resultKey else { continue }
            var (batchId, headerHash, count) = (view.batchId, view.headerHash, view.count)
            if name == "answer-1-of-another-batch" {
                (batchId, headerHash) = (otherBatch["batch_id"].text, otherBatch["header_hash"].text)
                count = otherBatch["count"].number
            }
            let info = try SealedMessages.answerInfo(SealedMessages.Place(
                batchId: batchId, headerHash: headerHash, index: Int(extra.index), count: count, run: extra.run))
            // The other result key is not in the vectors.
            let isToAnotherKey = name == "answer-1-sealed-to-another-key"
            try expectSchedule(hpke, enc: extra.enc, info: info, isToAnotherKey ? nil : resultKey)
        }
    }

    private func read(_ json: [UInt8]) throws -> (summary: [UInt8], answers: [SealedReturnedAnswer]) {
        try SealedAnswers.finished(try SealedAnswers.read(json, "read answer"))
    }

    private func finishedJob(_ entry: Vector) async throws -> String? {
        let view = try SealedVectors.view(entry, signer: entry["signing_key"].text)
        let open = try resultHalf(entry["name"].text).map(SealedVectors.opens)
        var texts = ["summary": entry["summary"]["json"].text]
        for answer in entry["answers"].entries { texts["answer-\(answer["index"].number)"] = answer["returned_json"].text }
        for extra in ["extra_summaries", "extra_answers"] {
            for name in entry[extra].names { texts[name] = entry[extra][name].text }
        }
        for check in entry.inside("client_checks") {
            let name = "\(entry["name"].text) \(check["variant"].text)"
            let expected = check["expect"]
            let summary = try XCTUnwrap(texts[check["summary"].text])
            let answers = try (check["answers"].raw as? [String] ?? []).map { try XCTUnwrap(texts[$0]) }
            let raw = "{\"sealed\":true,\"final\":\(summary),\"results\":[\(answers.joined(separator: ","))]}"
            do {
                let finished = try read(Array(raw.utf8))
                let checked = try SealedResults.check(summary: finished.summary, answers: finished.answers, view)
                guard let open else {
                    // Only check 4 needs the result key's suite.
                    XCTAssertTrue(expected["accepted"].flag || expected["check"].number == 4, name)
                    continue
                }
                var opened: [[UInt8]] = []
                for answer in checked.answers { opened.append(try await SealedResults.open(answer, view, open)) }
                XCTAssertTrue(expected["accepted"].flag, name)
                XCTAssertEqual(opened, entry["answers"].entries.map { $0["plaintext"].utf8 }, name)
            } catch let error as SealedCheckError {
                XCTAssertFalse(expected["accepted"].flag, "\(name): \(error)")
                guard !expected["accepted"].flag else { continue }
                XCTAssertEqual(error.check, expected["check"].number, name)
                XCTAssertEqual(error.reason, expected["reason"].text, name)
                XCTAssertEqual(error.index, expected.has("index") ? expected["index"].number : nil, name)
            }
        }
        return open == nil ? SealedVectors.noXWing : nil
    }

    private func readsOfFinishedJob(_ entry: Vector) throws {
        let whole = try read(entry["read_response_json"].utf8)
        XCTAssertEqual(whole.summary, entry["summary"]["json"].utf8)
        XCTAssertEqual(whole.answers.count, entry["count"].number)
        let other = try read(entry["read_response_out_of_order_json"].utf8)
        XCTAssertEqual(other.summary, whole.summary)
        XCTAssertEqual(other.answers, whole.answers)
        let view = try SealedVectors.view(entry, signer: entry["signing_key"].text)
        for twice in entry.inside("reads_with_a_member_given_twice") {
            expect(twice["expect"], twice["variant"].text) {
                let finished = try read(twice["json"].utf8)
                _ = try SealedResults.check(summary: finished.summary, answers: finished.answers, view)
            }
        }
    }

    private func readAsReceived(_ entry: Vector) throws {
        let batch = try XCTUnwrap(Self.answers["cases"].entries.first { $0["name"].text == entry["case"].text })
        let view = try SealedVectors.view(batch, signer: batch["signing_key"].text)
        expect(entry["expect"], entry["variant"].text) {
            let finished = try read(entry["body_b64"].base64)
            let checked = try SealedResults.check(summary: finished.summary, answers: finished.answers, view)
            XCTAssertEqual(checked.answers.count, view.count)
        }
    }

    private func runName(_ entry: Vector) throws {
        let read = { try SealedForm.run(entry["run"].utf8[...], "run", allowEmpty: false) }
        guard entry["expect"]["accepted"].flag else {
            refused("invalid_value", entry["variant"].text) { try read() }
            return
        }
        XCTAssertEqual(try read(), entry["run"].text)
    }

    // The answers of a partial read alone: this library makes no such read.
    private func partialAnswers() throws -> (view: SealedBatchView, batch: Vector, answers: [SealedReturnedAnswer]) {
        let partial = Self.answers["partial_read"]
        let batch = try XCTUnwrap(Self.answers["cases"].entries.first { $0["name"].text == partial["case"].text })
        let document = try SealedAnswers.read(partial["read_json"].utf8, "read answer")
        let answers = try XCTUnwrap(document["results"]?.list).map { try SealedAnswers.answer($0) }
        return (try SealedVectors.view(batch, signer: batch["signing_key"].text), batch, answers)
    }

    func testAPartialReadIsEvidenceThatTheBatchWasAccepted() throws {
        let partial = Self.answers["partial_read"]
        let read = SealedHTTPAnswer(
            status: partial["status"].number, retryAfter: nil, body: partial["read_json"].utf8)
        XCTAssertTrue(partial["expect"]["evidence_of_acceptance"].flag)
        XCTAssertEqual(try SealedCall.proof(in: .answer(read), try partialAnswers().view)?.kind, .answer)
    }

    private func partialReadOpened(_ entry: Vector) async throws {
        let (view, batch, answers) = try partialAnswers()
        let answer = try XCTUnwrap(answers.first { $0.index == Int64(entry["index"].number) })
        XCTAssertEqual(answer.run, entry["run"].text)
        try SealedResults.checkSingle(answer, view)
        let open = SealedVectors.opens(with: batch["result_key"]["private_hex"].hex)
        let opened = try await SealedResults.open(answer, view, open)
        XCTAssertEqual(opened, entry["plaintext"].utf8)
    }

    private func partialReadReported(_ entry: Vector) throws {
        let (view, _, answers) = try partialAnswers()
        let error = refused(entry["reason"].text) {
            try SealedResults.checkSingle(answers[entry["position"].number], view)
        }
        XCTAssertEqual((error as? SealedCheckError)?.check, entry["check"].number)
        XCTAssertEqual((error as? SealedCheckError)?.index, entry["index"].number)
    }

    // MARK: - The one spelling

    private func spelling(_ entry: Vector) throws -> String? {
        let schemas: [String: SealedSchema?] = [
            "seal block of a create": .sealBlock,
            "seal object in the API's answers": .apiSeal,
            "signed refusal": .signedRefusal,
            "sealed detail of a validation error": .sealedDetail,
            "answer as returned": .returnedAnswer,
            "final summary": .finalSummary,
            // Objects of the gateway's own.
            "stored receipt": nil, "manifest, v 2": nil, "stored answer": nil, "deletion marker": nil
        ]
        let name = entry["object"].text
        guard let schema = try XCTUnwrap(schemas[name], "an object that this test does not know: \(name)") else {
            return SealedVectors.gatewaysOwn
        }
        XCTAssertEqual(schema.limit, entry["limit"].number, name)
        let valid = entry["valid_json"].utf8
        XCTAssertNoThrow(try schema.read(valid), name)
        XCTAssertEqual(try schema.rebuild(try XCTUnwrap(SealedJSON.read(valid)).value), valid, name)
        for variant in entry.inside("invalid") {
            XCTAssertEqual(variant["expect"].text, "refused")
            let error = refused(nil, "\(name) \(variant["variant"].text)") {
                try schema.read(variant["json_b64"].base64)
            }
            XCTAssertTrue(error is SealedFormatError, variant["variant"].text)
        }
        refused("too_large", name) { try schema.read([UInt8](repeating: 0x20, count: schema.limit + 1)) }
        return nil
    }
}
#endif
