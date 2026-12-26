import Foundation
import XCTest
@testable import TrustedRouter

// Batches that the library does not encrypt. They work on every platform.
final class UnsealedBatchTests: XCTestCase {
    private let id = "batch_" + String(repeating: "0123456789abcdef", count: 2)
    private let orders = [
        BatchRequest(customId: "first", body: ["messages": [["role": "user", "content": "Hello."]]]),
        BatchRequest(customId: "second \"2\"", body: ["input": ["a", "b"], "n": 1])
    ]
    private let caller = ["unit", "caller"].joined(separator: "-")

    /// A client, and what its gateway was asked. `answers` are given in order, and the last one again and again.
    private func client(
        _ answers: [@Sendable (SeenRequest) throws -> StandInAnswer]
    ) throws -> (TrustedRouter, Seen<SeenRequest>) {
        let seen = Seen<SeenRequest>()
        let host = StandInHosts.host { request in
            let place = seen.all.count
            seen.add(request)
            return try answers[min(place, answers.count - 1)](request)
        }
        return (try TrustedRouter(options: TrustedRouterOptions(
            apiKey: caller, baseUrl: "https://\(host)/v1", urlSession: StandInHosts.session(),
            workspaceId: "unit-group", telemetry: true)), seen)
    }

    private func text(_ request: SeenRequest?) -> String {
        String(decoding: request?.body ?? [], as: UTF8.self)
    }

    func testAnUnsealedBatchIsSentAsItIs() async throws {
        let answer = Array(#"{"id":"\#(id)","sealed":false,"request_counts":{"total":2}}"#.utf8)
        let (client, seen) = try client([{ _ in StandInAnswer(200, answer, ["content-type": "application/json"]) }])
        let made = try await client.batches.createUnsealed(
            endpoint: "/v1/chat/completions", model: "unit/model", requests: orders)
        XCTAssertEqual(made, [
            "id": .string(id), "sealed": .bool(false), "request_counts": .object(["total": .integer(2)])
        ])
        let first = try XCTUnwrap(seen.all.first)
        XCTAssertEqual(first.method, "POST")
        XCTAssertEqual(first.url, "https://\(try XCTUnwrap(URL(string: client.baseUrl)?.host))/api/beta/batches")
        XCTAssertEqual(text(first), #"{"endpoint":"/v1/chat/completions","model":"unit/model","requests":["#
            + #"{"custom_id":"first","body":{"messages":[{"content":"Hello.","role":"user"}]}},"#
            + #"{"custom_id":"second \"2\"","body":{"input":["a","b"],"n":1}}]}"#)
        XCTAssertEqual(first.headers["authorization"], "Bearer \(caller)")
        XCTAssertEqual(first.headers["content-type"], "application/json")
        XCTAssertEqual(first.headers["x-trustedrouter-workspace"], "unit-group")
        for name in ["idempotency-key", "x-tr-client", "tr-sealed-header"] { XCTAssertNil(first.headers[name], name) }
    }

    /// The terms go to the gateway as they are given, also those that it will not take.
    func testTheTermsOfAnOrderGoAsTheyAreGiven() async throws {
        let (client, seen) = try client([{ _ in StandInAnswer(200, Array("{}".utf8)) }])
        for pool in [
            BatchPool(maxPrice: "1", finishWithin: "24h"),
            BatchPool(maxPrice: "\"", finishWithin: "", onDeadline: "spot", minPrivacy: "caf\u{e9}\n")
        ] {
            let made = try await client.batches.createUnsealed(
                endpoint: "/v1/responses", model: "professional", requests: [orders[0]], pool: pool)
            XCTAssertEqual(made, [:])
        }
        XCTAssertEqual(seen.all.count, 2)
        XCTAssertTrue(text(seen.all.first).hasPrefix(
            #"{"endpoint":"/v1/responses","model":"professional","pool":{"max_price":"1","finish_within":"24h"},"requests":[{"#))
        XCTAssertTrue(text(seen.all.last).contains(
            "\"pool\":{\"max_price\":\"\\\"\",\"finish_within\":\"\",\"on_deadline\":\"spot\",\"min_privacy\":\"caf\u{e9}\\n\"},"))
    }

    func testACreateIsNotSentAgainWhenItMayHaveBeenTaken() async throws {
        for answer in [
            { _ in throw URLError(.networkConnectionLost) }, { _ in StandInAnswer(503, Array("{}".utf8)) },
            { _ in StandInAnswer(500) }, { _ in StandInAnswer(429, [], ["retry-after": "0"]) }
        ] as [@Sendable (SeenRequest) throws -> StandInAnswer] {
            let (client, seen) = try client([answer])
            do {
                _ = try await client.batches.createUnsealed(
                    endpoint: "/v1/chat/completions", model: "unit/model", requests: orders)
                XCTFail("made")
            } catch {
                XCTAssertTrue(error is TrustedRouterError, "\(error)")
            }
            XCTAssertEqual(seen.all.count, 1)
        }
    }

    func testARequestThatIsNoJSONIsRefusedBeforeAnythingIsSent() async throws {
        let (client, seen) = try client([{ _ in StandInAnswer(200) }])
        for (body, reason) in [
            (["unit words": Date()], "invalid_request"),
            (["unit words": String(repeating: "x", count: 11 << 20)], "create_too_large")
        ] as [([String: Any], String)] {
            do {
                _ = try await client.batches.createUnsealed(
                    endpoint: "/v1/chat/completions", model: "unit/model",
                    requests: [orders[0], BatchRequest(customId: "b", body: body)])
                XCTFail("sent")
            } catch let error as SealedFormatError {
                XCTAssertEqual(error.reason, reason)
                XCTAssertEqual(error.index, 1)
                XCTAssertFalse(error.message.contains("unit words"))
            }
        }
        XCTAssertEqual(seen.all.count, 0)
    }

    func testABatchIsReadByItsIdAndNothingElseGoesIntoThePath() async throws {
        let (client, seen) = try client([
            { _ in StandInAnswer(503, [], ["retry-after": "0"]) }, { _ in StandInAnswer(200, Array(#"{"results":[]}"#.utf8)) }
        ])
        for id in [id, id.replacingOccurrences(of: "batch_", with: "batch_pool_")] {
            let read = try await client.batches.retrieveUnsealed(id)
            XCTAssertEqual(read, ["results": .array([])])
            XCTAssertEqual(seen.all.last?.path, "/api/beta/batches/\(id)")
            XCTAssertEqual(seen.all.last?.method, "GET")
            XCTAssertNil(seen.all.last?.headers["tr-sealed-header"])
        }
        XCTAssertEqual(seen.all.count, 3, "a read is made again")
        for wrong in ["", "batch_1", id + "/", "../" + id, id.uppercased(), id + "\n", "batch_job_" + id.dropFirst(6)] {
            do {
                _ = try await client.batches.retrieveUnsealed(wrong)
                XCTFail("read: \(wrong)")
            } catch let error as SealedBatchError {
                XCTAssertEqual(error.reason, "invalid_argument")
                XCTAssertEqual(error.message, "not a batch id")
            }
        }
        XCTAssertEqual(seen.all.count, 3)
    }

    /// The task that reads it has a small stack, and an answer that filled it would end the process.
    func testAnAnswerWithManyLevelsIsReadOrIsAnErrorAndEndsNothing() async throws {
        for (opening, closing) in [("[", "]"), ("{\"a\":", "}"), ("[{\"a\":", "}]")] {
            let levels = opening.count == 6 ? 2 : 1
            for (depth, isRead) in [(254, true), (256, false), (400, false), (100_000, false)] {
                // With the object around them the first ones are 255 levels, and an empty one in the middle is another.
                for middle in ["1", "[]", "{}"] {
                    let text = "{\"results\":" + String(repeating: opening, count: depth / levels) + middle
                        + String(repeating: closing, count: depth / levels) + "}"
                    let (client, _) = try client([{ _ in StandInAnswer(200, Array(text.utf8)) }])
                    do {
                        let read = try await client.batches.retrieveUnsealed(id)
                        XCTAssertEqual(read.count, 1)
                        XCTAssertTrue(isRead, "\(opening) \(depth)")
                    } catch is DecodingError {
                        XCTAssertFalse(isRead, "\(opening) \(depth)")
                    }
                }
            }
        }
    }

    func testAnAnswerThatIsNoJSONObjectIsAnError() async throws {
        // A second byte order mark is a character like any other, and so is one that is not in front.
        for text in ["null", "[]", "\"accepted\"", "accepted", "{", "{}{}", " ", "\u{feff}\u{feff}{}", "{}\u{feff}"] {
            for read in [create, retrieve] {
                let (client, seen) = try client([{ _ in StandInAnswer(200, Array(text.utf8)) }])
                do {
                    _ = try await read(client)
                    XCTFail("read: \(text)")
                } catch let DecodingError.dataCorrupted(context) {
                    XCTAssertEqual(context.debugDescription, "the answer is not a JSON object, or has more than 256 levels")
                }
                XCTAssertEqual(seen.all.count, 1)
            }
        }
    }

    private func create(_ client: TrustedRouter) async throws -> [String: JSONValue] {
        try await client.batches.createUnsealed(endpoint: "/v1/chat/completions", model: "unit/model", requests: orders)
    }

    private func retrieve(_ client: TrustedRouter) async throws -> [String: JSONValue] {
        try await client.batches.retrieveUnsealed(id)
    }

    /// The id in a create's answer is all that a caller has of the batch. So its text is read as `fetch` reads one.
    func testAByteOrderMarkInFrontIsDroppedAndAByteThatIsNoUTF8IsReplaced() async throws {
        let mark: [UInt8] = [0xEF, 0xBB, 0xBF]
        let object = Array("{\"id\":\"\(id)\"}".utf8)
        let broken = Array("{\"id\":\"\(id)\",\"a".utf8) + [0xFF] + Array("\":\"caf".utf8) + [0xE9] + Array("\"}".utf8)
        for (body, expected) in [
            (mark + object, ["id": .string(id)]), (mark + [0x20] + object, ["id": .string(id)]),
            (broken, ["id": .string(id), "a\u{fffd}": .string("caf\u{fffd}")]),
            // Nothing is left of these, and an answer without a text is an empty object, as for every call of the client.
            (mark, [:]), ([], [:])
        ] as [([UInt8], [String: JSONValue])] {
            for read in [create, retrieve] {
                let (client, seen) = try client([{ _ in StandInAnswer(200, body) }])
                let answer = try await read(client)
                XCTAssertEqual(answer, expected)
                XCTAssertEqual(seen.all.count, 1)
            }
        }
        // A sealed batch's answer has no such leniency: its bytes are UTF-8, without a mark.
        refused("byte_order_mark") { try SealedAnswers.read(mark + object, "answer") }
        refused("not_utf8") { try SealedAnswers.read(broken, "answer") }
    }
}
