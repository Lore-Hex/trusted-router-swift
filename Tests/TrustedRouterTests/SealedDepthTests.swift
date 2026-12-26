import Foundation
import XCTest
@testable import TrustedRouter

// Values with as many objects and lists in one another as the library takes. A
// secondary thread and a task have a stack of 512 KiB, which a call within a call
// for each of them can fill, and that ends the process.
final class SealedDepthTests: XCTestCase {
    /// What the levels of a value are, around the 1 in the middle.
    private enum Shape: CaseIterable, Sendable {
        case lists, objects, both

        func isObject(at level: Int) -> Bool { self == .objects || self == .both && level % 2 == 0 }

        func text(_ levels: Int) -> String {
            let kinds = (0..<levels).map { isObject(at: $0) }
            return kinds.map { $0 ? "{\"a\":" : "[" }.joined() + "1" + kinds.reversed().map { $0 ? "}" : "]" }.joined()
        }

        func value(_ levels: Int) -> JSONValue {
            (0..<levels).reversed().reduce(JSONValue.integer(1)) { inner, level in
                isObject(at: level) ? .object(["a": inner]) : .array([inner])
            }
        }

        /// The same in Swift's own types, with an optional around each level.
        func own(_ levels: Int) -> Any {
            (0..<levels).reversed().reduce(1 as Any) { inner, level in
                let next: Any = isObject(at: level) ? ["a": inner] as [String: Any] : [inner] as [Any]
                return Optional(next) as Any
            }
        }

        /// How many levels a value of this shape has, from the outside in. Two deep values are not
        /// compared as a whole: `==` calls itself. Nil for any other value.
        func levels(of value: JSONValue?) -> Int? {
            var next = value
            for level in 0... {
                switch next {
                case .object(let members)? where isObject(at: level) && members.count == 1: next = members["a"]
                case .array(let list)? where !isObject(at: level) && list.count == 1: next = list[0]
                case .integer(1)?: return level
                default: return nil
                }
            }
            return nil
        }
    }

    /// Works on a stack of a quarter of that size, since compilers differ in what
    /// a call takes. What comes out of it is looked at and released elsewhere.
    private func onASmallStack<Value>(_ work: @escaping @Sendable () -> Value) throws -> Value {
        let done = expectation(description: "done")
        let made = Seen<Value>()
        let thread = Thread {
            made.add(work())
            done.fulfill()
        }
        thread.stackSize = 128 * 1024
        thread.start()
        wait(for: [done], timeout: 60)
        return try XCTUnwrap(made.all.first)
    }

    private func text(_ bytes: [UInt8]?) -> String? {
        bytes.map { String(decoding: $0, as: UTF8.self) }
    }

    func testTheDeepestTextTakesNoStack() throws {
        for shape in Shape.allCases {
            let given = shape.text(SealedJSON.maxDepth)
            let document = try XCTUnwrap(try onASmallStack { SealedJSON.read(Array(given.utf8)) })
            let value = try onASmallStack { document.value.publicValue }
            XCTAssertEqual(shape.levels(of: value), SealedJSON.maxDepth, "\(shape)")
            XCTAssertEqual(text(try onASmallStack { document.value.canonical() }), given, "\(shape)")
        }
    }

    func testTheDeepestRequestTakesNoStack() throws {
        // The request and its body are two of the levels.
        let levels = SealedJSON.maxDepth - 2
        for shape in Shape.allCases {
            for value in [shape.value(levels), shape.own(levels)] as [Any] {
                let body = Seen<[String: Any]>()
                body.add(["v": value])
                let request = try onASmallStack { BatchRequest(customId: "a", body: body.all[0]) }
                XCTAssertEqual(
                    text(try request.bytes(at: 0)), "{\"custom_id\":\"a\",\"body\":{\"v\":\(shape.text(levels))}}", "\(shape)")
            }
        }
    }

    /// An optional in an optional is no level, so no limit holds them.
    func testAnOptionalWithinManyOthersTakesNoStack() throws {
        let body = Seen<[String: Any]>()
        for innermost in [1 as Any, Int?.none as Any] {
            body.add(["v": (0..<4000).reduce(innermost) { inner, _ in Optional(inner) as Any }])
        }
        for (place, written) in ["1", "null"].enumerated() {
            let request = try onASmallStack { BatchRequest(customId: "a", body: body.all[place]) }
            XCTAssertEqual(text(try request.bytes(at: 0)), "{\"custom_id\":\"a\",\"body\":{\"v\":\(written)}}")
        }
    }

    #if canImport(CryptoKit)
    /// The same through the calls, which work in a task.
    func testTheDeepestRequestAndTheDeepestAnswersGoThroughTheCalls() async throws {
        let levels = SealedJSON.maxDepth - 1
        for shape in Shape.allCases {
            let world = try SealedWorld(self)
            let request = BatchRequest(customId: "a", body: ["v": shape.value(levels - 1)])
            let job = try await world.create(requests: [request])
            let batch = try XCTUnwrap(world.gateway.jobs.first)
            XCTAssertEqual(
                text(batch.requests.first), "{\"custom_id\":\"a\",\"body\":{\"v\":\(shape.text(levels - 1))}}", "\(shape)")

            let counts = "{\"request_counts\":\(shape.text(levels))}"
            world.gateway.nextRead { _ in StandInAnswer(200, Array(counts.utf8)) }
            let status = try await job.refresh()
            XCTAssertEqual(shape.levels(of: status.requestCounts), levels, "\(shape)")

            let answer = try world.gateway.answer(batch, 0, plaintext: "{\"response\":\(shape.text(levels))}")
            world.gateway.nextRead(try world.gateway.finished(batch, answers: [answer]))
            let results = try await all(job.results())
            XCTAssertEqual(shape.levels(of: results.first?.response), levels, "\(shape)")
        }
    }

    /// An answer of one level more has its bytes all the same. An empty list or object is a level too.
    func testAnAnswerOfOneLevelMoreHasItsPlaintextAllTheSame() async throws {
        for middle in ["1", "[]", "{}"] {
            // The answer itself is an object, which is the first level.
            let most = SealedJSON.maxDepth - (middle == "1" ? 1 : 2)
            for lists in [most, most + 1] {
                let world = try SealedWorld(self)
                let job = try await world.create(requests: [BatchRequest(customId: "a", body: ["v": 1])])
                let batch = try XCTUnwrap(world.gateway.jobs.first)
                let given = "{\"custom_id\":\"a\",\"response\":" + String(repeating: "[", count: lists) + middle
                    + String(repeating: "]", count: lists) + "}"
                let answer = try world.gateway.answer(batch, 0, plaintext: given)
                world.gateway.nextRead(try world.gateway.finished(batch, answers: [answer]))
                let results = try await all(job.results())
                let result = try XCTUnwrap(results.first)
                XCTAssertEqual(String(decoding: result.plaintext, as: UTF8.self), given)
                XCTAssertEqual(result.customId, lists == most ? "a" : nil, "\(lists) lists around \(middle)")
                XCTAssertEqual(result.response == nil, lists != most, "\(lists) lists around \(middle)")
            }
        }
    }
    #endif
}
