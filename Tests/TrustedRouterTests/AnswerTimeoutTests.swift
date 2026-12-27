import Foundation
import XCTest
@testable import TrustedRouter

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// How long the server may be silent in each call, as the request says it.
final class AnswerTimeoutTests: XCTestCase {
    private typealias Call = (TrustedRouter, PerCallOptions) async throws -> Void

    private let answers: [String: Call] = [
        "messages": { client, options in
            _ = try await client.messages(model: "m", messages: [], options: options)
        },
        "responses": { client, options in
            _ = try await client.responses(model: "m", input: "hi", options: options)
        }
    ]

    override func tearDown() {
        MockURLProtocol.requestHandler = nil
        super.tearDown()
    }

    private func client(session timeout: TimeInterval?, maxRetries: Int = 0) throws -> TrustedRouter {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [MockURLProtocol.self]
        if let timeout { configuration.timeoutIntervalForRequest = timeout }
        return try TrustedRouter(options: TrustedRouterOptions(
            apiKey: "k",
            baseUrl: "https://inference.test/v1",
            controlBaseURL: "https://control.test/v1",
            urlSession: URLSession(configuration: configuration),
            maxRetries: maxRetries
        ))
    }

    private func limit(
        session timeout: TimeInterval? = nil,
        options: PerCallOptions = PerCallOptions(),
        _ call: Call
    ) async throws -> TimeInterval {
        let limits = try await limits(client(session: timeout), options, call)
        XCTAssertEqual(limits.count, 1)
        return try XCTUnwrap(limits.first)
    }

    private func limits(
        _ client: TrustedRouter, _ options: PerCallOptions, _ call: Call
    ) async throws -> [TimeInterval] {
        nonisolated(unsafe) var limits: [TimeInterval] = []
        MockURLProtocol.requestHandler = { request in
            limits.append(request.timeoutInterval)
            let url = try XCTUnwrap(request.url)
            let response = try XCTUnwrap(HTTPURLResponse(
                url: url, statusCode: 503, httpVersion: "HTTP/1.1", headerFields: nil
            ))
            return (response, Data(#"{"error":{"message":"enough"}}"#.utf8))
        }
        do {
            try await call(client, options)
            XCTFail("the call should fail")
        } catch is TrustedRouterError {
            // What the server said.
        }
        return limits
    }

    func testAWholeAnswerMayTakeAnHourInEachAttempt() async throws {
        XCTAssertEqual(TrustedRouterConstants.defaultAnswerTimeout, 3600)
        for (name, call) in answers {
            let waited = try await limit(call)
            XCTAssertEqual(waited, 3600, name)
            let attempts = try await limits(client(session: nil, maxRetries: 1), PerCallOptions(), call)
            XCTAssertEqual(attempts, [3600, 3600], name)
        }
    }

    func testATimeoutThatWasSetCounts() async throws {
        let nine = PerCallOptions(timeout: 9)
        for (name, call) in answers {
            let ofCall = try await limit(options: nine, call)
            XCTAssertEqual(ofCall, 9, name)
            let ofCallAndSession = try await limit(session: 7, options: nine, call)
            XCTAssertEqual(ofCallAndSession, 9, name)
            for given: TimeInterval in [60, 0] { // The system's number, but asked for.
                let asked = try await limit(options: PerCallOptions(timeout: given), call)
                XCTAssertEqual(asked, given, name)
            }
            // The session's limit is not in the request: the call must leave it alone.
            let ofSession = try await limit(session: 7, call)
            let ofAnyCall = try await limit(session: 7) { client, _ in _ = try await client.models() }
            XCTAssertEqual(ofSession, ofAnyCall, name)
        }
        for session: TimeInterval in [7, 120, 7200] {
            XCTAssertNil(try client(session: session).wholeAnswerOptions(PerCallOptions()).timeout)
        }
    }

    func testOtherCallsKeepTheSessionsLimit() async throws {
        let calls: [String: Call] = [
            "embeddings": { client, options in
                _ = try await client.embeddings(model: "m", input: "hi", options: options)
            },
            "input tokens": { client, _ in
                _ = try await client.responsesInputTokens(model: "m", input: "hi")
            },
            "models": { client, _ in _ = try await client.models() },
            "chat": { client, options in
                _ = try await client.chatCompletions(model: "m", messages: [.user("hi")], options: options)
            },
            "responses stream": { client, options in
                _ = try await client.responsesEvents(model: "m", input: "hi", options: options)
            },
            "generic": { client, options in
                let _: Data = try await client.request(
                    method: "POST", path: "/messages", body: ["model": "m"], options: options
                )
            }
        ]
        for (name, call) in calls {
            let waited = try await limit(call)
            XCTAssertEqual(waited, 60, name)
        }
    }
}
