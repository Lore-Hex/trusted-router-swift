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

    private func limit(
        session timeout: TimeInterval? = nil,
        options: PerCallOptions = PerCallOptions(),
        _ call: Call
    ) async throws -> TimeInterval {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [MockURLProtocol.self]
        if let timeout { configuration.timeoutIntervalForRequest = timeout }
        let client = try TrustedRouter(options: TrustedRouterOptions(
            apiKey: "k",
            baseUrl: "https://inference.test/v1",
            controlBaseURL: "https://control.test/v1",
            urlSession: URLSession(configuration: configuration),
            maxRetries: 0
        ))
        nonisolated(unsafe) var limits: [TimeInterval] = []
        MockURLProtocol.requestHandler = { request in
            limits.append(request.timeoutInterval)
            let url = try XCTUnwrap(request.url)
            let response = try XCTUnwrap(HTTPURLResponse(
                url: url, statusCode: 418, httpVersion: "HTTP/1.1", headerFields: nil
            ))
            return (response, Data(#"{"error":{"message":"enough"}}"#.utf8))
        }
        do {
            try await call(client, options)
            XCTFail("the call should fail")
        } catch is TrustedRouterError {
            // What the server said.
        }
        XCTAssertEqual(limits.count, 1)
        return try XCTUnwrap(limits.first)
    }

    func testAWholeAnswerMayTakeAnHour() async throws {
        XCTAssertEqual(TrustedRouterConstants.defaultAnswerTimeout, 3600)
        for (name, call) in answers {
            let waited = try await limit(call)
            XCTAssertEqual(waited, 3600, name)
        }
    }

    func testATimeoutThatWasSetCounts() async throws {
        let nine = PerCallOptions(timeout: 9)
        for (name, call) in answers {
            let ofCall = try await limit(options: nine, call)
            XCTAssertEqual(ofCall, 9, name)
            let ofCallAndSession = try await limit(session: 7, options: nine, call)
            XCTAssertEqual(ofCallAndSession, 9, name)
            let ofSession = try await limit(session: 7, call)
            XCTAssertNotEqual(ofSession, 3600, name)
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
            "models": { client, _ in _ = try await client.models() }
        ]
        for (name, call) in calls {
            let waited = try await limit(call)
            XCTAssertEqual(waited, 60, name)
        }
    }
}
