#if canImport(CryptoKit)
import XCTest
@testable import TrustedRouter

// How a request about an encrypted batch goes out: to the client's own host,
// once, with the one key that the batch belongs to, and with nothing else that
// could take that key's place.
final class SealedTransportTests: XCTestCase {
    private func client(
        _ baseUrl: String, apiKey: String? = unitCaller, headers: [String: String] = [:],
        _ configure: (URLSessionConfiguration) -> Void = { _ in }
    ) throws -> TrustedRouter {
        let configuration = URLSessionConfiguration.ephemeral
        configure(configuration)
        return try TrustedRouter(options: TrustedRouterOptions(
            apiKey: apiKey, baseUrl: baseUrl, urlSession: URLSession(configuration: configuration), headers: headers,
            workspaceId: "unit-group"))
    }

    private func listening(_ respond: @escaping @Sendable (LoopbackServer.Request) -> LoopbackServer.Action) throws
        -> LoopbackServer {
        let server = try LoopbackServer(respond)
        addTeardownBlock { server.stop() }
        return server
    }

    private let create = SealedRequest(
        method: "POST", path: "/api/beta/batches", headers: ["content-type": "application/json"],
        body: Array("{\"unit\":1}".utf8))
    private let read = SealedRequest(path: "/api/beta/batches/batch_1", headers: ["TR-Sealed-Header": "AAAA"])
    private let anonymous = SealedRequest(path: "/sealing-key", isAnonymous: true, limit: 100)

    private func answer(_ received: SealedReceived, line: UInt = #line) -> SealedHTTPAnswer? {
        if case .answer(let answer) = received { return answer }
        XCTFail("\(received)", line: line)
        return nil
    }

    private func failure(_ received: SealedReceived, line: UInt = #line) -> (text: String, undecoded: Bool)? {
        if case .nothing(let text, let undecoded) = received { return (text, undecoded) }
        XCTFail("\(received)", line: line)
        return nil
    }

    // MARK: - What goes out

    func testTheBatchGoesWithTheClientsKeyAndWithNothingThatCouldTakeItsPlace() async throws {
        let server = try listening { _ in LoopbackServer.answer("200 OK", ["Set-Cookie: unit=1"], Array("{}".utf8)) }
        let client = try client(
            "http://127.0.0.1:\(server.port)/v1",
            headers: ["Authorization": "Bearer other", "X-API-Key": "other", "X-Unit": "1", "x-tr-client": "forged"]
        ) {
            $0.httpAdditionalHeaders = [
                "Authorization": "Bearer session", "x-api-key": "session", "Cookie": "a=b", "X-Session": "2"
            ]
        }
        for request in [create, read, read] {
            let status = answer(try await client.sendSealed(request))?.status
            XCTAssertEqual(status, 200)
        }
        let seen = server.requests
        XCTAssertEqual(seen.map(\.line), [
            "POST /api/beta/batches HTTP/1.1", "GET /api/beta/batches/batch_1 HTTP/1.1",
            "GET /api/beta/batches/batch_1 HTTP/1.1"
        ])
        for request in seen {
            XCTAssertEqual(request.header("authorization"), "Bearer \(unitCaller)")
            for name in ["x-api-key", "cookie", "x-tr-client"] { XCTAssertNil(request.header(name), name) }
            XCTAssertEqual(request.header("x-unit"), "1")
            XCTAssertEqual(request.header("x-session"), "2")
            XCTAssertEqual(request.header("x-trustedrouter-workspace"), "unit-group")
        }
        XCTAssertEqual(seen[0].body, create.body)
        XCTAssertEqual(seen[0].header("content-type"), "application/json")
        XCTAssertEqual(seen[0].header("content-length"), "10")
        XCTAssertNil(seen[0].header("transfer-encoding"))
        XCTAssertEqual(seen[1].header("tr-sealed-header"), "AAAA")
    }

    func testTheRequestForTheSealingKeyCarriesNothingOfTheClients() async throws {
        let server = try listening { _ in LoopbackServer.answer("200 OK", [], Array("{}".utf8)) }
        let client = try client(
            "http://127.0.0.1:\(server.port)/v1", headers: ["X-Unit": "1", "Cookie": "a=b", "User-Agent": "unit"]
        ) {
            $0.httpAdditionalHeaders = [
                "Authorization": "Bearer session", "X-Session": "2", "User-Agent": "unit", "Accept-Language": "de"
            ]
        }
        // Before and after a request that carries all of it.
        _ = try await client.sendSealed(anonymous)
        _ = try await client.sendSealed(read)
        _ = try await client.sendSealed(anonymous)
        XCTAssertEqual(server.requests.count, 3)
        for seen in [server.requests[0], server.requests[2]] {
            XCTAssertEqual(seen.line, "GET /sealing-key HTTP/1.1")
            let fields = seen.head.components(separatedBy: "\r\n").dropFirst().map { $0.lowercased() }.sorted()
            XCTAssertEqual(fields, [
                "accept-encoding: identity", "accept-language: en", "accept: application/json", "connection: keep-alive",
                "host: 127.0.0.1:\(server.port)", "user-agent: \(TrustedRouter.userAgent.lowercased())"
            ])
        }
    }

    func testAURLThatHoldsUserInformationIsNotAsked() async throws {
        let server = try listening { _ in LoopbackServer.answer("200 OK") }
        for baseUrl in ["http://name@127.0.0.1:\(server.port)/v1", "http://a:b@127.0.0.1:\(server.port)",
                        "ftp://127.0.0.1:\(server.port)/v1"] {
            for request in [create, read, anonymous] {
                let client = try client(baseUrl)
                // Not for as long as the system would try.
                guard let received = try await within(5, { try await client.sendSealed(request) }) else {
                    XCTFail("asked: \(baseUrl)")
                    continue
                }
                XCTAssertEqual(
                    failure(received)?.text, "a URL that is not http or https, or that holds user information")
            }
        }
        await refused("invalid_argument") { try await self.client("http://[/v1").sendSealed(self.read) }
        XCTAssertEqual(server.requests.count, 0)
    }

    // MARK: - Once

    func testACreateWhoseConnectionBreaksIsSentOnce() async throws {
        // At once, and on a connection that has served a request before.
        for served in [0, 1] {
            let server = try listening { request in
                request.number < served && request.connection == 0 ? LoopbackServer.answer("200 OK") : .hangUp
            }
            let client = try client("http://127.0.0.1:\(server.port)/v1")
            if served == 1 { _ = try await client.sendSealed(read) }
            let failed = failure(try await client.sendSealed(create))
            XCTAssertEqual(failed?.text, "URLError -1005, the connection was lost")
            XCTAssertEqual(failed?.undecoded, false)
            // Longer than any repetition of the system's own would wait.
            try await Task.sleep(nanoseconds: 300_000_000)
            XCTAssertEqual(server.requests.filter { $0.line.hasPrefix("POST") }.count, 1)
        }
    }

    /// The system repeats a read by itself. It cannot be told not to, so the count comes with the answer.
    func testAnAnswerSaysHowOftenItsRequestWasSent() async throws {
        let server = try listening { $0.connection == 0 ? .hangUp : LoopbackServer.answer("200 OK") }
        let client = try client("http://127.0.0.1:\(server.port)/v1")
        let repeated = answer(try await client.sendSealed(read))
        XCTAssertEqual(repeated?.sendings, server.requests.count)
        XCTAssertEqual(repeated?.sendings, 2)
        let once = answer(try await client.sendSealed(create))
        XCTAssertEqual(once?.sendings, 1)
        let never = try listening { _ in .hangUp }
        let failed = failure(try await self.client("http://127.0.0.1:\(never.port)/v1").sendSealed(read))
        XCTAssertEqual(failed?.text, "URLError -1005, the connection was lost, after \(never.requests.count) sendings")
    }

    func testARedirectIsAnAnswerAndIsNotFollowed() async throws {
        let server = try listening { request in
            request.line.contains("/elsewhere") ? LoopbackServer.answer("200 OK")
                : LoopbackServer.answer("307 Temporary Redirect", ["Location: /elsewhere"])
        }
        let client = try client("http://127.0.0.1:\(server.port)/v1")
        for request in [create, read, anonymous] {
            let status = answer(try await client.sendSealed(request))?.status
            XCTAssertEqual(status, 307)
        }
        XCTAssertEqual(server.requests.count, 3)
    }

    func testADemandForACredentialIsAnAnswerAndNothingIsSentAgain() async throws {
        let text = Array("{\"error\":{\"code\":\"invalid_api_key\"}}".utf8)
        let demands = ["Basic realm=\"unit\"", "Digest realm=\"unit\", nonce=\"1\"", "Negotiate", "NTLM"]
        for demand in demands.map({ [$0] }) + [demands, ["Bearer"]] {
            let server = try listening { _ in
                LoopbackServer.answer("401 Unauthorized", demand.map { "WWW-Authenticate: \($0)" }, text)
            }
            let client = try client(withACredentialFor: server)
            for request in [create, read, anonymous] {
                let received = answer(try await client.sendSealed(request))
                XCTAssertEqual(received?.status, 401, "\(demand)")
                XCTAssertEqual(received?.sendings, 1, "\(demand)")
                // The gateway's own words come with a demand that the system does not know.
                let isRead = demand == ["Bearer"] && !request.isAnonymous
                XCTAssertEqual(received?.body, isRead ? text : [], "\(demand)")
            }
            XCTAssertEqual(server.requests.count, 3, "\(demand)")
            XCTAssertFalse(server.requests.contains { $0.header("authorization")?.hasPrefix("Bearer") == false })
        }
    }

    /// What a session holds for this very place is not used either.
    private func client(withACredentialFor server: LoopbackServer) throws -> TrustedRouter {
        let port = Int(server.port)
        return try client("http://127.0.0.1:\(port)/v1") { configuration in
            let storage = URLCredentialStorage.shared
            for method in [NSURLAuthenticationMethodHTTPBasic, NSURLAuthenticationMethodHTTPDigest] {
                storage.setDefaultCredential(
                    URLCredential(user: "unit", password: "unit", persistence: .none),
                    for: URLProtectionSpace(
                        host: "127.0.0.1", port: port, protocol: "http", realm: "unit", authenticationMethod: method))
            }
            configuration.urlCredentialStorage = storage
        }
    }

    /// What a session would do for the other demands (with the user's ticket for a network, say) is not asked for.
    func testOnlyTheServersCertificateIsLeftToTheSystem() throws {
        final class Sender: NSObject, URLAuthenticationChallengeSender {
            func use(_ credential: URLCredential, for challenge: URLAuthenticationChallenge) {}
            func continueWithoutCredential(for challenge: URLAuthenticationChallenge) {}
            func cancel(_ challenge: URLAuthenticationChallenge) {}
        }
        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }
        let task = session.dataTask(with: try XCTUnwrap(URL(string: "http://127.0.0.1/")))
        for method in [NSURLAuthenticationMethodServerTrust, NSURLAuthenticationMethodClientCertificate,
                       NSURLAuthenticationMethodNegotiate, NSURLAuthenticationMethodNTLM,
                       NSURLAuthenticationMethodHTTPBasic, NSURLAuthenticationMethodHTTPDigest] {
            let challenge = URLAuthenticationChallenge(
                protectionSpace: URLProtectionSpace(
                    host: "127.0.0.1", port: 443, protocol: "https", realm: nil, authenticationMethod: method),
                proposedCredential: URLCredential(user: "unit", password: "unit", persistence: .none),
                previousFailureCount: 0, failureResponse: nil, error: nil, sender: Sender())
            var given: [URLSession.AuthChallengeDisposition] = []
            SealedExchange(limit: 1, reads: .every).urlSession(session, task: task, didReceive: challenge) { way, credential in
                given.append(way)
                XCTAssertNil(credential)
            }
            let isTrust = method == NSURLAuthenticationMethodServerTrust
            XCTAssertEqual(given, [isTrust ? .performDefaultHandling : .cancelAuthenticationChallenge], method)
        }
    }

    // MARK: - What comes back

    func testABodyIsReadNoFurtherThanItsLimit() async throws {
        let long = [UInt8](repeating: 0x20, count: 3_000_000)
        let server = try listening { request in
            LoopbackServer.answer(request.line.contains("sealing-key") ? "200 OK" : "202 Accepted", [], long)
        }
        let client = try client("http://127.0.0.1:\(server.port)/v1")
        let cut = answer(try await client.sendSealed(anonymous))
        XCTAssertEqual(cut?.status, 200)
        XCTAssertTrue(101..<3_000_000 ~= cut?.body.count ?? 0, "\(cut?.body.count ?? 0)")
        let whole = answer(try await client.sendSealed(read))
        XCTAssertEqual(whole?.status, 202)
        XCTAssertEqual(whole?.body.count, 3_000_000)
        // A body of just the limit is whole.
        var exact = read
        exact.limit = 3_000_000
        let all = answer(try await client.sendSealed(exact))
        XCTAssertEqual(all?.body.count, 3_000_000)
    }

    func testOfAnAnonymousAnswerOtherThan200OnlyTheStatusIsRead() async throws {
        let server = try listening { _ in LoopbackServer.answer("503 Unavailable", [], Array("unit words".utf8)) }
        let client = try client("http://127.0.0.1:\(server.port)/v1")
        let anonymous = answer(try await client.sendSealed(anonymous))
        XCTAssertEqual(anonymous?.status, 503)
        XCTAssertEqual(anonymous?.body, [])
        let named = answer(try await client.sendSealed(read))
        XCTAssertEqual(named?.body, Array("unit words".utf8))
    }

    func testAnAnswerThatDoesNotDecodeIsNamedAsOne() async throws {
        let server = try listening { _ in
            LoopbackServer.answer("200 OK", ["Content-Encoding: gzip"], Array("this is no gzip".utf8))
        }
        let client = try client("http://127.0.0.1:\(server.port)/v1")
        let failed = failure(try await client.sendSealed(anonymous))
        XCTAssertEqual(failed?.undecoded, true)
        // The system has two codes for it.
        for code in [URLError.Code.cannotDecodeRawData, .cannotDecodeContentData] {
            XCTAssertTrue(SealedFailure.isUndecoded(URLError(code)))
        }
        XCTAssertFalse(SealedFailure.isUndecoded(URLError(.cannotParseResponse)))
    }

    func testTheHintForTheNextRequestIsBounded() async throws {
        for (given, seconds) in [("7", 7), ("1e400", nil), ("inf", nil), ("-1", nil), ("100000", 60), ("soon", nil)]
            as [(String, Double?)] {
            let server = try listening { _ in LoopbackServer.answer("429 Busy", ["Retry-After: \(given)"]) }
            let client = try client("http://127.0.0.1:\(server.port)/v1")
            let received = answer(try await client.sendSealed(read))
            XCTAssertEqual(received?.retryAfter, seconds, given)
        }
    }

    func testAFailureIsNamedByItsKindAndQuotesNothing() async throws {
        struct Unit: Error, CustomStringConvertible { let description = "http://127.0.0.1/unit words" }
        let quoting = NSError(domain: "http://unit words", code: 7, userInfo: [NSLocalizedDescriptionKey: "unit words"])
        XCTAssertEqual(SealedFailure.name(Unit()), "Unit")
        XCTAssertEqual(SealedFailure.name(quoting), "NSError")
        XCTAssertEqual(SealedFailure.name(URLError(.timedOut, userInfo: ["unit": "words"])), "URLError -1001, it timed out")
        XCTAssertEqual(SealedFailure.name(POSIXError(.ECONNREFUSED)), "POSIXError 61")
        let server = try listening { _ in .silence }
        let port = server.port
        server.stop()
        let text = failure(try await client("http://127.0.0.1:\(port)/v1").sendSealed(create))?.text
        XCTAssertEqual(text, "URLError -1004, no connection")
    }

    func testACallThatWasCancelledBeforeSendsNothing() async throws {
        let server = try listening { _ in LoopbackServer.answer("200 OK") }
        let client = try client("http://127.0.0.1:\(server.port)/v1")
        let request = read
        await cancelling {
            while !Task.isCancelled { await Task.yield() }
            return try await client.sendSealed(request)
        } when: { cancel in Task { cancel() } }
        try await Task.sleep(nanoseconds: 200_000_000)
        XCTAssertEqual(server.requests.count, 0)
    }

    func testACancelledCallEndsAtOnceAndClosesItsConnection() async throws {
        let server = try listening { _ in .silence }
        let client = try client("http://127.0.0.1:\(server.port)/v1")
        let request = read
        let task = Task { try await client.sendSealed(request) }
        while server.requests.isEmpty { try await Task.sleep(nanoseconds: 5_000_000) }
        let begun = Date()
        task.cancel()
        guard let ended = await outcome(of: task, within: 20) else { return XCTFail("the call did not end") }
        await assertCancelled { try ended.get() }
        XCTAssertLessThan(Date().timeIntervalSince(begun), 2)
        for _ in 0..<500 where server.open > 0 { try await Task.sleep(nanoseconds: 10_000_000) }
        XCTAssertEqual(server.open, 0)
    }

    func testNoAnswerAboutABatchIsLeftInACache() async throws {
        let server = try listening { _ in
            LoopbackServer.answer("200 OK", ["Cache-Control: public, max-age=3600", "ETag: \"unit\""], Array("{}".utf8))
        }
        let cache = URLCache(memoryCapacity: 10_000_000, diskCapacity: 0)
        let client = try client("http://127.0.0.1:\(server.port)/v1") {
            $0.urlCache = cache
            $0.requestCachePolicy = .returnCacheDataElseLoad
        }
        for _ in 0..<2 { _ = try await client.sendSealed(read) }
        XCTAssertEqual(server.requests.count, 2)
        XCTAssertEqual(cache.currentMemoryUsage, 0)
        // What something else left there is not taken for an answer.
        let url = try XCTUnwrap(URL(string: "http://127.0.0.1:\(server.port)\(read.path)"))
        let old = try XCTUnwrap(HTTPURLResponse(
            url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: ["Cache-Control": "public, max-age=3600"]))
        cache.storeCachedResponse(CachedURLResponse(response: old, data: Data("old".utf8)), for: URLRequest(url: url))
        XCTAssertNotNil(cache.cachedResponse(for: URLRequest(url: url)))
        let fresh = answer(try await client.sendSealed(read))
        XCTAssertEqual(fresh?.body, Array("{}".utf8))
        XCTAssertEqual(server.requests.count, 3)
    }
}
#endif
