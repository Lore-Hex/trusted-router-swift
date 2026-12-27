#if canImport(CryptoKit)
import XCTest
@testable import TrustedRouter

/// The production check: what it fetches and in what order, how a fetch ends,
/// and when it updates the Sigstore root. The hosts are stand-ins on the
/// loopback address, or a table of answers.
final class SealedTrustTests: XCTestCase {
    private func listening(
        as identity: SecIdentity? = nil, _ respond: @escaping @Sendable (LoopbackServer.Request) -> LoopbackServer.Action
    ) throws -> LoopbackServer {
        let server = try LoopbackServer(as: identity, respond)
        addTeardownBlock { server.stop() }
        return server
    }

    private func address(_ server: LoopbackServer, _ scheme: String = "http") -> String {
        "\(scheme)://127.0.0.1:\(server.port)/gcp/list.json"
    }

    // MARK: - One fetch

    func testAFetchSendsNothingButItsRequestAndTakesAWholeAnswerUpToTheLimit() async throws {
        let server = try listening { _ in
            LoopbackServer.answer("200 OK", ["Set-Cookie: a=b", "Cache-Control: max-age=60"], Array("12345".utf8))
        }
        HTTPCookieStorage.shared.setCookie(HTTPCookie(properties: [
            .domain: "127.0.0.1", .path: "/", .name: "unit", .value: "1"
        ])!)
        let fetch = TrustFetcher().get
        let bodies = [await fetch(address(server), 5), await fetch(address(server), 4), await fetch(address(server), 6)]
        XCTAssertEqual(bodies.map(\.body), [Array("12345".utf8), nil, Array("12345".utf8)])
        XCTAssertEqual(server.requests.count, 3)
        // Each on a connection of its own.
        XCTAssertEqual(Set(server.requests.map(\.connection)).count, 3)
        for request in server.requests {
            XCTAssertEqual(request.line, "GET /gcp/list.json HTTP/1.1")
            let sent = request.head.components(separatedBy: "\r\n").dropFirst().map { $0.lowercased() }.sorted()
            XCTAssertEqual(sent, [
                "accept-encoding: identity", "accept-language: en", "accept: application/json", "connection: keep-alive",
                "host: 127.0.0.1:\(server.port)", "user-agent: trusted-router-swift"
            ])
        }
    }

    func testAFetchGivesNothingForAnythingElse() async throws {
        let gzip = Array(Data(base64Encoded: "H4sIAAAAAAAAAzMEALfv3IMBAAAA")!)
        let cases: [(String, LoopbackServer.Action, Bool)] = [
            ("no such file", LoopbackServer.answer("404 Not Found", [], [49]), true),
            ("a file that is not given", LoopbackServer.answer("403 Forbidden", [], [49]), true),
            ("another status", LoopbackServer.answer("500 Error", [], [49]), false),
            ("a part", LoopbackServer.answer("206 Partial Content", [], [49]), false),
            ("a redirect", LoopbackServer.answer("302 Found", ["Location: /other"], [49]), false),
            ("a demand", LoopbackServer.answer("401 No", ["WWW-Authenticate: Basic realm=\"unit\""], [49]), false),
            ("a compressed body", LoopbackServer.answer("200 OK", ["Content-Encoding: gzip"], gzip), false),
            ("a body that is cut short", .last(Array("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n1".utf8)), false),
            ("a body past the limit that does not end",
             .answer(Array("HTTP/1.1 200 OK\r\nContent-Length: 9000\r\n\r\n".utf8) + [UInt8](repeating: 49, count: 8000)),
             false)
        ]
        for (name, action, isWord) in cases {
            let server = try listening { _ in action }
            let begun = Date()
            let answer = await TrustFetcher().get(address(server), 100)
            XCTAssertNil(answer.body, name)
            if case .notThere = answer { XCTAssertTrue(isWord, name) } else { XCTAssertFalse(isWord, name) }
            XCTAssertLessThan(Date().timeIntervalSince(begun), 5, "\(name): it waits for its time")
            XCTAssertEqual(server.requests.count, 1, name)
        }
        let silent = try listening { _ in .hangUp }
        for url in [address(silent), "http://[/"] {
            let none = await TrustFetcher().get(url, 100)
            XCTAssertNil(none.body, url)
        }
    }

    func testABodyWithoutACodingIsTakenWhenItSaysSo() async throws {
        let server = try listening { _ in LoopbackServer.answer("200 OK", ["Content-Encoding: Identity"], [49]) }
        let answer = await TrustFetcher().get(address(server), 100)
        XCTAssertEqual(answer.body, [49])
    }

    /// Whoever answers has to show a certificate that the system trusts, for a
    /// trust fetch and for every request of a batch.
    func testNoRequestGoesToAHostThatTheSystemDoesNotTrust() async throws {
        let server = try listening(as: try LoopbackServer.unknownIdentity()) { _ in
            LoopbackServer.answer("200 OK", [], [49])
        }
        let answer = await TrustFetcher().get(address(server, "https"), 100)
        XCTAssertNil(answer.body)
        let client = try TrustedRouter(options: TrustedRouterOptions(
            apiKey: unitCaller, baseUrl: "https://127.0.0.1:\(server.port)/v1"))
        for request in [
            SealedRequest(path: "/sealing-key", isAnonymous: true),
            SealedRequest(method: "POST", path: "/api/beta/batches", body: [49]), SealedRequest(path: "/api/beta/batches/1")
        ] {
            let received = try await client.sendSealed(request)
            guard case .nothing(let failure, _) = received else { return XCTFail("\(received)") }
            XCTAssertEqual(failure, "URLError -1202, the certificate is not trusted")
        }
        XCTAssertEqual(server.requests.count, 0)
    }

    func testTheStandInSpeaksTLSWithAClientThatTakesItsCertificate() async throws {
        // So that the refusals above are about the certificate and nothing else.
        final class Taking: NSObject, URLSessionDelegate, @unchecked Sendable {
            func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge) async
                -> (URLSession.AuthChallengeDisposition, URLCredential?) {
                (.useCredential, challenge.protectionSpace.serverTrust.map { URLCredential(trust: $0) })
            }
        }
        let server = try listening(as: try LoopbackServer.unknownIdentity()) { _ in
            LoopbackServer.answer("200 OK", [], [49])
        }
        let session = URLSession(configuration: .ephemeral, delegate: Taking(), delegateQueue: nil)
        let (body, _) = try await session.data(from: URL(string: address(server, "https"))!)
        XCTAssertEqual(Array(body), [49])
        session.invalidateAndCancel()
    }

    func testAFetchTakesNoProxyAndKeepsNothing() async throws {
        // What a machine's settings could say is asked for, and what the fetcher puts in its place.
        let seen = Seen()
        let server = try listening { _ in LoopbackServer.answer("200 OK", [], [49]) }
        var fetcher = TrustFetcher()
        fetcher.configure = { seen.configurations.append($0) }
        _ = await fetcher.get(address(server), 1)
        let configuration = try XCTUnwrap(seen.configurations.first)
        XCTAssertEqual(configuration.connectionProxyDictionary?.count, 0)
        XCTAssertNil(configuration.urlCache)
        XCTAssertNil(configuration.httpCookieStorage)
        XCTAssertNil(configuration.urlCredentialStorage)
        XCTAssertFalse(configuration.httpShouldSetCookies)
        XCTAssertEqual(configuration.timeoutIntervalForResource, 10)
        XCTAssertNil(configuration.httpAdditionalHeaders)
    }

    private final class Seen: @unchecked Sendable { var configurations: [URLSessionConfiguration] = [] }

    func testAFetchEndsAfterItsTimeWhereverItIs() async throws {
        XCTAssertEqual(TrustFetcher().seconds, 10)
        // Before an answer, and in the middle of a body.
        for action in [LoopbackServer.Action.silence, .answer(Array("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n1".utf8))] {
            let server = try listening { _ in action }
            let begun = Date()
            let answer = await TrustFetcher(seconds: 0.4).get(address(server), 100)
            XCTAssertNil(answer.body)
            XCTAssertTrue(0.4..<3 ~= Date().timeIntervalSince(begun), "\(Date().timeIntervalSince(begun))")
            for _ in 0..<100 where server.open > 0 { try await Task.sleep(nanoseconds: 10_000_000) }
            XCTAssertEqual(server.open, 0)
        }
    }

    /// A host that sends one byte after the other never lets the timer between two of them run out.
    func testAFetchEndsAfterItsTimeThoughItsHostKeepsSending() async throws {
        let server = try listening { _ in
            .slowly(Array("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".utf8), [UInt8](repeating: 49, count: 100), pause: 0.05)
        }
        // Without the limit of the session itself, so that only the fetch's own is left.
        var fetcher = TrustFetcher(seconds: 0.5)
        fetcher.configure = { $0.timeoutIntervalForResource = 3600 }
        let begun = Date()
        let answer = await fetcher.get(address(server), 100)
        XCTAssertNil(answer.body)
        XCTAssertTrue(0.5..<3 ~= Date().timeIntervalSince(begun), "\(Date().timeIntervalSince(begun))")
    }

    func testAFetchThatEndsAfterItsTimeGivesNothingThoughItsTimerComesLate() async throws {
        for (took, isTaken) in [(10.0, true), (10.001, false)] {
            let table = TrustTable()
            let server = try listening { _ in
                table.elapsed += took // the whole process stood still for so long
                return LoopbackServer.answer("200 OK", [], [49])
            }
            let answer = await TrustFetcher(elapsed: { table.elapsed }).get(address(server), 100)
            XCTAssertEqual(answer.body != nil, isTaken)
        }
    }

    func testACancelledFetchEndsAtOnceAndClosesItsConnection() async throws {
        let server = try listening { _ in .silence }
        let url = address(server)
        let task = Task { await TrustFetcher().get(url, 100) }
        while server.requests.isEmpty { try await Task.sleep(nanoseconds: 5_000_000) }
        let begun = Date()
        task.cancel()
        let answer = await task.value
        XCTAssertNil(answer.body)
        XCTAssertLessThan(Date().timeIntervalSince(begun), 2)
        for _ in 0..<100 where server.open > 0 { try await Task.sleep(nanoseconds: 10_000_000) }
        XCTAssertEqual(server.open, 0)
    }

    // MARK: - The check

    private static let authority = SealedAuthority()
    private let holder = SealedHolder()
    private let list = ProductionSealingKeyChecker.listPath
    private let bundle = ProductionSealingKeyChecker.bundlePath
    private let hosts = ProductionSealingKeyChecker.hosts
    private let update = "https://tuf-repo-cdn.sigstore.dev/"

    private func pairAt(_ seconds: Int64, _ edit: (inout BundleEdits) -> Void = { _ in }) -> CustodyPair {
        Self.authority.pair(holder.list { $0["issued_at"] = .number(unitNow - 3600 + seconds) }, edit)
    }

    /// The five files of a check. The host of the root's updates has none, unless `made` is given.
    private func table(_ made: MadeRepository? = nil) -> TrustTable {
        let pair = pairAt(0)
        let table = TrustTable([GCPJwksURI: holder.keySet()])
        for host in hosts {
            table[host + list] = .body(pair.raw)
            table[host + bundle] = .body(pair.bundle)
        }
        if let made { serve(made, table) }
        return table
    }

    private func serve(_ made: MadeRepository, _ table: TrustTable) {
        for (name, body) in made.files { table[update + name] = .body(body) }
    }

    /// Without a network for the updates.
    private func unreachable(_ table: TrustTable) {
        for name in ["2.root.json"] { table[update + name] = .nothing }
    }

    private func checker(_ table: TrustTable, metadata: [UInt8]? = nil, trustRoot: [UInt8]? = nil)
        -> ProductionSealingKeyChecker {
        var sources = table.sources
        sources.shipped = SealedRootUpdate.Shipped(
            metadata: metadata ?? Array("{}".utf8), trustRoot: trustRoot ?? Self.authority.trustedRoot())
        return ProductionSealingKeyChecker(sources)
    }

    @discardableResult
    private func check(_ checker: ProductionSealingKeyChecker, _ answer: [UInt8]? = nil) async throws
        -> CheckedSealingKey {
        try await checker.check(answer ?? holder.answer(), now: unitNow, suites: [.x25519])
    }

    func testTheCheckFetchesTheKeySetAndThenEachHostsListAndBundle() async throws {
        let table = table()
        let checker = checker(table)
        let key = try await check(checker)
        XCTAssertEqual(key.epoch.epochId, holder.epochId)
        let fetched = table.fetched
        XCTAssertEqual(fetched.map(\.url).first, "https://www.googleapis.com/service_accounts/v1/metadata/jwk/"
            + "signer@confidentialspace-sign.iam.gserviceaccount.com")
        XCTAssertEqual(fetched.map(\.limit).first, 262_144)
        // The four files of the hosts are asked for at the same time.
        XCTAssertEqual(Set(fetched[1..<5].map { "\($0.url) \($0.limit)" }), [
            "https://trust.trustedrouter.com/gcp/custody-accepted.json 16384",
            "https://trust.trustedrouter.com/gcp/custody-accepted.json.bundle 65536",
            "https://trust.quill.lorehex.co/gcp/custody-accepted.json 16384",
            "https://trust.quill.lorehex.co/gcp/custody-accepted.json.bundle 65536"
        ])
        XCTAssertEqual(try checker.decide(key, clock: { unitNow }, then: { "made" }), "made")
    }

    func testAnAnswerOutOfItsFormIsRefusedBeforeAnythingIsFetched() async throws {
        let table = table()
        await refused(1, "invalid_envelope") { try await self.check(self.checker(table), Array("no".utf8)) }
        XCTAssertEqual(table.fetched.count, 0)
    }

    func testAKeySetThatCannotBeUsedRefusesAtStep2() async throws {
        for text in [nil, "no", "[]", "{}", #"{"keys":{}}"#, #"{"keys":[],"keys":[]}"#] {
            let table = table()
            table[GCPJwksURI] = text.map { .body(Array($0.utf8)) } ?? .nothing
            await refused(2, "attestation_keys_unavailable") { try await self.check(self.checker(table)) }
            XCTAssertEqual(table.fetched.count, 1)
        }
    }

    func testAHostThatFailsEitherFileSuppliesNoPairAndPairsAreNeverMixed() async throws {
        let newer = pairAt(100)
        for missing in [list, bundle] {
            let table = table()
            table[hosts[0] + list] = .body(newer.raw)
            table[hosts[0] + bundle] = .body(newer.bundle)
            table[hosts[0] + missing] = .nothing
            let key = try await check(checker(table))
            XCTAssertEqual(key.freshness.list.issuedAt, unitNow - 3600)
            table[hosts[1] + missing] = .notThere
            await refused(4, "custody_list_unavailable") { try await self.check(self.checker(table)) }
        }
        // One host's list never goes with the other host's bundle.
        let swapped = table()
        swapped[hosts[0] + list] = .body(newer.raw)
        swapped[hosts[1] + bundle] = .body(newer.bundle)
        await refused(4, "custody_signature_invalid") { try await self.check(self.checker(swapped)) }
        swapped[hosts[0] + bundle] = .nothing
        swapped[hosts[1] + list] = .nothing
        await refused(4, "custody_list_unavailable") { try await self.check(self.checker(swapped)) }
    }

    func testNothingIsDecidedBeforeAListWasChecked() async throws {
        let key = try await check(checker(table()))
        refused(4, "no_evidence") { try checker(table()).deciding(key) { _ in XCTFail("it ran") } }
    }

    func testTheProcessHasOneChecker() {
        XCTAssertTrue(SealedMachine.production.checker as? ProductionSealingKeyChecker === ProductionSealingKeyChecker.shared)
    }

    func testACancelledCheckEndsAsOneAndAsksForNothingMore() async throws {
        let made = MadeRepository(trustRoot: Self.authority.trustedRoot())
        for (url, count) in [(GCPJwksURI, 1), (hosts[1] + bundle, 5)] {
            let table = table(made)
            let checker = checker(table, metadata: made.root(1))
            table.before = { asked in
                guard asked == url else { return }
                // It ends as soon as the cancellation of the check reaches it.
                try? await Task.sleep(nanoseconds: 10_000_000_000)
                table[url] = .nothing // as a fetch ends that was cancelled
            }
            let task = Task { try await self.check(checker) }
            while !table.fetched.contains(where: { $0.url == url }) { await Task.yield() }
            task.cancel()
            do {
                _ = try await task.value
                XCTFail("not cancelled")
            } catch { XCTAssertTrue(error is CancellationError, "\(error)") }
            // An update of the root would begin on its own.
            try await Task.sleep(nanoseconds: 50_000_000)
            XCTAssertEqual(table.fetched.count, count)
        }
    }

    // MARK: - The root's updates

    func testTheRootIsUpdatedAtTheFirstCheckThenAfterTwelveHoursOrWhenTheClockWentBack() async throws {
        let made = MadeRepository(trustRoot: Self.authority.trustedRoot())
        let table = table(made)
        // What ships knows none of the authorities.
        let checker = checker(table, metadata: made.root(1), trustRoot: SealedTrustRootData.trustedRoot)
        func updates() -> Int { table.fetched.filter { $0.url == self.update + "timestamp.json" }.count }
        try await check(checker)
        XCTAssertEqual(updates(), 1)
        table.now += 43_199
        let key = try await check(checker)
        XCTAssertEqual(updates(), 1)
        table.now += 1
        try await check(checker)
        XCTAssertEqual(updates(), 2)
        refused(4, "sigstore_root_changed") { try checker.decide(key, clock: { unitNow }, then: { XCTFail("it ran") }) }
        table.now -= 1
        try await check(checker)
        XCTAssertEqual(updates(), 3)
        try await check(checker)
        XCTAssertEqual(updates(), 3)
    }

    func testAnUpdateThatFailsKeepsTheRootInUseAndIsTriedAgainAfterTenMinutes() async throws {
        let made = MadeRepository(trustRoot: Self.authority.trustedRoot { $0["tlogs"] = [$0["tlogs"]![0], $0["tlogs"]![0]] })
        let table = table()
        unreachable(table)
        let checker = checker(table, metadata: made.root(1))
        let signed = pairAt(0)
        let unsigned = pairAt(0) { edits in
            edits.certificate = { $0[CertificateParts.issuerText] = Array("https://unit.test".utf8) }
        }
        func serve(_ pair: CustodyPair) { table[hosts[0] + bundle] = .body(pair.bundle) }
        func updates() -> Int { table.fetched.filter { $0.url == self.update + "2.root.json" }.count }
        table[hosts[1] + bundle] = .nothing
        try await check(checker)
        XCTAssertEqual(updates(), 2) // the one update asked twice
        table.now += 599
        serve(unsigned)
        await refused(4, "custody_signature_invalid", ending: CustodyVerifier.shippedRootNote) {
            try await self.check(checker)
        }
        XCTAssertEqual(updates(), 2)
        table.now += 1
        self.serve(made, table)
        await refused(4, "custody_signature_invalid", ending: "someone else vouched for its signer") {
            try await self.check(checker)
        }
        XCTAssertEqual(updates(), 3)
        table.now += 43_200
        unreachable(table)
        await refused(4, "custody_signature_invalid", ending: CustodyVerifier.olderRootNote) {
            try await self.check(checker)
        }
        serve(signed)
        let key = try await check(checker)
        XCTAssertEqual(updates(), 5)
        // A failed update changes no root, so a key checked before it can be decided on.
        table.now += 600
        try await check(checker)
        XCTAssertEqual(updates(), 7)
        XCTAssertEqual(try checker.decide(key, clock: { unitNow }, then: { "made" }), "made")
    }

    func testAnUpdateIsCountedFromItsEndAndAlsoWhenNoRootCanBeRead() async throws {
        let made = MadeRepository(trustRoot: Self.authority.trustedRoot())
        let table = table()
        unreachable(table)
        table.before = { [update] in if $0.hasPrefix(update) { table.now += 50 } }
        let checker = checker(table, metadata: made.root(1), trustRoot: Array("no root".utf8))
        func attempt(_ count: Int, line: UInt = #line) async {
            await refused(4, "sigstore_root_unavailable") { try await self.check(checker) }
            XCTAssertEqual(table.fetched.filter { $0.url.hasPrefix(self.update) }.count, count, line: line)
        }
        await attempt(2)
        table.now += 599
        await attempt(2)
        table.now += 1
        await attempt(4)
    }

    func testChecksAtTheSameTimeShareOneUpdateWhichGoesOnWhenOneOfThemIsCancelled() async throws {
        let made = MadeRepository(trustRoot: Self.authority.trustedRoot())
        let table = table(made)
        let isOpen = Gate()
        table.before = { [update] in if $0 == update + "timestamp.json" { await isOpen.wait() } }
        let checker = checker(table, metadata: made.root(1), trustRoot: SealedTrustRootData.trustedRoot)
        let checks = (0..<3).map { _ in Task { try await self.check(checker) } }
        let cancelled = Task { try await self.check(checker) }
        while table.fetched.filter({ $0.url == hosts[1] + bundle }).count < 4 { await Task.yield() }
        while !table.fetched.contains(where: { $0.url == update + "timestamp.json" }) { await Task.yield() }
        // Until each of them waits for the update.
        try await Task.sleep(nanoseconds: 100_000_000)
        cancelled.cancel()
        // It ends though the update does not, which waits until the gate opens.
        let late = Task {
            try await Task.sleep(nanoseconds: 5_000_000_000)
            isOpen.open()
        }
        do {
            _ = try await cancelled.value
            XCTFail("not cancelled")
        } catch { XCTAssertTrue(error is CancellationError, "\(error)") }
        XCTAssertFalse(isOpen.hasOpened)
        late.cancel()
        isOpen.open()
        for check in checks {
            let key = try await check.value
            XCTAssertEqual(try checker.decide(key, clock: { unitNow }, then: { "made" }), "made")
        }
        XCTAssertEqual(table.fetched.filter { $0.url == update + "timestamp.json" }.count, 1)
    }

    func testTheHistoryHoldsAcrossAnUpdate() async throws {
        let made = MadeRepository(trustRoot: Self.authority.trustedRoot())
        let table = table(made)
        let checker = checker(table, metadata: made.root(1))
        let newer = pairAt(100)
        table[hosts[0] + list] = .body(newer.raw)
        table[hosts[0] + bundle] = .body(newer.bundle)
        try await check(checker)
        table[hosts[0] + list] = .nothing
        table.now += 43_200
        await refused(4, "custody_list_rollback") { try await self.check(checker) }
    }
}

/// Something that waits until a test lets it go on.
final class Gate: @unchecked Sendable {
    private let lock = NSLock()
    private var isOpen = false
    private var waiting: [CheckedContinuation<Void, Never>] = []

    func wait() async {
        await withCheckedContinuation { continuation in
            lock.lock()
            let passes = isOpen
            if !passes { waiting.append(continuation) }
            lock.unlock()
            if passes { continuation.resume() }
        }
    }

    var hasOpened: Bool {
        lock.lock()
        defer { lock.unlock() }
        return isOpen
    }

    func open() {
        lock.lock()
        isOpen = true
        let held = waiting
        waiting = []
        lock.unlock()
        held.forEach { $0.resume() }
    }
}
#endif
