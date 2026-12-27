#if canImport(CryptoKit)
import Foundation
import XCTest
@testable import TrustedRouter

// A stand-in gateway for the tests of encrypted batches. It opens a sealed
// create with its epoch's private half, as the enclave does, and signs receipts,
// refusals, validation details, answers and summaries with the epoch's key. A
// test gives it the answers to come, one at a time, to play an instance without
// the epoch, one that signs with another key, a lost answer, and so on.

/// A batch as the gateway has it.
struct GatewayJob: Sendable {
    let view: SealedBatchView
    let signer: SignerForTests
    let requests: [[UInt8]]
    var ended = false

    var batchId: String { view.batchId }
    var count: Int { view.count }
    var isPool: Bool { view.parsed.pool != nil }
}

func refusing(
    _ status: Int, _ code: String, param: String? = nil, headers: [String: String] = [:],
    more: [(String, MadeJSON)] = []
) -> StandInAnswer {
    var error: MadeJSON = [
        "message": .text(code), "type": "invalid_request_error", "param": param.map { .text($0) } ?? nil,
        "code": .text(code), "source": "router"
    ]
    for (name, value) in more { error[name] = value }
    let body: MadeJSON = ["error": error]
    return StandInAnswer(status, body.utf8, headers)
}

func replying(_ status: Int, _ document: MadeJSON, _ headers: [String: String] = [:]) -> StandInAnswer {
    StandInAnswer(status, document.utf8, headers.merging(["content-type": "application/json"]) { own, _ in own })
}

final class SealedGateway: @unchecked Sendable {
    typealias Answer = @Sendable (SeenRequest) async throws -> StandInAnswer

    private struct State {
        var epochs = [SealedHolder()]
        var jobs: [GatewayJob] = []
        var seen: [SeenRequest] = []
        var answers: [String: [Answer]] = [:]
    }

    private let lock = NSRecursiveLock()
    private var state = State()
    let run = "9-1"

    private func held<Value>(_ body: (inout State) throws -> Value) rethrows -> Value {
        lock.lock()
        defer { lock.unlock() }
        return try body(&state)
    }

    /// The epoch whose key is answered now. The gateway still opens for the earlier ones.
    var epoch: SealedHolder { held { $0.epochs.last! } }
    func renew(_ epoch: SealedHolder = SealedHolder()) { held { $0.epochs.append(epoch) } }

    var jobs: [GatewayJob] { held(\.jobs) }
    var seen: [SeenRequest] { held(\.seen) }
    /// What was asked, in order.
    var asked: [String] { seen.map { "\($0.method) \($0.path)" } }
    func forget() { held { $0.seen = [] } }

    /// The next answers to `GET /sealing-key`, to a create, and to a read.
    func nextKey(_ answers: Answer...) { held { $0.answers["key", default: []] += answers } }
    func nextCreate(_ answers: Answer...) { held { $0.answers["create", default: []] += answers } }
    func nextRead(_ answers: Answer...) { held { $0.answers["read", default: []] += answers } }
    func nextRead(_ document: MadeJSON) { nextRead { _ in replying(200, document) } }
    /// From now on it answers by itself.
    func dropAnswers() { held { $0.answers = [:] } }
    private func next(_ kind: String) -> Answer? {
        held { $0.answers[kind]?.isEmpty == false ? $0.answers[kind]?.removeFirst() : nil }
    }

    func end(_ job: GatewayJob, _ ended: Bool = true) {
        held { state in
            guard let place = state.jobs.firstIndex(where: { $0.batchId == job.batchId }) else { return }
            state.jobs[place].ended = ended
        }
    }

    // MARK: - What the enclave does

    static func owner(_ request: SeenRequest) -> String {
        let bearer = request.headers["authorization"] ?? ""
        return hexText(sha(Array(bearer.replacingOccurrences(of: "Bearer ", with: "").utf8)))
    }

    /// Opens a sealed create. The same bytes twice are one batch.
    func open(_ request: SeenRequest) throws -> GatewayJob {
        try open(body: request.body, owner: Self.owner(request))
    }

    func open(body raw: [UInt8], owner: String) throws -> GatewayJob {
        let body = try SealedCreateBody(parsing: raw)
        let seal = body.seal
        let named = try held(\.epochs).first { try SealedMessages.keyId(seal.suite, $0.publicHalf) == seal.keyId }
        let epoch = try XCTUnwrap(named, "no epoch has this key")
        let header = SealedHeader(
            suite: seal.suite, keyId: seal.keyId, endpoint: body.endpoint, model: body.model, count: Int(seal.count),
            owner: owner, sealId: seal.sealId, result: (seal.resultSuite, seal.resultPublic), pool: body.pool?.terms)
        let requests = try SealedVectors.open(create: raw, owner: owner, privateHalf: epoch.recipient)
            .map { try XCTUnwrap($0, "a request does not open") }
        let view = try SealedBatchView(
            header: try header.encoded(), enc: seal.enc, epoch: epoch.epochId, signingKey: epoch.signing.publicKey)
        return held { state in
            if let known = state.jobs.first(where: { $0.batchId == view.batchId }) { return known }
            let job = GatewayJob(view: view, signer: epoch.signing, requests: requests)
            state.jobs.append(job)
            return job
        }
    }

    func seal(_ job: GatewayJob, by signer: SignerForTests? = nil) throws -> MadeJSON {
        let receipt = try (signer ?? job.signer).sign(try SealedMessages.receipt(job.batchId, job.view.headerHash))
        return [
            "epoch": .text(job.view.binding.epoch), "header_hash": .text(job.view.headerHash),
            "receipt": .text(base64(receipt))
        ]
    }

    func batch(_ job: GatewayJob, _ more: [(String, MadeJSON)] = []) -> MadeJSON {
        var value: MadeJSON = [
            "id": .text(job.batchId), "object": "batch", "status": "in_progress", "sealed": true
        ]
        for (name, member) in more { value[name] = member }
        return value
    }

    func accept(_ request: SeenRequest, status: Int = 202) throws -> StandInAnswer {
        let job = try open(request)
        return replying(status, batch(job, [("status", "validating"), ("seal", try seal(job))]))
    }

    /// A 409 with a signed refusal.
    func refusal(
        _ request: SeenRequest, by signer: SignerForTests? = nil, reason: String = "seal_window_closed",
        _ edit: (inout MadeJSON) -> Void = { _ in }
    ) throws -> StandInAnswer {
        let job = try open(request)
        let message = try SealedMessages.refusal(job.batchId, job.view.headerHash, reason: reason)
        var refusal: MadeJSON = [
            "batch_id": .text(job.batchId), "epoch": .text(job.view.binding.epoch), "reason": .text(reason),
            "sig": .text(base64(try (signer ?? job.signer).sign(message)))
        ]
        edit(&refusal)
        return refusing(409, "sealing_key_expired", more: [("refusal", refusal)])
    }

    /// A 400 with a sealed and signed detail.
    func detail(
        _ request: SeenRequest, _ plaintext: String, by signer: SignerForTests? = nil,
        _ edit: (inout MadeJSON) -> Void = { _ in }
    ) throws -> StandInAnswer {
        let job = try open(request)
        var sender = try SealedSender(
            recipient: job.view.parsed.resultPublic,
            info: try SealedMessages.detailInfo(job.batchId, job.view.headerHash))
        let ciphertext = try sender.seal(Array(plaintext.utf8), aad: [])
        let message = try SealedMessages.detail(
            job.batchId, job.view.headerHash, enc: sender.enc, ciphertext: ciphertext)
        var detail: MadeJSON = [
            "enc": .text(base64(sender.enc)), "ciphertext": .text(base64(ciphertext)),
            "sig": .text(base64(try (signer ?? job.signer).sign(message)))
        ]
        edit(&detail)
        return refusing(400, "sealed_request_rejected", more: [("detail", detail)])
    }

    /// The text of answer `index`: the request's own body, handed back.
    func plaintext(_ job: GatewayJob, _ index: Int) throws -> String {
        let request = try XCTUnwrap(SealedJSON.read(job.requests[index])).value
        let id = String(decoding: try XCTUnwrap(request.spelling(of: "custom_id")), as: UTF8.self)
        let body = String(decoding: try XCTUnwrap(request.spelling(of: "body")), as: UTF8.self)
        return "{\"custom_id\":\(id),\"response\":{\"status_code\":200,\"body\":{\"echo\":\(body)}},\"error\":null}"
    }

    /// Answer `index`, sealed to the job's result key, and signed.
    func answer(
        _ job: GatewayJob, _ index: Int, by signer: SignerForTests? = nil, run: String? = nil,
        plaintext: String? = nil, to publicHalf: [UInt8]? = nil
    ) throws -> MadeJSON {
        let place = SealedMessages.Place(
            batchId: job.batchId, headerHash: job.view.headerHash, index: index, count: job.count,
            run: run ?? (job.isPool ? self.run : ""))
        var sender = try SealedSender(
            recipient: publicHalf ?? job.view.parsed.resultPublic, info: try SealedMessages.answerInfo(place))
        let ciphertext = try sender.seal(Array((try plaintext ?? self.plaintext(job, index)).utf8), aad: [])
        let message = try SealedMessages.answer(place, enc: sender.enc, ciphertext: ciphertext)
        return [
            "index": .number(Int64(index)), "run": .text(place.run), "enc": .text(base64(sender.enc)),
            "ciphertext": .text(base64(ciphertext)), "sig": .text(base64(try (signer ?? job.signer).sign(message)))
        ]
    }

    func answers(_ job: GatewayJob) throws -> [MadeJSON] {
        try (0..<job.count).map { try answer(job, $0) }
    }

    func summary(
        _ job: GatewayJob, by signer: SignerForTests? = nil, _ edit: (inout MadeJSON) -> Void = { _ in }
    ) throws -> MadeJSON {
        let count = MadeJSON.number(Int64(job.count))
        var value: MadeJSON = [
            "v": 1, "batch_id": .text(job.batchId), "header_hash": .text(job.view.headerHash),
            "epoch": .text(job.view.binding.epoch), "status": "completed", "count": count, "completed": count,
            "failed": 0, "created_at": .number(unitNow), "finalized_at": .number(unitNow + 600),
            "ended_at": .number(unitNow + 600),
            "usage": ["prompt_tokens": 10, "completion_tokens": 20, "cost_microdollars": 30, "is_byok": false]
        ]
        if job.isPool {
            value["kept"] = [["run": .text(run), "items": .text(job.count == 1 ? "0" : "0-\(job.count - 1)")]]
        }
        edit(&value)
        value["sig"] = .text(base64([UInt8](repeating: 0, count: 64)))
        value["sig"] = .text(base64(try (signer ?? job.signer).sign(
            try SealedMessages.summary(job.batchId, value.utf8))))
        return value
    }

    func finished(_ job: GatewayJob, summary: MadeJSON? = nil, answers: [MadeJSON]? = nil) throws -> MadeJSON {
        batch(job, [
            ("status", "completed"), ("final", try summary ?? self.summary(job)),
            ("results", .list(try answers ?? self.answers(job)))
        ])
    }

    func running(_ job: GatewayJob) throws -> MadeJSON {
        batch(job, [
            ("request_counts", ["total": .number(Int64(job.count)), "completed": 0, "failed": 0]),
            ("seal", try seal(job))
        ])
    }

    // MARK: - The routes

    /// The job that a read names by its id, header and encapsulation, with its owner's key.
    private func job(for request: SeenRequest) -> GatewayJob? {
        let id = request.path.split(separator: "/").last.map(String.init)
        return jobs.first { job in
            job.batchId == id && request.headers["tr-sealed-header"] == base64(job.view.header)
                && request.headers["tr-sealed-enc"] == base64(job.view.enc)
                && Self.owner(request) == job.view.parsed.owner
        }
    }

    func route(_ request: SeenRequest) async throws -> StandInAnswer {
        // A client that asks without end is told no, so that its test ends.
        guard held({ $0.seen.append(request); return $0.seen.count <= 1000 }) else { return refusing(418, "unit") }
        switch (request.method, request.path) {
        case ("GET", "/sealing-key"):
            if let next = next("key") { return try await next(request) }
            return StandInAnswer(200, epoch.answer())
        case ("POST", "/api/beta/batches"):
            if let next = next("create") { return try await next(request) }
            return try accept(request)
        case ("GET", let path) where path.hasPrefix("/api/beta/batches/"):
            if let next = next("read") { return try await next(request) }
            guard let job = job(for: request) else { return refusing(404, "not_found") }
            return replying(200, try job.ended ? finished(job) : running(job))
        default:
            return refusing(404, "unknown_route")
        }
    }
}

/// A time of its own for one test: a pause moves it at once, and is noted.
final class SealedTime: @unchecked Sendable {
    private let lock = NSLock()
    private var passed: TimeInterval = 0
    private var made: [TimeInterval] = []
    private var seconds = unitNow
    private var lateBy: TimeInterval = 0

    private func held<Value>(_ body: () -> Value) -> Value {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    var now: TimeInterval { held { passed } }
    var pauses: [TimeInterval] { held { made } }
    /// Unix seconds.
    var unix: Int64 {
        get { held { seconds } }
        set { held { seconds = newValue } }
    }
    /// How much later than asked every pause ends.
    var late: TimeInterval {
        get { held { lateBy } }
        set { held { lateBy = newValue } }
    }
    func pass(_ seconds: TimeInterval) { held { passed += seconds } }
    func pause(_ seconds: TimeInterval) {
        held {
            made.append(seconds)
            passed += seconds + lateBy
        }
    }
}

let unitCaller = ["unit", "caller"].joined(separator: "-")
let unitOrders = [
    #"{"custom_id":"first","body":{"messages":[{"role":"user","content":"Hello."}]}}"#,
    "{\"custom_id\":\"second\",\"body\":{\"messages\":[{\"role\":\"user\",\"content\":\"Bonjour, caf\u{e9}.\"}]}}",
    #"{"custom_id":"third","body":{"messages":[],"temperature":0.5}}"#
].map { Array($0.utf8) }

/// The same orders as a caller gives them.
let unitRequests = [
    BatchRequest(customId: "first", body: ["messages": [["role": "user", "content": "Hello."]]]),
    BatchRequest(customId: "second", body: ["messages": [["role": "user", "content": "Bonjour, caf\u{e9}."]]]),
    BatchRequest(customId: "third", body: ["messages": [Any](), "temperature": 0.5])
]

/// No answer comes.
let lost: SealedGateway.Answer = { _ in throw URLError(.networkConnectionLost) }
/// What a gateway answers that does not know the `seal` block.
let unknownSeal: SealedGateway.Answer = { _ in refusing(400, "bad_request", param: "seal") }

/// The production checks on evidence that the test makes: the list and the key set
/// of the epoch that the gateway answers with, and one authority for all tests.
final class StandInChecker: SealingKeyChecker, @unchecked Sendable {
    static let authority = SealedAuthority()
    private let gateway: SealedGateway
    let custody: CustodyVerifier
    /// The pairs of the trust hosts, if they are not the epoch's own.
    var pairs: @Sendable (SealedHolder) -> [CustodyPair?] = { [authority.pair($0.list()), nil] }

    init(_ gateway: SealedGateway) {
        self.gateway = gateway
        custody = CustodyVerifier(try! Self.authority.parsedRoot(), isShipped: false)
    }

    func check(_ answer: [UInt8], now: Int64, suites: [SealedSuite]) async throws -> CheckedSealingKey {
        try custody.check(
            answer, keySet: SealedJSON.read(gateway.epoch.keySet())!.value, now: now, suites: suites,
            pairs: pairs(gateway.epoch))
    }

    func deciding<Made>(_ key: CheckedSealingKey, _ held: (RememberCustodyList) throws -> Made) throws -> Made {
        try custody.deciding(key, held)
    }
}

/// A gateway, a client of it, a folder for its files, and a time of its own.
final class SealedWorld: @unchecked Sendable {
    let gateway = SealedGateway()
    let folder: SealedFolder
    let time = SealedTime()
    let host: String
    /// What a pause does before it ends.
    var onPause: @Sendable (TimeInterval) async throws -> Void = { _ in }
    /// The checks of the sealing key, on the gateway's own evidence.
    var checker: any SealingKeyChecker
    /// What happens when a create asks for an HPKE context, and with it for an encapsulation.
    var onSender: @Sendable () -> Void = {}

    init(_ test: XCTestCase) throws {
        folder = try SealedFolder(test)
        let gateway = self.gateway
        host = StandInHosts.host { try await gateway.route($0) }
        checker = StandInChecker(gateway)
    }

    func client(apiKey: String? = unitCaller, headers: [String: String] = [:], session: URLSession? = nil) throws
        -> TrustedRouter {
        try TrustedRouter(options: TrustedRouterOptions(
            apiKey: apiKey, baseUrl: "https://\(host)/v1", urlSession: session ?? StandInHosts.session(),
            headers: headers, telemetry: false))
    }

    func machine(_ calls: SealedFileCalls = SealedFileCalls()) -> SealedMachine {
        let time = self.time
        var machine = SealedMachine(
            clock: { time.unix }, elapsed: { time.now },
            sleep: { [self] seconds in
                try Task.checkCancellation()
                time.pause(seconds)
                try await onPause(seconds)
            }, files: SealedFiles(calls: calls), checker: checker)
        let sender = machine.draws.sender
        machine.draws.sender = { [self] recipient, info in
            onSender()
            return try sender(recipient, info)
        }
        return machine
    }

    func batches(_ client: TrustedRouter? = nil, files calls: SealedFileCalls = SealedFileCalls()) throws -> Batches {
        Batches(try client ?? self.client(), leavingProductionTrustForTests: machine(calls))
    }

    /// A create of the unit orders, but for what a test changes.
    @discardableResult
    func create(
        _ name: String = "orders.sealed.json", requests: [BatchRequest] = unitRequests,
        endpoint: String = "/v1/chat/completions", model: String = "unit/model", pool: BatchPool? = nil,
        keepCustomIds: Bool = true, replaces: String? = nil, resultKey: (any ExternalResultKey)? = nil,
        timeout: TimeInterval = 300, by client: TrustedRouter? = nil, files calls: SealedFileCalls = SealedFileCalls()
    ) async throws -> SealedBatchJob {
        try await batches(client, files: calls).create(
            endpoint: endpoint, model: model, requests: requests, jobFile: folder.file(name), pool: pool,
            keepCustomIds: keepCustomIds, replaces: replaces.map(folder.file), resultKey: resultKey, timeout: timeout)
    }

    /// The stored bytes again, as another process sends them.
    @discardableResult
    func resend(
        _ name: String = "orders.sealed.json", resultKey: (any ExternalResultKey)? = nil, timeout: TimeInterval = 300,
        by client: TrustedRouter? = nil, files calls: SealedFileCalls = SealedFileCalls()
    ) async throws -> SealedBatchJob {
        try await batches(client, files: calls).create(
            jobFile: folder.file(name), resultKey: resultKey, timeout: timeout)
    }

    func stored(_ name: String = "orders.sealed.json") throws -> SealedJobRecord {
        try SealedFiles().readJobFile(try folder.place(name))
    }

    /// The files of a job as a create leaves them: accepted with its receipt,
    /// or sealed with its body beside it when its outcome is not known.
    func files(
        _ name: String = "orders.sealed.json", known: Bool = true, pool: SealedPoolAsSent? = nil,
        resultKey: (any ExternalResultKey)? = nil, replaces: SealedJobRecord.Replaces? = nil,
        requests: [[UInt8]] = unitOrders
    ) throws -> GatewayJob {
        let epoch = gateway.epoch
        let seed = try SealedCrypto.random(32)
        let resultPublic = try resultKey.map { Array($0.publicKey) } ?? SealedRecipient.publicHalf(.x25519, seed: seed)
        let owner = hexText(sha(Array(unitCaller.utf8)))
        let header = SealedHeader(
            suite: .x25519, keyId: try SealedMessages.keyId(.x25519, epoch.publicHalf),
            endpoint: "/v1/chat/completions", model: "unit/model", count: requests.count, owner: owner,
            sealId: try SealedCrypto.random(16), result: (.x25519, resultPublic), pool: pool?.terms)
        let frame = try SealedCreateFrame(header, pool: pool)
        var sender = try SealedSender(recipient: epoch.publicHalf, info: frame.info)
        let sealed = try frame.body(enc: sender.enc) { try sender.seal(requests[$0], aad: SealedMessages.item($0)) }
        let job = try gateway.open(body: sealed.body, owner: owner)
        let times = try SealingDocument(parsing: epoch.document()).epochs[0]
        let place = try folder.place(name)
        let record = SealedJobRecord(
            batchId: sealed.batchId, endpoint: header.endpoint, model: header.model, count: header.count,
            header: frame.info, enc: sender.enc, resultSuite: .x25519, resultPublic: resultPublic,
            holder: resultKey.map { .external(SealedText($0.name)) } ?? .seed(seed),
            epoch: SealedJobRecord.Epoch(
                id: epoch.epochId, resultSigningKey: epoch.signing.publicKey, sealNotAfter: times.sealNotAfter,
                openNotAfter: times.openNotAfter),
            evidence: SealedKeyEvidence(
                document: epoch.document(), att: SealedText("unit"), custodyList: epoch.list(),
                custodyBundle: Array("{}".utf8)),
            state: known ? .accepted : .sealed, body: known ? nil : SealedText(SealedPlace.bodyName(name)),
            receipt: known ? try gateway.seal(job)["receipt"]?.string : nil, refusal: nil, replaces: replaces,
            customIds: nil)
        if !known { try folder.write(SealedPlace.bodyName(name), sealed.body) }
        try SealedFiles().writeNewJobFile(place, try record.checkedBytes())
        return job
    }

    /// A job as its caller has it, and the same batch as the gateway has it.
    func given(
        known: Bool = true, ended: Bool = false, pool: SealedPoolAsSent? = nil,
        resultKey: (any ExternalResultKey)? = nil, files calls: SealedFileCalls = SealedFileCalls()
    ) async throws -> (job: SealedBatchJob, batch: GatewayJob) {
        let batch = try files(known: known, pool: pool, resultKey: resultKey)
        if ended { gateway.end(batch) }
        return (try await batches(files: calls).open(folder.file("orders.sealed.json"), resultKey: resultKey), batch)
    }
}
#endif
