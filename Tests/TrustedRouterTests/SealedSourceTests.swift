import Foundation
import XCTest

/// What only a look at the library's own text can show: that a way which stands
/// open for tests is used by nothing in the library. That a program cannot reach
/// it either is for scripts/check-unreachable.py.
final class SealedSourceTests: XCTestCase {
    private static let sources = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Sources/TrustedRouter")

    /// Every line of code with `word` in it, after the name of its file. Comments are left out.
    private func lines(with word: String, in folder: String = "") throws -> [String] {
        let root = folder.isEmpty ? Self.sources : Self.sources.appendingPathComponent(folder)
        let files = try XCTUnwrap(FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil))
            .compactMap { $0 as? URL }.filter { $0.pathExtension == "swift" }
            .sorted { $0.path < $1.path }
        XCTAssertGreaterThan(files.count, 20)
        return try files.flatMap { file in
            try String(contentsOf: file, encoding: .utf8).split(separator: "\n")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { $0.contains(word) && !$0.hasPrefix("//") }
                .map { "\(file.lastPathComponent): \($0)" }
        }
    }

    /// Two batches that share their randomness would share a key. The one line
    /// that gives the encapsulation its seed takes it from the system.
    func testTheLibraryNeverSealsWithGivenRandomness() throws {
        XCTAssertEqual(try lines(with: "ForTests"), [
            "BatchRequest.swift: init(customId: String, itemForTests item: [UInt8]) {",
            "Batches.swift: init(_ client: TrustedRouter, leavingProductionTrustForTests machine: SealedMachine) {",
            "SealedHPKE.swift: try self.init(recipient: recipient, info: info, "
                + "ephemeralSeedForTests: try SealedCrypto.random(32))",
            "SealedHPKE.swift: init(recipient: [UInt8], info: [UInt8], ephemeralSeedForTests seed: [UInt8]) throws {",
            "SealedHPKE.swift: var nextNumberForTests: UInt64 {",
        ])
        XCTAssertEqual(try lines(with: "draws"), [
            "SealedCall.swift: var draws = SealedDraws()",
            "SealedCreating.swift: let sealId = try machine.draws.sealId()",
            "SealedCreating.swift: let seed = try machine.draws.resultSeed()",
            "SealedCreating.swift: return try machine.draws.sender(key.publicKey, info)",
        ])
        XCTAssertEqual(try lines(with: "SealedDraws"), [
            "SealedCall.swift: var draws = SealedDraws()",
            "SealedCall.swift: struct SealedDraws: Sendable {",
        ])
    }

    /// Where the platform has no CryptoKit, a call about an encrypted batch ends
    /// before it reads or sends anything. The three functions are all that begin one.
    func testEveryCallAsksForThePlatformsCryptographyFirst() throws {
        let text = try String(contentsOf: Self.sources.appendingPathComponent("Batches/Batches.swift"), encoding: .utf8)
        let begun = text.components(separatedBy: ") async throws -> SealedBatchJob {\n").dropFirst()
        XCTAssertEqual(begun.count, 3)
        for body in begun { XCTAssertTrue(body.hasPrefix("        try SealedCrypto.requirePlatform()\n"), body) }
    }

    /// No test can see whether data left the drive's own memory.
    func testAFileIsPutOnTheDiskItself() throws {
        XCTAssertEqual(try lines(with: "FULLFSYNC"), ["SealedFiles.swift: if fcntl(file, F_FULLFSYNC) == 0 { return 0 }"])
    }

    /// CryptoKit refuses a point of small order by itself, so no test of an
    /// exchange shows that its result is looked at here too.
    func testTheOneExchangeLooksAtWhatItGives() throws {
        XCTAssertEqual(try lines(with: "sharedSecretFromKeyAgreement").count, 1)
        XCTAssertEqual(try lines(with: "nonzero"), [
            "SealedCrypto.swift: return try nonzero(shared)",
            "SealedCrypto.swift: static func nonzero(_ shared: [UInt8]) throws -> [UInt8] {"
        ])
    }

    /// There is one machine, with the one checker of production, and every client gets it.
    func testTheLibraryKnowsNoOtherTrustThanProductions() throws {
        XCTAssertEqual(try lines(with: "SealedMachine("), ["SealedCall.swift: static let production = SealedMachine("])
        XCTAssertEqual(try lines(with: "ProductionSealingKeyChecker"), [
            "SealedCall.swift: clock: now, elapsed: passed, sleep: pause, checker: ProductionSealingKeyChecker.shared)",
            "SealedTrust.swift: final class ProductionSealingKeyChecker: SealingKeyChecker, @unchecked Sendable {",
            "SealedTrust.swift: static let shared = ProductionSealingKeyChecker()",
        ])
        XCTAssertEqual(try lines(with: "machine = "), [
            "Batches.swift: machine = .production", "Batches.swift: self.machine = machine",
        ])
        for word in ["ProcessInfo", "getenv", "environ", "UserDefaults", "CommandLine", "infoDictionary"] {
            XCTAssertEqual(try lines(with: word, in: "Batches"), [], word)
        }
    }

    // MARK: - What a type shows of what it holds

    /// The types whose printing, debugging and mirroring show what they hold, by the reason why nothing in it is
    /// content: a request, an opened answer, a key that is not public, or a text of which nothing is known.
    private static let shown: [String: [String]] = [
        "words, numbers and places in a text": [
            "BatchRequest.Refusal", "ReplacedBatch.Evidence", "SealedBatchState", "SealedBatchSummary.Status",
            "SealedCreateOutcome", "SealedCryptoFailure", "SealedCurveKey.Curve", "SealedExchange.Reads", "SealedHash",
            "SealedProofFailure", "SealedReadOutcome", "SealedSpan", "SealedStep", "SealedSuite", "SealedUpdateFailure"
        ],
        "functions, and the names and rules of fields": [
            "SealedDraws", "SealedField", "SealedFileCalls", "SealedFiles", "SealedMachine", "SealedSchema",
            "TrustFetcher", "TrustSources"
        ],
        "names of files, and what the system says of them": ["SealedFileInfo", "SealedFiles.NewFile", "SealedPlace"],
        "evidence that is published: tokens, lists, certificates, logs and roots": [
            "AuthenticatedSealingDocument", "CheckedSealingKey", "ChosenCustodyList", "CustodyBundle", "CustodyList",
            "CustodyPair", "CustodyVerifier", "CustodyVerifier.Root", "ProductionSealingKeyChecker", "SealedCertificate",
            "SealedCertificate.Extension", "SealedCurveKey", "SealedDER", "SealedDER.Element", "SealedDigits",
            "SealedKeyEvidence", "SealedLogEntry", "SealedMetadata", "SealedMetadata.Role", "SealedParts",
            "SealedRootMetadata", "SealedRootUpdate", "SealedRootUpdate.Shipped", "SealedTrustRoot",
            "SealedTrustRoot.Authority", "SealedTrustRoot.Log", "SealedTrustRoot.Period", "SealingDocument",
            "SealingEpoch", "SealingEpochKey", "SealingFreshness", "SealingKeyEnvelope", "SealingTokenClaims",
            "SealingTokenTimes", "TrustAnswer"
        ],
        "what goes to the gateway in the clear or sealed, and what comes from it sealed or signed": [
            "BatchPool", "CreateAnswer", "CreateAnswer.Declined", "SealBlock", "SealedBatchView", "SealedBinding",
            "SealedCreateBody", "SealedCreateFrame", "SealedHeader", "SealedHistory", "SealedJobRecord.Epoch",
            "SealedJobRecord.Replaces", "SealedMessages.Place", "SealedPoolAsSent", "SealedPoolTerms", "SealedProof",
            "SealedReply", "SealedReply.SignedDetail", "SealedReturnedAnswer"
        ],
        "a value that hides what it holds, or a function": [
            "SealedBatchResults", "SealedBatchResults.AsyncIterator", "SealedBatchResults.AsyncIterator.Stage",
            "SealedReceived"
        ],
        "what a call tells its caller: ids, counts, the gateway's words, and texts of the library": [
            "ReplacedBatch", "SealedBatchError", "SealedBatchReadError", "SealedBatchStatus", "SealedBatchSummary",
            "SealedBatchUsage", "SealedBatchesNotTakenError", "SealedCheckError", "SealedCreateError",
            "SealedCreateRefusedError", "SealedCreateUncertainError", "SealedCryptoUnavailableError", "SealedFormatError",
            "SealedJobFileError", "SealingKeyError"
        ],
        "its message can quote a request, on purpose, and its comment says so": ["SealedRequestRejectedError"]
    ]

    /// A type as a source file declares it.
    private struct Declared {
        /// With the names of the types around it.
        let name: String
        /// What stands between its name and its body.
        let heritage: String
        /// An enum without a case has no value that could hold anything.
        var hasValues = true

        var hides: Bool {
            heritage.contains("ContentNotShown")
                || ["CustomStringConvertible", "CustomDebugStringConvertible", "CustomReflectable"]
                    .allSatisfy(heritage.contains)
        }
    }

    /// Every type that a source file declares, wherever it stands. What is around it is known by the indentation.
    private func declaredTypes(_ file: URL) throws -> [Declared] {
        let lines = try String(contentsOf: file, encoding: .utf8).components(separatedBy: "\n")
        let word = try NSRegularExpression(
            pattern: "(?:^|[^A-Za-z0-9_.])(struct|class|enum|actor|extension)\\s+([A-Za-z_][A-Za-z0-9_.]*)")
        var around: [(depth: Int, name: String)] = []
        var found: [Declared] = []
        for (place, line) in lines.enumerated() {
            let code = line.components(separatedBy: "//")[0]
            guard let match = word.firstMatch(in: code, range: NSRange(code.startIndex..., in: code)),
                  let kind = Range(match.range(at: 1), in: code).map({ code[$0] }),
                  let named = Range(match.range(at: 2), in: code) else { continue }
            let depth = line.prefix { $0 == " " }.count
            around.removeAll { $0.depth >= depth }
            let name = (around.map(\.name) + [String(code[named])]).joined(separator: ".")
            around.append((depth, String(code[named])))
            guard kind != "extension" else { continue }
            let rest = ([String(code[named.upperBound...])] + lines[(place + 1)...]).joined(separator: "\n")
            var type = Declared(name: name, heritage: String(rest.prefix { $0 != "{" }))
            if kind == "enum" {
                let margin = String(repeating: " ", count: depth)
                let body = rest.components(separatedBy: "\n").prefix { !$0.hasPrefix(margin + "}") }
                type.hasValues = body.contains { $0.contains("{ case ") }
                    || body.contains { $0.hasPrefix(margin + "    case ") || $0.hasPrefix(margin + "    indirect case ") }
            }
            found.append(type)
        }
        return found
    }

    /// A value on its way through the library must not show a request, an answer or a key to whoever prints, dumps or
    /// inspects it. So every type of the batches hides what it holds, or stands in the list above with the reason why
    /// it need not. A new type fails here until somebody has looked at it.
    func testEveryTypeHidesWhatItHoldsOrHasNothingToHide() throws {
        let folder = Self.sources.appendingPathComponent("Batches")
        let files = try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)
        let types = try files.filter { $0.pathExtension == "swift" }.flatMap(declaredTypes)
        XCTAssertGreaterThan(types.count, 150)
        XCTAssertEqual(Set(types.map(\.name)).count, types.count, "two types of one name")
        let show = types.filter { $0.hasValues && !$0.hides }.map(\.name).sorted()
        XCTAssertEqual(show, Self.shown.values.flatMap { $0 }.sorted())
        // The types that this test is for, by name, so that it cannot pass by finding too little.
        let hidden = Set(types.filter(\.hides).map(\.name))
        for name in ["BatchJSON", "BatchJSON.Open", "BatchRequest", "BatchRequest.Item", "FirstOutcome", "SealedAnswers.Detail",
                     "SealedBatchResult", "SealedCall", "SealedExchange", "SealedHTTPAnswer", "SealedJobRecord",
                     "SealedJobRecord.Holder", "SealedPublicForm", "SealedPublicForm.Begun", "SealedSender", "SealedValue"] {
            XCTAssertTrue(hidden.contains(name), name)
        }
    }

    func testNothingInTheBatchClientPrintsOrEndsTheProcess() throws {
        for word in ["print(", "dump(", "NSLog", "os_log", "Logger", "fputs", "FileHandle"] {
            XCTAssertEqual(try lines(with: word, in: "Batches"), [], word)
        }
        for word in ["fatalError", "precondition", "assert", "try!", "as!", "unowned", "unsafelyUnwrapped", "exit("] {
            XCTAssertEqual(try lines(with: word, in: "Batches"), [], word)
        }
    }
}
