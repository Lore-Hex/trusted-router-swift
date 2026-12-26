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

    func testNothingInTheBatchClientPrintsOrEndsTheProcess() throws {
        for word in ["print(", "dump(", "NSLog", "os_log", "Logger", "fputs", "FileHandle"] {
            XCTAssertEqual(try lines(with: word, in: "Batches"), [], word)
        }
        for word in ["fatalError", "precondition", "assert", "try!", "as!", "unowned", "unsafelyUnwrapped", "exit("] {
            XCTAssertEqual(try lines(with: word, in: "Batches"), [], word)
        }
    }
}
