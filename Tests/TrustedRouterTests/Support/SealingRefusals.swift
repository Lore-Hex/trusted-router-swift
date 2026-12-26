import XCTest
@testable import TrustedRouter

/// Holds that `error` is a refusal of one step of the sealing key's check, by
/// its step, its reason and the way every such refusal is written.
@discardableResult
func isRefusal(
    _ error: Error?, _ step: Int, _ reason: String, _ name: String = "", ending: String? = nil,
    file: StaticString = #filePath, line: UInt = #line
) -> Bool {
    guard let refusal = error as? SealingKeyError else {
        XCTFail("\(name): no refusal of the sealing key, but \(String(describing: error))", file: file, line: line)
        return false
    }
    XCTAssertEqual(refusal.step, step, "\(name): \(refusal.message)", file: file, line: line)
    XCTAssertEqual(refusal.reason, reason, "\(name): \(refusal.message)", file: file, line: line)
    XCTAssertTrue(
        refusal.message.hasPrefix("sealing key check \(step) refused (\(reason)): "), refusal.message,
        file: file, line: line)
    if let ending {
        XCTAssertTrue(refusal.message.hasSuffix(ending), "\(name): \(refusal.message)", file: file, line: line)
    }
    return refusal.step == step && refusal.reason == reason
}

/// Runs what one step of the check has to refuse.
func refused<T>(
    _ step: Int, _ reason: String, _ name: String = "", ending: String? = nil, file: StaticString = #filePath,
    line: UInt = #line, _ run: () throws -> T
) {
    do {
        _ = try run()
        XCTFail("not refused: \(name) (\(reason))", file: file, line: line)
    } catch {
        isRefusal(error, step, reason, name, ending: ending, file: file, line: line)
    }
}

func refused<T>(
    _ step: Int, _ reason: String, _ name: String = "", ending: String? = nil, file: StaticString = #filePath,
    line: UInt = #line, _ run: () async throws -> T
) async {
    do {
        _ = try await run()
        XCTFail("not refused: \(name) (\(reason))", file: file, line: line)
    } catch {
        isRefusal(error, step, reason, name, ending: ending, file: file, line: line)
    }
}

#if canImport(CryptoKit)
/// The checks of production on a shared case's own evidence (sealing-document.json), with the vectors' authority.
struct VectorChecker: SealingKeyChecker {
    static let file = SealedVectors.file("sealing-document.json")
    static let now = Int64(file["now"].number)

    let answer: [UInt8]
    let pair: CustodyPair
    let keySet: SealedValue
    let custody: CustodyVerifier

    /// A case holds what is not as in the valid one.
    init(_ entry: Vector = file["valid"]) throws {
        let given = { (name: String) in (entry.has(name) ? entry : Self.file["valid"])[name].utf8 }
        answer = given("answer_json")
        pair = CustodyPair(raw: given("custody_list_json"), bundle: given("custody_bundle_json"))
        keySet = try XCTUnwrap(SealedJSON.read(Self.file["jwks_json"].utf8)).value
        custody = CustodyVerifier(try SealedTrustRoot(parsing: Self.file["trusted_root_json"].utf8), isShipped: false)
    }

    func check(_ answer: [UInt8], now: Int64, suites: [SealedSuite]) async throws -> CheckedSealingKey {
        try custody.check(answer, keySet: keySet, now: now, suites: suites, pairs: [pair, nil])
    }

    func deciding<Made>(_ key: CheckedSealingKey, _ held: (RememberCustodyList) throws -> Made) throws -> Made {
        try custody.deciding(key, held)
    }

    /// This library's word for the refusal that a case expects. The file has Python's.
    static func reason(_ expect: Vector) -> String {
        let rule = expect["rule"].text
        let own = ["answer_members": "invalid_envelope", "bundle_form": "invalid_custody_bundle",
                   "list_form": "invalid_custody_list", "seal_window_margin": "seal_window"]
        return own[rule] ?? (rule.hasPrefix("bundle_") ? "custody_signature_invalid" : expect["reason"].text)
    }
}
#endif
