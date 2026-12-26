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
