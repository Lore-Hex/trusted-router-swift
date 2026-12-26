#if canImport(CryptoKit)
import XCTest
@testable import TrustedRouter

// What the tests of encrypted batches hold of the calls that they make.
extension XCTestCase {
    func all(_ results: SealedBatchResults) async throws -> [SealedBatchResult] {
        var taken: [SealedBatchResult] = []
        for try await result in results { taken.append(result) }
        return taken
    }

    func assertCancelled<T>(line: UInt = #line, file: StaticString = #filePath, _ run: () async throws -> T) async {
        do {
            _ = try await run()
            XCTFail("not cancelled", file: file, line: line)
        } catch {
            XCTAssertTrue(error is CancellationError, "\(error)", file: file, line: line)
        }
    }

    /// Runs a call in a task of its own, which it is given to cancel.
    func cancelling<T: Sendable>(
        line: UInt = #line, file: StaticString = #filePath, _ run: @escaping @Sendable () async throws -> T,
        when: (@escaping @Sendable () -> Void) -> Void
    ) async {
        let begun = Seen<Task<T, Error>>()
        let gate = DispatchSemaphore(value: 0)
        when {
            gate.wait()
            gate.signal()
            begun.all.first?.cancel()
        }
        let task = Task(operation: run)
        begun.add(task)
        gate.signal()
        await assertCancelled(line: line, file: file) { try await task.value }
    }

    /// Runs what has to end with an error of a create, of exactly this kind, and gives the error.
    @discardableResult
    func createError<T>(
        _ reason: String, _ outcome: SealedCreateOutcome, _ text: String = "", status: Int? = nil,
        as kind: SealedCreateError.Type = SealedCreateError.self, line: UInt = #line, file: StaticString = #filePath,
        _ run: () async throws -> T
    ) async -> SealedCreateError? {
        let given = await refused(reason, line: line, file: file, run)
        guard let error = given as? SealedCreateError else {
            XCTFail("no error of a create: \(String(describing: given))", file: file, line: line)
            return nil
        }
        XCTAssertTrue(type(of: error) == kind, "\(type(of: error))", file: file, line: line)
        XCTAssertEqual(error.outcome, outcome, file: file, line: line)
        XCTAssertEqual(error.statusCode, status, "\(error)", file: file, line: line)
        XCTAssertTrue(text.isEmpty || error.message.contains(text), "\(error)", file: file, line: line)
        return error
    }

    /// Runs what has to end without a known outcome.
    @discardableResult
    func uncertain<T>(
        _ reason: String, _ text: String = "", status: Int? = nil, line: UInt = #line,
        file: StaticString = #filePath, _ run: () async throws -> T
    ) async -> SealedCreateError? {
        let error = await createError(
            reason, .uncertain, text, status: status, as: SealedCreateUncertainError.self, line: line, file: file, run)
        XCTAssertTrue(error?.message.contains("he batch may exist") == true, "\(String(describing: error))",
                      file: file, line: line)
        return error
    }
}
#endif
