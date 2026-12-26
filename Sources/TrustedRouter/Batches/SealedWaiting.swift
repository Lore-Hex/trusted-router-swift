import Foundation

// Waiting for something that need not listen to a cancellation.

/// Two outcomes race: the first one counts, and the other is dropped. It can be
/// the shared secret that a key of the caller's gives.
final class FirstOutcome<Value: Sendable>: ContentNotShown, @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Value, Error>?
    private var outcome: Result<Value, Error>?
    private var work: Task<Void, Never>?

    func wait(_ continuation: CheckedContinuation<Value, Error>) {
        lock.lock()
        let known = outcome
        if known == nil { self.continuation = continuation }
        lock.unlock()
        if let known { continuation.resume(with: known) }
    }

    func settle(_ outcome: Result<Value, Error>) {
        lock.lock()
        guard self.outcome == nil else { return lock.unlock() }
        self.outcome = outcome
        let waiting = continuation
        continuation = nil
        lock.unlock()
        waiting?.resume(with: outcome)
    }

    func watch(_ work: Task<Void, Never>) {
        lock.lock()
        self.work = work
        let isOver = outcome != nil
        lock.unlock()
        if isOver { work.cancel() }
    }

    func cancel() {
        settle(.failure(CancellationError()))
        lock.lock()
        let running = work
        lock.unlock()
        running?.cancel()
    }
}

/// The outcome of `work`, or CancellationError as soon as the task that waits
/// is cancelled. The work is told to stop then too, and what it gives is dropped.
func unlessCancelled<Value: Sendable>(_ work: @escaping @Sendable () async throws -> Value) async throws -> Value {
    try Task.checkCancellation()
    let first = FirstOutcome<Value>()
    return try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { continuation in
            first.wait(continuation)
            first.watch(Task {
                do {
                    first.settle(.success(try await work()))
                } catch {
                    first.settle(.failure(error))
                }
            })
        }
    } onCancel: {
        first.cancel()
    }
}

/// The outcome of `work`, or nil once so many seconds have passed. The work is
/// told to stop then, and has to end soon after.
func within<Value: Sendable>(
    _ seconds: TimeInterval, _ work: @escaping @Sendable () async throws -> Value
) async throws -> Value? {
    try await withThrowingTaskGroup(of: Value?.self) { group in
        defer { group.cancelAll() }
        group.addTask { try await work() }
        group.addTask {
            try await SealedMachine.pause(seconds)
            return nil
        }
        return try await group.next() ?? nil
    }
}
