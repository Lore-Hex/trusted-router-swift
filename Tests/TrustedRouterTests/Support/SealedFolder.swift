import Foundation
import XCTest
@testable import TrustedRouter

/// A folder of one test, which is removed with what is in it.
final class SealedFolder {
    let path: String

    init(_ test: XCTestCase) throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("sealed-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        // As the system has it: the temporary folder can be behind a link.
        path = try SealedPlace("x", whole: folder.path + "/x").file.dropLast(2).description
        let made = path
        test.addTeardownBlock { try? FileManager.default.removeItem(atPath: made) }
    }

    func file(_ name: String) -> String { path + "/" + name }

    var names: [String] {
        (try? FileManager.default.contentsOfDirectory(atPath: path).sorted()) ?? []
    }

    func write(_ name: String, _ text: String) throws {
        try Data(text.utf8).write(to: URL(fileURLWithPath: file(name)))
    }

    func write(_ name: String, _ bytes: [UInt8]) throws {
        try Data(bytes).write(to: URL(fileURLWithPath: file(name)))
    }

    func read(_ name: String) throws -> String {
        String(decoding: try Data(contentsOf: URL(fileURLWithPath: file(name))), as: UTF8.self)
    }

    func bytes(_ name: String) throws -> [UInt8] {
        Array(try Data(contentsOf: URL(fileURLWithPath: file(name))))
    }

    func mode(_ name: String) throws -> Int {
        try XCTUnwrap(FileManager.default.attributesOfItem(atPath: file(name))[.posixPermissions] as? Int)
    }

    func place(_ name: String) throws -> SealedPlace {
        try SealedPlace(file(name), whole: file(name))
    }
}

/// Counts, from any thread.
final class SealedCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var number = 0

    /// The number of calls before this one.
    @discardableResult
    func next() -> Int {
        lock.lock()
        defer { lock.unlock() }
        number += 1
        return number - 1
    }

    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return number
    }
}

/// Keeps what a closure that runs elsewhere has seen.
final class Seen<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var held: [Value] = []

    func add(_ value: Value) {
        lock.lock()
        defer { lock.unlock() }
        held.append(value)
    }

    var all: [Value] {
        lock.lock()
        defer { lock.unlock() }
        return held
    }
}

extension SealedFileCalls {
    /// While this process writes a file, `save` runs, as another program's
    /// would: the first time, or so many times. A folder is not a file.
    static func meanwhile(times: Int = 1, _ save: @escaping @Sendable () -> Void) -> SealedFileCalls {
        var calls = SealedFileCalls()
        let done = SealedCounter()
        let sync = calls.sync
        calls.sync = { file in
            if (try? SealedFileInfo(open: file))?.isFolder == false, done.next() < times { save() }
            return sync(file)
        }
        return calls
    }

    /// Syncing a folder fails with this error, whenever `when` says so.
    static func folderFails(_ code: Int32, when: @escaping @Sendable () -> Bool = { true }) -> SealedFileCalls {
        var calls = SealedFileCalls()
        let sync = calls.sync
        calls.sync = { file in
            guard (try? SealedFileInfo(open: file))?.isFolder == true, when() else { return sync(file) }
            errno = code
            return -1
        }
        return calls
    }
}
