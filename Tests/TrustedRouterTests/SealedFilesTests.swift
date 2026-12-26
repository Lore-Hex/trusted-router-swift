import XCTest
@testable import TrustedRouter

// The files of a job on the disk: what is written gets its name once it is
// whole and synced, nothing is replaced that should stay, and only a regular
// file that stays in place is read. None of it needs cryptography.
final class SealedFilesTests: XCTestCase {
    private func writeNew(_ place: SealedPlace, _ text: String, with files: SealedFiles = SealedFiles()) throws {
        try files.writeNewJobFile(place, Array(text.utf8))
    }

    private func failing(_ code: Int32) -> @Sendable (String, String) -> Int32 {
        { _, _ in
            errno = code
            return -1
        }
    }

    private func assertSystemError<T>(_ code: POSIXErrorCode, line: UInt = #line, _ run: () throws -> T) {
        XCTAssertThrowsError(try run(), line: line) { error in
            XCTAssertEqual((error as? POSIXError)?.code, code, "\(error)", line: line)
        }
    }

    // MARK: - Paths

    func testTheBodyFileSitsBesideTheJobFile() throws {
        XCTAssertEqual(SealedPlace.bodyName("/x/orders.sealed.json"), "orders.sealed.body")
        XCTAssertEqual(SealedPlace.bodyName("orders"), "orders.body")
        XCTAssertEqual(SealedPlace.bodyName("orders.json.json"), "orders.json.body")
        // The ending by its bytes: this sign is one letter with the dot behind it.
        XCTAssertEqual("\u{600}.".count, 1)
        XCTAssertEqual(SealedPlace.bodyName("\u{600}.json"), "\u{600}.body")
        let folder = try SealedFolder(self)
        let place = try folder.place("orders.sealed.json")
        XCTAssertEqual(place.given, folder.file("orders.sealed.json"))
        XCTAssertEqual(place.file, folder.file("orders.sealed.json"))
        XCTAssertEqual(place.body, folder.file("orders.sealed.body"))
        let root = try SealedPlace("/orders.json", whole: "/orders.json")
        XCTAssertEqual([root.file, root.body], ["/orders.json", "/orders.body"])
    }

    func testTheSystemSaysWhereAJobFileIsAndTheCallersSpellingIsKept() throws {
        let folder = try SealedFolder(self)
        try FileManager.default.createDirectory(atPath: folder.file("data/child"), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(
            atPath: folder.file("current"), withDestinationPath: "data/child")
        // It is in data, as every system call has it.
        let given = folder.file("current/../orders.json")
        let place = try SealedPlace(given, whole: try SealedPlace.whole(given))
        XCTAssertEqual(place.given, given)
        XCTAssertEqual([place.file, place.body], [folder.file("data/orders.json"), folder.file("data/orders.body")])
        try folder.write("data/orders.json", "mine")
        let error = refused("job_file_exists") { try writeNew(place, "first") }
        XCTAssertEqual((error as? SealedJobFileError)?.path, given)
        for (name, from) in [("orders.json", folder.file("data")), ("current/../orders.json", folder.path)] {
            let relative = try SealedPlace(ofJob: name, whole: try SealedPlace.whole(name, folder: { from }))
            XCTAssertEqual([relative.given, relative.file, relative.body], [name, place.file, place.body])
        }
    }

    func testAPathThatNamesAFolderOrHidesAFileIsRefused() throws {
        XCTAssertEqual(try SealedPlace.whole("/data/orders.json", folder: { XCTFail("asked"); return "" }), "/data/orders.json")
        XCTAssertEqual(try SealedPlace.whole("../orders.json", folder: { "/work" }), "/work/../orders.json")
        // A mark after a slash makes one character of the two.
        XCTAssertEqual(try SealedPlace.whole("/\u{301}a", folder: { "/work" }), "/\u{301}a")
        XCTAssertEqual(SealedPlace.split("/data/\u{301}a").name, "\u{301}a")
        for given in ["", "/", "data/", "/data/orders.json/", ".", "..", "data/.", "data/..", "/.."] {
            let error = refused("job_file_invalid", given) { try SealedPlace.whole(given, folder: { "/work" }) }
            XCTAssertEqual((error as? SealedJobFileError)?.path, given)
            XCTAssertTrue(error?.message.contains("names a folder") == true, given)
        }
        // The system would end this path at the zero, and take another file.
        refused("job_file_invalid") { try SealedPlace.whole("/data/orders\0/orders.json") }
        refused("job_file_invalid") { try SealedPlace.whole("orders.json", folder: { "" }) }
        // Without a folder of its own a path takes the one that the process is in.
        XCTAssertEqual(
            try SealedPlace.whole("orders.json"), FileManager.default.currentDirectoryPath + "/orders.json")
    }

    func testWithoutItsFolderAJobFileIsMissingAndANewOneHasTheSystemsOwnError() throws {
        let file = try SealedFolder(self).file("none/orders.json")
        let error = refused("job_file_missing") { try SealedPlace(ofJob: file, whole: file) }
        XCTAssertEqual((error as? SealedJobFileError)?.path, file)
        assertSystemError(.ENOENT) { try SealedPlace(file, whole: file) }
        let folder = try SealedFolder(self)
        try folder.write("file", "x")
        refused("job_file_invalid") {
            try SealedFiles().readJobFile(try SealedPlace(ofJob: "x", whole: folder.file("file/orders.json")))
        }
    }

    // MARK: - New files

    func testFilesAreForTheirOwnerOnlyAndANewOneNeverReplacesAnother() throws {
        let folder = try SealedFolder(self)
        let place = try folder.place("orders.sealed.json")
        let before = umask(0)
        defer { umask(before) }
        try writeNew(place, "first")
        XCTAssertEqual(try folder.mode("orders.sealed.json"), 0o600)
        let error = refused("job_file_exists") { try writeNew(place, "second") }
        XCTAssertEqual((error as? SealedJobFileError)?.path, place.given)
        XCTAssertEqual(try folder.read("orders.sealed.json"), "first")
        XCTAssertEqual(folder.names, ["orders.sealed.json"])
    }

    func testADanglingLinkAtTheNameIsSomethingThatIsThere() throws {
        let folder = try SealedFolder(self)
        try FileManager.default.createSymbolicLink(
            atPath: folder.file("orders.json"), withDestinationPath: folder.file("elsewhere"))
        refused("job_file_exists") { try writeNew(try folder.place("orders.json"), "first") }
        XCTAssertEqual(folder.names, ["orders.json"])
    }

    func testWhereNoNameCanBeGivenAtOnceItIsTakenFirstAndNothingIsReplaced() throws {
        let folder = try SealedFolder(self)
        let place = try folder.place("orders.json")
        var files = SealedFiles()
        files.calls.nameNew = failing(EOPNOTSUPP)
        try writeNew(place, "first", with: files)
        XCTAssertEqual(try folder.mode("orders.json"), 0o600)
        refused("job_file_exists") { try writeNew(place, "second", with: files) }
        XCTAssertEqual(try folder.read("orders.json"), "first")
        XCTAssertEqual(folder.names, ["orders.json"])
        // What fails after the name was taken leaves nothing.
        files.calls.replace = failing(EIO)
        assertSystemError(.EIO) { try writeNew(try folder.place("other.json"), "first", with: files) }
        XCTAssertEqual(folder.names, ["orders.json"])
    }

    func testANewFileHasOnlyAPrivateNameUntilItIsWholeAndSynced() throws {
        let folder = try SealedFolder(self)
        let steps = Seen<String>()
        var files = SealedFiles()
        let (sync, name) = (files.calls.sync, files.calls.nameNew)
        files.calls.sync = { steps.add("sync"); return sync($0) }
        files.calls.nameNew = { steps.add("name"); return name($0, $1) }
        let created = try SealedFiles.NewFile(files, folder.file("orders"), shown: "orders")
        try created.write(Array("whole".utf8))
        XCTAssertEqual(folder.names.count, 1)
        XCTAssertNotNil(folder.names[0].range(of: "^\\.orders\\.[0-9a-f]{16}\\.tmp$", options: .regularExpression))
        try created.publish()
        XCTAssertEqual(steps.all, ["sync", "name"])
        XCTAssertEqual(folder.names, ["orders"])
        assertSystemError(.EBADF) { try created.write([1]) }
        let dropped = try SealedFiles.NewFile(files, folder.file("other"), shown: "other")
        try dropped.write([1])
        dropped.discard()
        dropped.discard()
        XCTAssertEqual(folder.names, ["orders"])
        do { _ = try SealedFiles.NewFile(files, folder.file("other"), shown: "other").write([1]) }
        XCTAssertEqual(folder.names, ["orders"], "a file that nobody holds any more is gone")
    }

    func testWhatHasThePrivateNameAlreadyIsNeitherWrittenNorRemoved() throws {
        let folder = try SealedFolder(self)
        try folder.write("other", "mine")
        for make in [{ symlink(folder.file("other"), $0) }, { link(folder.file("other"), $0) }]
            as [@Sendable (String) -> Int32] {
            var files = SealedFiles()
            let open = files.calls.open
            files.calls.open = { path, flags in
                if flags & O_CREAT != 0 { XCTAssertEqual(make(path), 0) }
                return open(path, flags)
            }
            assertSystemError(.EEXIST) { try writeNew(try folder.place("orders.json"), "first", with: files) }
            XCTAssertEqual(try folder.read("other"), "mine")
            let left = folder.names.filter { $0 != "other" }
            XCTAssertEqual(left.count, 1)
            for name in left { unlink(folder.file(name)) }
        }
    }

    /// Whether data is on the disk itself no test can see, only that a failure is told.
    func testASyncThatFailsSaysSo() {
        errno = 0
        XCTAssertEqual(SealedFileCalls().sync(-1), -1)
        XCTAssertEqual(errno, EBADF)
    }

    func testAFileThatCannotBeSyncedGetsNoName() throws {
        let folder = try SealedFolder(self)
        var files = SealedFiles()
        files.calls.sync = { _ in
            errno = ENOSPC
            return -1
        }
        assertSystemError(.ENOSPC) { try writeNew(try folder.place("orders.json"), "first", with: files) }
        XCTAssertEqual(folder.names, [])
    }

    func testALargeFileIsWrittenAndReadWhole() throws {
        let folder = try SealedFolder(self)
        let data = (0..<3_000_000).map { UInt8(truncatingIfNeeded: $0 / 251) }
        try SealedFiles().writeNewJobFile(try folder.place("orders"), data)
        guard case .read(let read, let info) = SealedFiles().readRegularFile(folder.file("orders"), limit: data.count)
        else { return XCTFail("not read") }
        XCTAssertTrue(read == data)
        XCTAssertEqual(info.size, 3_000_000)
    }

    // MARK: - Folders

    func testAFolderIsSyncedWhereTheSystemCanAndAnyOtherFailureIsHandedOn() throws {
        let folder = try SealedFolder(self)
        let synced = Seen<Bool>()
        var files = SealedFiles()
        let sync = files.calls.sync
        files.calls.sync = { file in
            synced.add((try? SealedFileInfo(open: file))?.isFolder == true)
            return sync(file)
        }
        XCTAssertNil(files.syncFolder(of: folder.file("orders")))
        XCTAssertEqual(synced.all, [true])
        for code in [EBADF, EINVAL, EISDIR, ENOSYS, ENOTSUP, EOPNOTSUPP, EIO, ENOSPC, EACCES] {
            let isTolerated = ![EIO, ENOSPC, EACCES].contains(code)
            let failing = SealedFiles(calls: .folderFails(code))
            XCTAssertEqual(failing.syncFolder(of: folder.file("orders"))?.code.rawValue, isTolerated ? nil : code)
            var closed = SealedFiles()
            closed.calls.open = { _, _ in
                errno = code
                return -1
            }
            XCTAssertEqual(closed.syncFolder(of: folder.file("orders"))?.code.rawValue, isTolerated ? nil : code)
        }
    }

    // MARK: - Reading

    private func kind(_ file: String, limit: Int = 100, with files: SealedFiles = SealedFiles()) -> String {
        switch files.readRegularFile(file, limit: limit) {
        case .read(let data, _): return String(decoding: data, as: UTF8.self)
        case .missing: return "missing"
        case .tooLarge: return "too large"
        case .unfit: return "unfit"
        }
    }

    func testOnlyARegularFileThatStaysInPlaceIsRead() throws {
        let folder = try SealedFolder(self)
        let file = folder.file("orders")
        XCTAssertEqual(kind(file), "missing")
        try folder.write("orders", "12345")
        XCTAssertEqual(kind(file, limit: 5), "12345")
        XCTAssertEqual(kind(file, limit: 4), "too large")
        try folder.write("empty", "")
        XCTAssertEqual(kind(folder.file("empty")), "")
        try FileManager.default.createDirectory(atPath: folder.file("folder"), withIntermediateDirectories: false)
        XCTAssertEqual(kind(folder.file("folder")), "unfit")
        try FileManager.default.createSymbolicLink(atPath: folder.file("link"), withDestinationPath: file)
        XCTAssertEqual(kind(folder.file("link")), "unfit")
        // Opening a pipe would wait for a writer.
        XCTAssertEqual(mkfifo(folder.file("pipe"), 0o600), 0)
        XCTAssertEqual(kind(folder.file("pipe")), "unfit")
        let error = refused("job_file_missing") { try SealedFiles().readJobFile(try folder.place("none")) }
        XCTAssertEqual((error as? SealedJobFileError)?.path, folder.file("none"))
        refused("job_file_invalid") { try SealedFiles().readJobFile(try folder.place("link")) }
    }

    func testAFileThatChangesWhileItIsReadIsNotTaken() throws {
        let folder = try SealedFolder(self)
        let (file, other) = (folder.file("orders"), folder.file("other"))
        try folder.write("orders", "12345")
        try folder.write("other", "67890")
        // Another file takes the name between the look at it and the open, and stays.
        var files = SealedFiles()
        let once = SealedCounter()
        let (open, read) = (files.calls.open, files.calls.read)
        files.calls.open = { path, flags in
            if once.next() == 0 { rename(other, file) }
            return open(path, flags)
        }
        XCTAssertEqual(kind(file, with: files), "unfit")
        XCTAssertEqual(kind(file, with: files), "67890")
        // A link takes it, and leads to a file that was looked at before.
        try folder.write("other", "67890")
        let linked = SealedCounter()
        files.calls.open = { path, flags in
            if linked.next() == 0 {
                rename(file, other)
                symlink(other, file)
            }
            return open(path, flags)
        }
        XCTAssertEqual(kind(file, with: files), "unfit")
        unlink(file)
        // The file changes while it is read.
        try folder.write("orders", "12345")
        files = SealedFiles()
        // The last one is as long as what is there then.
        for longer in ["123456", "1234", "5432"] {
            let changed = SealedCounter()
            files.calls.read = { descriptor, buffer, count in
                if changed.next() == 0 {
                    // A file system can keep one time for what follows at once.
                    usleep(20_000)
                    try? folder.write("orders", longer)
                }
                return read(descriptor, buffer, count)
            }
            XCTAssertEqual(kind(file, with: files), "unfit", longer)
            XCTAssertEqual(kind(file, with: files), longer)
        }
        // The file stays, and the system gives less of it than there is.
        let ended = SealedCounter()
        files.calls.read = { descriptor, buffer, _ in ended.next() == 0 ? read(descriptor, buffer, 2) : 0 }
        XCTAssertEqual(kind(file, with: files), "unfit")
    }

    /// Another look at the file stands behind each of these flags of a reading, so only the call shows them.
    func testAFileIsReadWithoutFollowingALinkOrWaiting() throws {
        let folder = try SealedFolder(self)
        try folder.write("orders", "12345")
        let given = Seen<Int32>()
        var files = SealedFiles()
        let open = files.calls.open
        files.calls.open = { path, flags in
            given.add(flags)
            return open(path, flags)
        }
        XCTAssertEqual(kind(folder.file("orders"), with: files), "12345")
        XCTAssertEqual(given.all, [O_RDONLY | O_NOFOLLOW | O_NONBLOCK])
    }

    // MARK: - Cleaning up

    func testCleanupRemovesTheCheckedFileAndOnlyThatOne() throws {
        let folder = try SealedFolder(self)
        let file = folder.file("orders.body")
        let checked = { () throws -> SealedFileInfo in
            try folder.write("orders.body", "checked")
            return try SealedFileInfo(named: file)
        }
        try SealedFiles().removeCheckedFile(file, try checked())
        XCTAssertEqual(folder.names, [])

        // A file that changed since is not touched.
        let before = try checked()
        try folder.write("orders.body", "changed since")
        var files = SealedFiles()
        let replace = files.calls.replace
        files.calls.replace = { _, _ in
            XCTFail("moved")
            return -1
        }
        try files.removeCheckedFile(file, before)
        XCTAssertEqual(try folder.read("orders.body"), "changed since")

        // Another file takes the name just before the move: it is put back, a link as a link.
        for (arrive, isHeld) in [
            ({ try? folder.write("orders.body", "arrived") }, { try folder.read("orders.body") == "arrived" }),
            ({ symlink("elsewhere", file) },
             { try FileManager.default.destinationOfSymbolicLink(atPath: file) == "elsewhere" })
        ] as [(() -> Any?, () throws -> Bool)] {
            unlink(file)
            let info = try checked()
            let arrives = UncheckedSendable(arrive)
            files.calls.replace = { from, name in
                unlink(file)
                _ = arrives.value()
                return replace(from, name)
            }
            try files.removeCheckedFile(file, info)
            XCTAssertTrue(try isHeld())
            XCTAssertEqual(folder.names, ["orders.body"])
        }

        // Where it cannot be put back, it stays under its private name, which the error gives.
        unlink(file)
        let info = try checked()
        files.calls.replace = { from, name in
            unlink(file)
            try? folder.write("orders.body", "arrived")
            let code = replace(from, name)
            try? folder.write("orders.body", "later")
            return code
        }
        let error = refused("body_changed") { try files.removeCheckedFile(file, info) } as? SealedJobFileError
        let moved = try XCTUnwrap(error?.path)
        XCTAssertEqual(try folder.read(SealedPlace.lastName(moved)), "arrived")
        XCTAssertTrue(error?.message.contains(SealedPlace.lastName(moved)) == true)
        XCTAssertEqual(try folder.read("orders.body"), "later")
        XCTAssertEqual(folder.names.count, 2)
    }
}

/// Lets a test hand a value of its own to a closure that has to be `Sendable`.
struct UncheckedSendable<Value>: @unchecked Sendable {
    let value: Value

    init(_ value: Value) {
        self.value = value
    }
}
