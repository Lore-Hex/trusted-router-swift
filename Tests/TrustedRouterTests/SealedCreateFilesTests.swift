#if canImport(CryptoKit)
import XCTest
@testable import TrustedRouter

// The two files of a create: they are on the disk before the send, nothing that
// is there is written over, and wherever a process ends, another one goes on
// from what it finds with the same bytes, or finds that nothing was sent.
final class SealedCreateFilesTests: XCTestCase {
    private let main = "orders.sealed.json"
    private let bodyFile = "orders.sealed.body"
    private let (keyPath, createPath) = ("GET /sealing-key", "POST /api/beta/batches")

    @discardableResult
    private func fileError<T>(
        _ reason: String, _ path: String?, _ text: String = "", line: UInt = #line, _ run: () async throws -> T
    ) async -> SealedJobFileError? {
        let error = await refused(reason, line: line, run) as? SealedJobFileError
        XCTAssertNotNil(error, line: line)
        XCTAssertEqual(error?.path, path, line: line)
        XCTAssertTrue(text.isEmpty || error?.message.contains(text) == true, "\(String(describing: error))", line: line)
        return error
    }

    /// The error for an empty file. It promises nothing: whether the batch was
    /// sent, and whether the files can go, hangs on an "if".
    private func emptyFile<T>(
        _ path: String, named name: String? = nil, line: UInt = #line, _ run: () async throws -> T
    ) async {
        let error = await fileError("job_file_empty", path, line: line, run)
        let message = error?.message ?? ""
        XCTAssertTrue(message.hasPrefix("\(name ?? SealedPlace.lastName(path)) is empty, and nothing in it says why. If a "
            + "new batch was being made at this name when its process ended, and nothing else has touched the file, "
            + "nothing of that batch was sent"), message, line: line)
        XCTAssertTrue(message.contains(" If the file may ever have held a job"), message, line: line)
    }

    /// A create whose answer was lost after the gateway had stored the batch.
    private func unanswered(_ name: String = "orders.sealed.json") async throws -> SealedWorld {
        let world = try SealedWorld(self)
        let gateway = world.gateway
        gateway.nextCreate { request in
            _ = try gateway.open(request)
            throw URLError(.networkConnectionLost)
        }
        await uncertain("no_answer") { try await world.create(name, timeout: 0) }
        gateway.forget()
        return world
    }

    // MARK: - Nothing is written over

    func testAFileThatExistsIsNeverWrittenOver() async throws {
        let world = try SealedWorld(self)
        for name in [main, bodyFile] {
            try world.folder.write(name, "mine")
            await fileError("job_file_exists", world.folder.file(name), "\(name) exists already") {
                try await world.create()
            }
            XCTAssertEqual(try world.folder.read(name), "mine")
            unlink(world.folder.file(name))
        }
        XCTAssertEqual(world.gateway.asked, [])
    }

    func testANameIsTakenByAnythingThatHasIt() async throws {
        let world = try SealedWorld(self)
        for make in [{ symlink("nowhere", $0) }, { mkdir($0, 0o700) }, { mkfifo($0, 0o600) }] as [(String) -> Int32] {
            for name in [main, bodyFile] {
                XCTAssertEqual(make(world.folder.file(name)), 0)
                await fileError("job_file_exists", world.folder.file(name)) { try await world.create() }
                try FileManager.default.removeItem(atPath: world.folder.file(name))
            }
        }
        XCTAssertEqual(world.gateway.asked, [])
    }

    func testAFileThatAppearsWhileTheKeyIsCheckedIsNotWrittenOver() async throws {
        for name in [main, bodyFile] {
            let world = try SealedWorld(self)
            let (gateway, folder) = (world.gateway, world.folder)
            gateway.nextKey { _ in
                try folder.write(name, "mine")
                return StandInAnswer(200, gateway.epoch.answer())
            }
            await fileError("job_file_exists", folder.file(name), "is not replaced") { try await world.create() }
            XCTAssertEqual(try folder.read(name), "mine")
            XCTAssertEqual(folder.names, [name], "the other one went, and no temporary file is left")
            XCTAssertEqual(gateway.asked, [keyPath])
        }
    }

    func testAJobFileThatHasItsNameThoughTheSystemSaidNoKeepsItsBody() async throws {
        let world = try SealedWorld(self)
        let file = world.folder.file(main)
        var calls = SealedFileCalls()
        let name = calls.nameNew
        // As a file system on a network can answer when it was asked twice.
        calls.nameNew = { from, given in
            let code = name(from, given)
            guard given == file else { return code }
            errno = EEXIST
            return -1
        }
        await fileError("job_file_exists", file) { try await world.create(files: calls) }
        XCTAssertEqual(world.gateway.asked, [keyPath])
        XCTAssertEqual(world.folder.names, [bodyFile, main], "the two are a job")
        let state = try await world.resend().state
        XCTAssertEqual(state, .accepted)
    }

    // MARK: - Where the files are

    func testAPathThatGoesThroughALinkAndDotsNamesTheSameFolderForBothFiles() async throws {
        let world = try SealedWorld(self)
        let (folder, gateway) = (world.folder, world.gateway)
        try FileManager.default.createDirectory(atPath: folder.file("data/child"), withIntermediateDirectories: true)
        symlink("data/child", folder.file("current"))
        let given = "current/../j.json" // In data, for the system.
        gateway.nextCreate { request in
            _ = try gateway.open(request)
            throw URLError(.networkConnectionLost)
        }
        gateway.nextCreate(lost, lost)
        let error = await uncertain("no_answer") { try await world.create(given, timeout: 0) }
        XCTAssertEqual(error?.jobFile, folder.file(given))
        XCTAssertEqual(folder.names, ["current", "data"])
        let inData = { try FileManager.default.contentsOfDirectory(atPath: folder.file("data")).sorted() }
        XCTAssertEqual(try inData(), ["child", "j.body", "j.json"])
        // The stored body is found again by the same path, and by the one that the system has.
        for name in [given, "data/j.json"] {
            let error = await uncertain("no_answer") { try await world.resend(name, timeout: 0) }
            XCTAssertEqual(error?.jobFile, folder.file(name))
        }
        let sent = gateway.seen.filter { $0.method == "POST" }.map(\.body)
        XCTAssertEqual(sent.count, 3)
        XCTAssertEqual(Set(sent).count, 1)
        let job = try await world.batches().open(folder.file(given))
        XCTAssertEqual(job.jobFile, folder.file(given))
        let status = try await job.refresh()
        XCTAssertEqual(status.state, .accepted)
        XCTAssertEqual(try inData(), ["child", "j.json"])
    }

    func testAJobStaysInTheFolderThatItWasMadeInWhereverALinkGoes() async throws {
        let world = try SealedWorld(self)
        let folder = world.folder
        for name in ["first", "second"] { mkdir(folder.file(name), 0o700) }
        symlink("first", folder.file("current"))
        let job = try await world.create("current/j.json")
        unlink(folder.file("current"))
        symlink("second", folder.file("current"))
        let status = try await job.refresh()
        XCTAssertEqual(status.state, .accepted)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: folder.file("first")), ["j.json"])
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: folder.file("second")), [])
    }

    /// Runs a call in this folder, which the process leaves as soon as the call has begun.
    private func called<T>(in folder: String, _ world: SealedWorld, _ run: () async throws -> T) async throws -> T {
        let here = FileManager.default.currentDirectoryPath
        XCTAssertTrue(FileManager.default.changeCurrentDirectoryPath(folder))
        defer { XCTAssertTrue(FileManager.default.changeCurrentDirectoryPath(here)) }
        world.gateway.nextKey { [gateway = world.gateway] _ in
            XCTAssertTrue(FileManager.default.changeCurrentDirectoryPath(here))
            return StandInAnswer(200, gateway.epoch.answer())
        }
        return try await run()
    }

    func testARelativePathStartsInTheFolderThatTheProcessIsInWhenTheCallBegins() async throws {
        let world = try SealedWorld(self)
        let (folder, gateway) = (world.folder, world.gateway)
        mkdir(folder.file("first"), 0o700)
        let create = { (name: String, replaces: String?) in
            try await world.batches().create(
                endpoint: "/v1/chat/completions", model: "unit/model", requests: unitRequests, jobFile: name,
                replaces: replaces, timeout: 0)
        }
        gateway.nextCreate { request in
            _ = try gateway.open(request)
            throw URLError(.networkConnectionLost)
        }
        let first = folder.file("first")
        let error = await uncertain("no_answer") {
            try await self.called(in: first, world) { try await create("old.json", nil) }
        }
        XCTAssertEqual(error?.jobFile, "old.json")
        let made = try await called(in: first, world) { try await create("./new.json", "old.json") }
        XCTAssertEqual(made.jobFile, "./new.json", "as it was given")
        XCTAssertEqual(try world.stored("first/new.json").replaces?.jobFile, SealedText("old.json"))
        let state = try await made.state
        XCTAssertEqual(state, .accepted)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: first).sorted(), ["new.json", "old.body", "old.json"])
        XCTAssertEqual(folder.names, ["first"])
    }

    func testARelativePathIsRefusedWhenTheFolderOfTheProcessIsGone() async throws {
        let world = try SealedWorld(self)
        let here = FileManager.default.currentDirectoryPath
        defer { XCTAssertTrue(FileManager.default.changeCurrentDirectoryPath(here)) }
        let gone = world.folder.file("gone")
        mkdir(gone, 0o700)
        XCTAssertTrue(FileManager.default.changeCurrentDirectoryPath(gone))
        rmdir(gone)
        let batches = try world.batches()
        let create = { (name: String, replaces: String?) in
            try await batches.create(
                endpoint: "/v1/chat/completions", model: "unit/model", requests: unitRequests, jobFile: name,
                replaces: replaces)
        }
        await fileError("job_file_invalid", "new.json", "is relative") { try await create("new.json", nil) }
        await fileError("job_file_invalid", "old.json", "is relative") { try await batches.create(jobFile: "old.json") }
        await fileError("job_file_invalid", "old.json", "is relative") { try await batches.open("old.json") }
        // The path of the earlier job is looked at before the folder of the new one.
        await fileError("job_file_invalid", "old.json", "is relative") {
            try await create(world.folder.file("none/new.json"), "old.json")
        }
        XCTAssertEqual(world.gateway.asked, [])
        // A path that starts in no folder does not need this one.
        let state = try await create(world.folder.file(main), nil).state
        XCTAssertEqual(state, .accepted)
    }

    func testAPathThatEndsWithASlashOrADotNamesAFolderAndNoJobFile() async throws {
        let world = try SealedWorld(self)
        try await world.create()
        world.gateway.forget()
        for end in ["/", "/.", "/.."] {
            let (free, taken) = ("q.json" + end, main + end)
            for (path, call) in [
                (free, { try await world.create(free) }), (taken, { try await world.resend(taken) }),
                (taken, { try await world.batches().open(world.folder.file(taken)) }),
                (taken, { try await world.create("q.json", replaces: taken) })
            ] as [(String, () async throws -> SealedBatchJob)] {
                await fileError("job_file_invalid", world.folder.file(path), "so it names a folder", call)
            }
        }
        XCTAssertEqual(world.folder.names, [main])
        XCTAssertEqual(world.gateway.asked, [])
    }

    func testAFolderThatIsNotThereHasTheSystemsOwnError() async throws {
        let world = try SealedWorld(self)
        do {
            try await world.create("none/new.json")
            XCTFail("made")
        } catch {
            XCTAssertEqual((error as? POSIXError)?.code, .ENOENT)
        }
        XCTAssertEqual(world.gateway.asked, [])
    }

    // MARK: - Empty files

    func testAnEmptyFileIsNotSaidToBeOfABatchThatWasNeverSentAndNothingIsTouched() async throws {
        let world = try await unanswered()
        let folder = world.folder
        // The gateway stored this batch. Something else then cut its job file short.
        try folder.write(main, "")
        XCTAssertEqual(world.gateway.jobs.count, 1)
        for call in [{ try await world.resend() }, { try await world.batches().open(folder.file(self.main)) },
                     { try await world.create() }, { try await world.create("second.json", replaces: self.main) }]
            as [() async throws -> SealedBatchJob] {
            await emptyFile(folder.file(main), call)
        }
        XCTAssertEqual(folder.names, [bodyFile, main])
        // Of an empty body alone only a new batch knows, since a job is found by its job file.
        unlink(folder.file(main))
        try folder.write(bodyFile, "")
        await emptyFile(folder.file(main), named: bodyFile) { try await world.create() }
        await fileError("job_file_missing", folder.file(main)) { try await world.resend() }
        XCTAssertEqual(folder.names, [bodyFile])
        XCTAssertEqual(world.gateway.asked, [])
    }

    // MARK: - A folder that cannot be synced

    func testWhenTheFolderCannotBeSyncedTheBatchIsNotSentAndTheJobStays() async throws {
        // When the body has its name, and when the job file has.
        for second in [false, true] {
            let world = try SealedWorld(self)
            let file = world.folder.file(main)
            let calls = SealedFileCalls.folderFails(EIO) { (access(file, F_OK) == 0) == second }
            let error = await createError(
                "folder_not_synced", .stopped, "could not be synced (POSIXError 5), so its files might not outlast a "
                    + "crash. The batch was not sent.") { try await world.create(files: calls) }
            XCTAssertTrue(error?.message.contains("create(jobFile:) sends the same bytes") == true)
            XCTAssertEqual(error?.jobFile, file)
            XCTAssertEqual(world.gateway.asked, [keyPath])
            XCTAssertEqual(world.folder.names, [bodyFile, main])
            XCTAssertEqual(try world.stored().state, .sealed)
            let state = try await world.resend().state
            XCTAssertEqual(state, .accepted)
            XCTAssertEqual(world.gateway.asked, [keyPath, createPath])
        }
    }

    func testAStoredBodyIsSentAgainOnlyOnceItsFolderIsSynced() async throws {
        let world = try await unanswered()
        await createError("folder_not_synced", .stopped, "(POSIXError 28), so its files might not outlast a crash. This call "
            + "sent nothing.") { try await world.resend(files: .folderFails(ENOSPC)) }
        XCTAssertEqual(world.gateway.asked, [])
        let state = try await world.resend().state
        XCTAssertEqual(state, .accepted)
    }

    func testACreateGoesOnWhereTheSystemCannotSyncAFolderAndOnceAnAnswerHasCome() async throws {
        let first = try SealedWorld(self)
        let state = try await first.create(files: .folderFails(EINVAL)).state
        XCTAssertEqual(state, .accepted)
        let second = try SealedWorld(self)
        let (gateway, answered) = (second.gateway, SealedCounter())
        gateway.nextCreate { request in
            answered.next()
            return try gateway.accept(request)
        }
        let later = try await second.create(files: .folderFails(EIO) { answered.count > 0 }).state
        XCTAssertEqual(later, .accepted)
        XCTAssertEqual(second.folder.names, [main])
    }

    // MARK: - Files that change before the send

    func testNothingIsSentWhenTheFilesAreNotWhatWasWritten() async throws {
        for (name, reason, change) in [
            ("the body is gone", "body_missing", { unlink($0.file("orders.sealed.body")) }),
            ("other bytes are in the body's place", "body_mismatch", { try? $0.write("orders.sealed.body", "{}"); return 0 }),
            ("another file has the body's bytes and its name", "body_changed", { folder in
                try? folder.write("copy", folder.bytes("orders.sealed.body"))
                return rename(folder.file("copy"), folder.file("orders.sealed.body"))
            }),
            ("the body is a link", "body_invalid", { folder in
                rename(folder.file("orders.sealed.body"), folder.file("moved"))
                return symlink("moved", folder.file("orders.sealed.body"))
            }),
            ("the job file holds something else", "job_file_changed", { try? $0.write("orders.sealed.json", "{}"); return 0 }),
            ("the job file is gone", "job_file_changed", { unlink($0.file("orders.sealed.json")) })
        ] as [(String, String, @Sendable (SealedFolder) -> Int32)] {
            let world = try SealedWorld(self)
            let named = SealedCounter()
            var calls = SealedFileCalls()
            let (nameNew, folder) = (calls.nameNew, UncheckedFolder(world.folder))
            calls.nameNew = { from, to in
                let result = nameNew(from, to)
                // The body gets its name first, and then the job file.
                if named.next() == 1 { XCTAssertEqual(change(folder.held), 0, name) }
                return result
            }
            await fileError(reason, world.folder.file(reason.hasPrefix("body") ? bodyFile : main)) {
                try await world.create(files: calls)
            }
            XCTAssertEqual(named.count, 2, name)
            XCTAssertEqual(world.gateway.asked, [keyPath], name)
        }
    }

    private final class UncheckedFolder: @unchecked Sendable {
        let held: SealedFolder
        init(_ folder: SealedFolder) { held = folder }
    }

    // MARK: - Files that change during the send

    func testAJobThatAnotherProcessSawAcceptedMeanwhileIsNotMovedBack() async throws {
        for (name, answer) in [
            ("a refusal", { gateway in { try gateway.refusal($0) } }), ("an unknown field", { _ in unknownSeal }),
            ("no sealed orders", { _ in { _ in refusing(400, "sealed_pool_unavailable", param: "pool") } })
        ] as [(String, (SealedGateway) -> SealedGateway.Answer)] {
            let world = try SealedWorld(self)
            let answered = answer(world.gateway)
            world.gateway.nextCreate { request in
                try await world.resend()
                return try await answered(request)
            }
            world.gateway.nextRead { _ in refusing(404, "not_found") }
            let state = try await world.create().state
            XCTAssertEqual(state, .accepted, name)
            XCTAssertNotNil(try world.stored().receipt, name)
            XCTAssertEqual(world.gateway.jobs.count, 1, name)
        }
    }

    func testAnAcceptanceThatAnotherProgramSavesWhileARefusalIsWrittenIsNotMovedBack() async throws {
        let world = try await unanswered()
        let (gateway, folder) = (world.gateway, world.folder)
        var accepted = try world.stored()
        accepted.state = .accepted
        accepted.body = nil
        accepted.receipt = try gateway.seal(try XCTUnwrap(gateway.jobs.first))["receipt"]?.string
        let bytes = accepted.encoded()
        gateway.nextCreate { try gateway.refusal($0) }
        gateway.nextRead { _ in refusing(404, "not_found") }
        let (file, body) = (folder.file(main), folder.file(bodyFile))
        let state = try await world.resend(files: .meanwhile {
            try? Data(bytes).write(to: URL(fileURLWithPath: file))
            unlink(body)
        }).state
        XCTAssertEqual(state, .accepted)
        XCTAssertEqual(try folder.bytes(main), bytes)
        XCTAssertEqual(folder.names, [main])
    }

    func testARefusalThatAnotherProgramSavesWhileAnAcceptanceIsWrittenGivesWayToIt() async throws {
        let world = try await unanswered()
        let (gateway, folder) = (world.gateway, world.folder)
        let sealed = try folder.bytes(main)
        gateway.nextCreate { try gateway.refusal($0) }
        gateway.nextRead { _ in refusing(404, "not_found") }
        await createError("sealing_key_expired", .refused, status: 409, as: SealedCreateRefusedError.self) {
            try await world.resend()
        }
        let refused = try folder.bytes(main)
        XCTAssertNotEqual(refused, sealed)
        try folder.write(main, sealed)
        let file = folder.file(main)
        let state = try await world.resend(files: .meanwhile { try? Data(refused).write(to: URL(fileURLWithPath: file)) }).state
        XCTAssertEqual(state, .accepted)
        let stored = try world.stored()
        XCTAssertNotNil(stored.receipt)
        XCTAssertNil(stored.refusal)
        XCTAssertEqual(folder.names, [main])
    }

    func testAJobFileThatNowHoldsAnotherBatchIsNotWritten() async throws {
        let world = try SealedWorld(self)
        try await world.create("other.sealed.json")
        let (gateway, folder, main) = (world.gateway, world.folder, self.main)
        let other = try folder.bytes("other.sealed.json")
        gateway.nextCreate { request in
            try folder.write(main, other)
            return try gateway.accept(request)
        }
        await fileError("job_file_changed", folder.file(main), "now holds another batch") { try await world.create() }
        XCTAssertEqual(try folder.bytes(main), other)
        XCTAssertTrue(folder.names.contains(bodyFile))
    }

    func testTheBodyStaysWhenTheJobFileDoesNotSayAcceptedRightBeforeTheBodyWouldGo() async throws {
        let world = try await unanswered()
        let folder = world.folder
        let (sealed, file, times) = (try folder.bytes(main), folder.file(main), SealedCounter())
        var calls = SealedFileCalls()
        let replace = calls.replace
        calls.replace = { from, to in
            defer {
                // Another program puts back what it had read before.
                if to == file, times.next() == 0 { try? Data(sealed).write(to: URL(fileURLWithPath: file)) }
            }
            return replace(from, to)
        }
        let state = try await world.resend(files: calls).state
        XCTAssertEqual(state, .sealed)
        XCTAssertEqual(folder.names, [bodyFile, main])
        // So the two are still a job, whose bytes can go again.
        let later = try await world.resend().state
        XCTAssertEqual(later, .accepted)
        XCTAssertEqual(world.gateway.jobs.count, 1)
    }

    /// The job that a create gives is the one that its file holds then. So a file that
    /// goes to another name at the very end is an error here and not at the first use.
    func testAJobFileThatIsMovedAwayAtTheVeryEndIsAnErrorOfTheCreate() async throws {
        for isNew in [true, false] {
            for other in [nil, "other.sealed.json"] {
                let world = try await (isNew ? SealedWorld(self) : unanswered())
                if let other { try await world.create(other) }
                let folder = world.folder
                let (file, body, kept) = (folder.file(main), folder.file(bodyFile), folder.file("kept.sealed.json"))
                let otherFile = other.map(folder.file)
                var calls = SealedFileCalls()
                let replace = calls.replace
                calls.replace = { from, to in
                    defer {
                        // The body goes last, over a private name.
                        if from == body {
                            rename(file, kept)
                            if let otherFile { rename(otherFile, file) }
                        }
                    }
                    return replace(from, to)
                }
                let (reason, text) = other == nil
                    ? ("job_file_missing", "") : ("job_file_changed", "now holds another batch")
                await fileError(reason, file, text) {
                    try await (isNew ? world.create(files: calls) : world.resend(files: calls))
                }
                // Nothing is lost: the acceptance is in the file, wherever it went.
                XCTAssertEqual(try world.stored("kept.sealed.json").state, .accepted)
                XCTAssertFalse(folder.names.contains(bodyFile))
                XCTAssertEqual(world.gateway.jobs.count, other == nil ? 1 : 2)
            }
        }
    }

    /// And what that job replaces is what its file says then.
    func testTheLastReadingOfTheJobFileDecidesWhatTheJobReplaces() async throws {
        for isNew in [true, false] {
            for staysNamed in [true, false] {
                let world = try SealedWorld(self)
                let (gateway, folder, first) = (world.gateway, world.folder, "first.sealed.json")
                _ = try world.files(first, known: false)
                let old = try world.stored(first)
                if !isNew {
                    _ = try world.files(known: false, replaces: SealedJobRecord.Replaces(
                        batchId: old.batchId, header: old.header, enc: old.enc, epochId: old.epoch.id,
                        resultSigningKey: old.epoch.resultSigningKey, jobFile: SealedText(folder.file(first))))
                }
                let (main, file, body) = (self.main, folder.file(self.main), folder.file(bodyFile))
                var calls = SealedFileCalls()
                let replace = calls.replace
                calls.replace = { from, to in
                    defer {
                        // The body goes last, over a private name.
                        if from == body, !staysNamed, var now = try? world.stored(main) {
                            now.replaces = nil
                            try? Data(now.encoded()).write(to: URL(fileURLWithPath: file))
                        }
                    }
                    return replace(from, to)
                }
                let job = try await (isNew ? world.create(replaces: first, files: calls) : world.resend(files: calls))
                XCTAssertEqual(try world.stored().replaces?.batchId, staysNamed ? old.batchId : nil)
                gateway.forget()
                let status = try await job.refresh()
                XCTAssertEqual(status.replaced?.batchId, staysNamed ? old.batchId : nil)
                XCTAssertEqual(
                    gateway.asked, ["GET /api/beta/batches/\(job.id)"]
                        + (staysNamed ? ["GET /api/beta/batches/\(old.batchId)"] : []))
            }
        }
    }

    func testABodyThatIsReplacedWhileItsJobIsAcceptedStays() async throws {
        // Other bytes, and the same bytes in another file.
        for isCopy in [false, true] {
            let world = try SealedWorld(self)
            let (gateway, folder, bodyFile) = (world.gateway, world.folder, self.bodyFile)
            gateway.nextCreate { request in
                try folder.write("copy", isCopy ? folder.bytes(bodyFile) : Array("mine".utf8))
                return try gateway.accept(request)
            }
            var calls = SealedFileCalls()
            let (replace, file, copy, body) = (
                calls.replace, folder.file(main), folder.file("copy"), folder.file(bodyFile))
            calls.replace = { from, to in
                let result = replace(from, to)
                if to == file { rename(copy, body) }
                return result
            }
            let state = try await world.create(files: calls).state
            XCTAssertEqual(state, .accepted)
            XCTAssertEqual(folder.names, [bodyFile, main])
            if !isCopy { XCTAssertEqual(try folder.read(bodyFile), "mine") }
        }
    }

    func testAStoredBodyThatIsNotThisJobsIsNotSent() async throws {
        let own = { (world: SealedWorld) in try world.folder.bytes("orders.sealed.body") }
        for (name, reason, change) in [
            ("another batch's create", "body_mismatch", { world in
                _ = try world.files("other.sealed.json", known: false)
                return try world.folder.bytes("other.sealed.body")
            }),
            ("no sealed create", "body_invalid", { _ in Array("{}".utf8) }),
            ("over 10 MiB", "body_invalid", { _ in [UInt8](repeating: 32, count: SealedLimits.body + 1) }),
            ("cut short", "body_invalid", { Array(try own($0).dropLast()) }),
            ("with another encapsulation", "body_mismatch", { world in
                let text = String(decoding: try own(world), as: UTF8.self)
                let enc = base64(try world.stored().enc)
                return Array(text.replacingOccurrences(of: enc, with: base64([UInt8](repeating: 9, count: 32))).utf8)
            }),
            ("with another model", "body_mismatch", { world in
                Array(String(decoding: try own(world), as: UTF8.self)
                    .replacingOccurrences(of: "unit/model", with: "unit/other").utf8)
            })
        ] as [(String, String, (SealedWorld) throws -> [UInt8])] {
            let world = try await unanswered()
            try world.folder.write(bodyFile, try change(world))
            await fileError(reason, world.folder.file(bodyFile)) { try await world.resend() }
            XCTAssertEqual(world.gateway.asked, [], name)
        }
    }

    // MARK: - A process that ends

    /// The machine of a process that ends at one of its steps. From then on
    /// nothing that it does reaches the disk or the gateway.
    private final class Ending: @unchecked Sendable {
        private let lock = NSLock()
        private let last: Int
        private(set) var steps: [String] = []

        init(after last: Int) { self.last = last }

        var isOver: Bool {
            lock.lock()
            defer { lock.unlock() }
            return steps.count > last
        }

        /// Whether the process still makes this step.
        func makes(_ step: String) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            guard steps.count <= last else { return false }
            steps.append(step)
            return steps.count <= last
        }

        func calls(withoutNames: Bool) -> SealedFileCalls {
            let system = SealedFileCalls()
            let never = { () -> Int32 in errno = EIO; return -1 }
            var calls = system
            calls.open = { path, flags in
                self.makes("open \(SealedPlace.lastName(path).suffix(4))") ? system.open(path, flags) : never()
            }
            calls.sync = { self.makes("sync") ? system.sync($0) : never() }
            calls.nameNew = { from, to in
                guard self.makes("name \(SealedPlace.lastName(to))") else { return never() }
                guard !withoutNames else { errno = ENOTSUP; return -1 }
                return system.nameNew(from, to)
            }
            calls.replace = { from, to in
                self.makes("replace \(SealedPlace.lastName(to).suffix(4))") ? system.replace(from, to) : never()
            }
            calls.remove = { self.makes("remove \(SealedPlace.lastName($0).suffix(4))") ? system.remove($0) : never() }
            return calls
        }

        /// The gateway behind this process's connection: a request is made or
        /// not, and its answer comes back or not.
        func answer(_ answer: @escaping SealedGateway.Answer) -> SealedGateway.Answer {
            { request in
                guard self.makes("send \(request.method)") else { throw URLError(.networkConnectionLost) }
                let given = try await answer(request)
                guard self.makes("answer \(request.method)") else { throw URLError(.networkConnectionLost) }
                return given
            }
        }
    }

    /// Ends a create at every one of its steps, one after another, and lets a
    /// new process go on from what is there.
    private func endAtEveryStep(
        withoutNames: Bool = false, refusals: Int = 0, line: UInt = #line
    ) async throws -> (steps: [String], left: [Set<String>]) {
        var (last, left, steps) = (0, [Set<String>](), [String]())
        while true {
            let world = try SealedWorld(self)
            let (gateway, folder, ending) = (world.gateway, world.folder, Ending(after: last))
            for _ in 0..<refusals { gateway.nextCreate(ending.answer { try gateway.refusal($0) }) }
            for _ in 0..<refusals { gateway.nextRead(ending.answer { _ in refusing(404, "not_found") }) }
            gateway.nextCreate(ending.answer { try gateway.accept($0) })
            let ended = try? await world.create(timeout: 0, files: ending.calls(withoutNames: withoutNames))
            steps = ending.steps
            let isWhole = !ending.isOver
            let sent = gateway.seen.filter { $0.method == "POST" }.map(\.body)
            let there = Set(folder.names.filter { !$0.hasSuffix(".tmp") })
            left.append(there)
            if isWhole, refusals == 0 { XCTAssertNotNil(ended, line: line) }

            // A new process, whose connection works.
            let place = "after step \(last), \(ending.steps.last ?? "")"
            gateway.dropAnswers()
            let size = try? folder.bytes(main).count
            if let size, size > 0 {
                // When the job file says accepted, a body that had not gone yet stays, and is of no more use.
                let isKnown = try world.stored().state == .accepted
                let job = try await world.resend()
                let state = try await job.state
                XCTAssertEqual(state, .accepted, place, line: line)
                XCTAssertEqual(gateway.jobs.map(\.batchId), [job.id], place, line: line)
                let all = gateway.seen.filter { $0.method == "POST" }.map(\.body)
                XCTAssertLessThanOrEqual(Set(all).count, 1, place, line: line)
                gateway.end(gateway.jobs[0])
                let results = try await self.all(job.results())
                XCTAssertEqual(results.map(\.customId), ["first", "second", "third"], place, line: line)
                XCTAssertEqual(folder.names.contains(bodyFile), isKnown && there.contains(bodyFile), place, line: line)
            } else {
                // No job file, or an empty one: nothing of the batch was sent.
                XCTAssertEqual(sent, [], place, line: line)
                XCTAssertEqual(gateway.jobs.count, 0, place, line: line)
                let reason = size == 0 ? "job_file_empty" : "job_file_missing"
                await fileError(reason, folder.file(main), line: line) { try await world.resend() }
                if there.isEmpty {
                    let state = try await world.create().state
                    XCTAssertEqual(state, .accepted, place, line: line)
                } else {
                    let isEmpty = try there.contains { try folder.bytes($0).isEmpty }
                    await refused(isEmpty ? "job_file_empty" : "job_file_exists", line: line) { try await world.create() }
                    XCTAssertEqual(gateway.jobs.count, 0, place, line: line)
                }
            }
            if isWhole { return (steps, left) }
            last += 1
        }
    }

    func testWhereverACreateEndsAnotherProcessGoesOnWithTheSameBytesOrNothingWasSent() async throws {
        let (steps, left) = try await endAtEveryStep()
        // The body gets its name before the job file, and both before the send.
        let order = ["name orders.sealed.body", "name orders.sealed.json", "send POST", "answer POST", "replace json",
                     "replace .tmp"]
        XCTAssertEqual(order.compactMap { steps.firstIndex(of: $0) }.sorted(), order.compactMap { steps.firstIndex(of: $0) })
        XCTAssertEqual(order.filter { !steps.contains($0) }, [])
        XCTAssertEqual(Set(left), [[], [bodyFile], [bodyFile, main], [main]])
        let send = try XCTUnwrap(steps.firstIndex(of: "send POST"))
        XCTAssertEqual(steps[..<send].filter { $0 == "sync" }.count, 4, "each file, and the folder after each name")
    }

    func testWhereverACreateEndsWhereNoNameCanBeGivenAtOnceNothingOfAnEmptyFileWasSent() async throws {
        let (steps, left) = try await endAtEveryStep(withoutNames: true)
        XCTAssertGreaterThan(steps.count, 20)
        XCTAssertEqual(Set(left), [[], [bodyFile], [bodyFile, main], [main]])
    }

    func testWhereverARefusedCreateEndsAnotherProcessGoesOnWithTheSameBytes() async throws {
        let (steps, _) = try await endAtEveryStep(refusals: 1)
        XCTAssertTrue(steps.contains("send GET"))
        XCTAssertTrue(steps.contains("answer GET"))
        XCTAssertTrue(steps.contains("replace json"))
    }
}
#endif
