import Foundation

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

// The two files of a job on the disk. Both are created with mode 0600. A new
// file gets its name once it is whole and synced (`giveName` says where that
// cannot be), and never takes the place of one that is there. All operations
// here are synchronous. One lock keeps other calls of this process from coming
// between the last reading of a job file and its replacement. Nothing locks the
// file against another process.

/// The calls of the system that a test has to come between. The library uses
/// the system's own, and only a test makes others.
struct SealedFileCalls: Sendable {
    /// Opens a file with these flags. One that is created is for its owner only.
    var open: @Sendable (_ path: String, _ flags: Int32) -> Int32 = { path, flags in
        #if canImport(Darwin)
        Darwin.open(path, flags | O_CLOEXEC, 0o600)
        #elseif canImport(Glibc)
        Glibc.open(path, flags | O_CLOEXEC, 0o600)
        #else
        Musl.open(path, flags | O_CLOEXEC, 0o600)
        #endif
    }

    /// Puts what was written on the disk itself, where the system can say so.
    var sync: @Sendable (_ file: Int32) -> Int32 = { file in
        #if canImport(Darwin)
        // fsync leaves the data in the drive's own memory on Apple's systems.
        if fcntl(file, F_FULLFSYNC) == 0 { return 0 }
        #endif
        return fsync(file)
    }

    /// Gives a file another name, which fails if anything has that name.
    var nameNew: @Sendable (_ from: String, _ name: String) -> Int32 = { from, name in
        #if canImport(Darwin)
        if renamex_np(from, name, UInt32(RENAME_EXCL)) == 0 { return 0 }
        #endif
        // Of a link this names the link, and not the file that it leads to.
        return linkat(AT_FDCWD, from, AT_FDCWD, name, 0)
    }

    /// Gives a file the name of another one, which it replaces.
    var replace: @Sendable (_ from: String, _ name: String) -> Int32 = { from, name in rename(from, name) }

    /// Takes a name away, and the file with its last one.
    var remove: @Sendable (_ path: String) -> Int32 = { path in unlink(path) }

    /// Reads at most `count` bytes into `buffer`.
    var read: @Sendable (_ file: Int32, _ buffer: UnsafeMutableRawPointer, _ count: Int) -> Int
        = { file, buffer, count in
        #if canImport(Darwin)
        Darwin.read(file, buffer, count)
        #elseif canImport(Glibc)
        Glibc.read(file, buffer, count)
        #else
        Musl.read(file, buffer, count)
        #endif
    }
}

/// What tells one file, and one state of it, from another.
struct SealedFileInfo: Sendable, Equatable {
    let device: UInt64
    let inode: UInt64
    let size: Int64
    let seconds: Int64
    let nanoseconds: Int64
    let isRegular: Bool
    let isFolder: Bool

    init(_ info: stat) {
        device = UInt64(truncatingIfNeeded: info.st_dev)
        inode = UInt64(truncatingIfNeeded: info.st_ino)
        size = Int64(info.st_size)
        #if canImport(Darwin)
        let changed = info.st_mtimespec
        #else
        let changed = info.st_mtim
        #endif
        seconds = Int64(changed.tv_sec)
        nanoseconds = Int64(changed.tv_nsec)
        isRegular = info.st_mode & S_IFMT == S_IFREG
        isFolder = info.st_mode & S_IFMT == S_IFDIR
    }

    /// The file that has this name, which may be a link.
    init(named path: String) throws {
        var info = stat()
        guard lstat(path, &info) == 0 else { throw SealedFiles.systemError() }
        self.init(info)
    }

    init(open file: Int32) throws {
        var info = stat()
        guard fstat(file, &info) == 0 else { throw SealedFiles.systemError() }
        self.init(info)
    }

    /// The same file, whatever its content.
    func isSameFile(as other: SealedFileInfo) -> Bool {
        device == other.device && inode == other.inode
    }
}

/// Where a job is. `given` is the job file's path as the caller spelled it, for
/// errors and for `replaces`. Everything that works with the files takes the two
/// other paths. Their folder is resolved once, by the system: joining paths
/// here would drop a link that a ".." follows, and part the two files.
struct SealedPlace: Sendable, Equatable {
    let given: String
    let file: String
    let body: String

    /// A path at its last slash, which stays with the folder. The bytes are
    /// looked at: a mark that follows a slash would hide it among characters.
    static func split(_ path: String) -> (folder: String, name: String) {
        guard let slash = path.utf8.lastIndex(of: UInt8(ascii: "/")) else { return ("", path) }
        let start = path.utf8.index(after: slash)
        return (String(Substring(path.utf8[..<start])), String(Substring(path.utf8[start...])))
    }

    /// Whether a path begins at the root, by its first byte for the same reason.
    static func isWhole(_ path: String) -> Bool {
        path.utf8.first == UInt8(ascii: "/")
    }

    /// The body file's name beside the job file: `x.sealed.json` gives `x.sealed.body`.
    static func bodyName(_ jobFile: String) -> String {
        let name = split(jobFile).name
        let ending = ".json".utf8
        let hasEnding = name.utf8.suffix(ending.count).elementsEqual(ending)
        return (hasEnding ? String(Substring(name.utf8.dropLast(ending.count))) : name) + ".body"
    }

    static func lastName(_ path: String) -> String {
        split(path).name
    }

    /// A job file's path, tied to the folder that the process is in now. One
    /// that names a folder is refused: taking it apart would find a file where
    /// the caller named a folder. `folder` is asked only for a path that needs it.
    static func whole(
        _ given: String, folder: () -> String = { FileManager.default.currentDirectoryPath }
    ) throws -> String {
        let unfit = { (why: String) in
            SealedJobFileError("the path of a job file \(why)", reason: "job_file_invalid", path: given)
        }
        // The system would take the path only up to this character.
        guard !given.utf8.contains(0) else { throw unfit("holds a zero character") }
        let name = split(given).name
        guard !name.isEmpty, name != ".", name != ".." else {
            throw unfit("is empty or ends with a slash, `.` or `..`, so it names a folder")
        }
        guard !isWhole(given) else { return given }
        let current = folder()
        guard !current.isEmpty else { throw unfit("is relative, and the folder of this process is gone") }
        return current + "/" + given
    }

    /// `given` is the path as the caller spelled it, and `whole` the same one made whole.
    init(_ given: String, whole: String) throws {
        let (named, name) = Self.split(whole)
        guard let resolved = realpath(named, nil) else { throw SealedFiles.systemError() }
        defer { free(resolved) }
        let place = String(cString: resolved)
        let folder = place == "/" ? place : place + "/"
        self.given = given
        file = folder + name
        body = folder + Self.bodyName(name)
    }

    /// The place of a job file that should be there: without its folder there is no job file.
    init(ofJob given: String, whole: String) throws {
        do {
            try self.init(given, whole: whole)
        } catch let error as POSIXError {
            throw error.code == .ENOENT ? Self.missing(given) : Self.unfit(given)
        }
    }

    static func missing(_ given: String) -> SealedJobFileError {
        SealedJobFileError("no job file at \(lastName(given))", reason: "job_file_missing", path: given)
    }

    static func unfit(_ given: String) -> SealedJobFileError {
        SealedJobFileError(
            "the job file must be a readable regular file that stays in place", reason: "job_file_invalid", path: given)
    }

    /// For an empty file at one of the two names. A create that ended early can
    /// leave one (see `SealedFiles.giveName`), and then its batch had not been
    /// sent. A copy that broke off, or a full disk, can leave one of a job that
    /// exists. The file does not say which, so the caller is told both.
    func emptyFile(_ empty: String) -> SealedJobFileError {
        let (first, second) = (Self.lastName(file), Self.lastName(body))
        return SealedJobFileError(
            "\(Self.lastName(empty)) is empty, and nothing in it says why. If a new batch was being made at this name "
                + "when its process ended, and nothing else has touched the file, nothing of that batch was sent, and "
                + "\(first) and \(second) can both go. If the file may ever have held a job (a copy that broke off, a "
                + "disk that was full, a name used before), keep both files and look for a copy first.",
            reason: "job_file_empty", path: given)
    }
}

struct SealedFiles: Sendable {
    var calls = SealedFileCalls()

    /// Held while a job file is read again and replaced.
    private static let updating = NSLock()

    static func systemError(_ code: Int32 = errno) -> POSIXError {
        POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
    }

    private static func temporaryName(_ file: String) -> String {
        let (folder, name) = SealedPlace.split(file)
        // Any name that nothing has does. An unforeseeable one is never taken already.
        let random = (0..<8).map { _ in UInt8.random(in: .min ... .max) }
        return "\(folder).\(name).\(SealedBytes.hex(random)).tmp"
    }

    private func removeQuietly(_ file: String) {
        // It is gone already, or it stays under its private name.
        _ = calls.remove(file)
    }

    // MARK: - Writing

    /// Give a written file its name, which fails if anything is there: a
    /// rename that replaces nothing or a hard link, or, where the file system
    /// has neither, the name taken first and the written file then put in its
    /// place. A file that is there, or appears meanwhile, is never replaced. A
    /// process that ends between the last two steps leaves an empty file at the name.
    private func giveName(_ temporary: String, _ file: String, shown: String) throws {
        guard calls.nameNew(temporary, file) != 0 else { return }
        let taken = calls.open(file, O_WRONLY | O_CREAT | O_EXCL)
        guard taken >= 0 else {
            guard errno == EEXIST else { throw Self.systemError() }
            throw SealedJobFileError(
                "\(SealedPlace.lastName(shown)) exists already; it is not replaced", reason: "job_file_exists",
                path: shown)
        }
        close(taken)
        guard calls.replace(temporary, file) == 0 else {
            let error = Self.systemError()
            removeQuietly(file)
            throw error
        }
    }

    /// A file that must not exist yet, open under a temporary name. An error calls it `shown`.
    final class NewFile {
        private let files: SealedFiles
        private let file: String
        private let shown: String
        private let temporary: String
        private var descriptor: Int32?

        init(_ files: SealedFiles, _ file: String, shown: String) throws {
            let name = SealedFiles.temporaryName(file)
            let opened = files.calls.open(name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW)
            // Without an object nothing is removed: what has this name is someone else's.
            guard opened >= 0 else { throw SealedFiles.systemError() }
            self.files = files
            self.file = file
            self.shown = shown
            temporary = name
            descriptor = opened
        }

        deinit { discard() }

        /// Write and sync the whole file. It has no name of its own yet.
        @discardableResult
        func write(_ data: [UInt8]) throws -> SealedFileInfo {
            guard let descriptor else { throw POSIXError(.EBADF) }
            var written = 0
            while written < data.count {
                let count = data.withUnsafeBytes { bytes in
                    SealedFiles.write(descriptor, bytes, from: written)
                }
                guard count > 0 else {
                    if count < 0, errno == EINTR { continue }
                    throw count == 0 ? POSIXError(.EIO) : SealedFiles.systemError()
                }
                written += count
            }
            guard files.calls.sync(descriptor) == 0 else { throw SealedFiles.systemError() }
            return try SealedFileInfo(open: descriptor)
        }

        /// Give the file its name. It fails if anything is there. The folder is not synced yet.
        func publish() throws {
            try finish()
            try files.giveName(temporary, file, shown: shown)
            discard()
        }

        /// Put the file in the place of the one that has its name. After a
        /// crash the earlier one may be back, which says less and nothing that
        /// is wrong. So a folder that cannot be synced ends nothing here,
        /// unlike before a send.
        func replace() throws {
            try finish()
            guard files.calls.replace(temporary, file) == 0 else { throw SealedFiles.systemError() }
            _ = files.syncFolder(of: file)
        }

        /// Leave nothing under the temporary name.
        func discard() {
            if let descriptor { close(descriptor) }
            descriptor = nil
            files.removeQuietly(temporary)
        }

        private func finish() throws {
            guard let descriptor else { throw POSIXError(.EBADF) }
            self.descriptor = nil
            guard close(descriptor) == 0 else { throw SealedFiles.systemError() }
        }
    }

    private static func write(_ file: Int32, _ bytes: UnsafeRawBufferPointer, from start: Int) -> Int {
        let rest = UnsafeRawBufferPointer(rebasing: bytes[start...])
        #if canImport(Darwin)
        return Darwin.write(file, rest.baseAddress, rest.count)
        #elseif canImport(Glibc)
        return Glibc.write(file, rest.baseAddress, rest.count)
        #else
        return Musl.write(file, rest.baseAddress, rest.count)
        #endif
    }

    // What a system answers that cannot open a folder, or cannot sync one.
    #if canImport(Darwin)
    private static let noFolderSync = [EBADF, EINVAL, EISDIR, ENOSYS, ENOTSUP, EOPNOTSUPP]
    #else
    // Here ENOTSUP is another name of the last one.
    private static let noFolderSync = [EBADF, EINVAL, EISDIR, ENOSYS, EOPNOTSUPP]
    #endif

    /// Sync the folder of `file`, so that the names in it outlast a crash. It
    /// gives nil once that is done, or where the system has no such thing, and
    /// otherwise what went wrong, which is the caller's to weigh.
    func syncFolder(of file: String) -> POSIXError? {
        let folder = calls.open(SealedPlace.split(file).folder, O_RDONLY)
        if folder >= 0, calls.sync(folder) == 0 {
            close(folder)
            return nil
        }
        // The system's own number: an SDK's list of the codes can lack one of these.
        let code = errno
        if folder >= 0 { close(folder) }
        return Self.noFolderSync.contains(code) ? nil : Self.systemError(code)
    }

    /// Write a job file that must not exist yet. Its folder is not synced yet.
    func writeNewJobFile(_ place: SealedPlace, _ data: [UInt8]) throws {
        let created = try NewFile(self, place.file, shown: place.given)
        defer { created.discard() }
        try created.write(data)
        try created.publish()
    }

    /// Change a job file, which must still hold the same batch. `change` gives
    /// what the file is to say after what it says now, or nil to leave it as it
    /// is. The result is the file before and after.
    ///
    /// Writing a file takes time, and another program may save something
    /// meanwhile. So the file is read again, whole, once the new one is
    /// written, and `change` is asked again. The new file takes the name only
    /// if it is still what `change` gives, and nothing in this process comes
    /// between that reading and the new name.
    func updateJobFile(
        _ place: SealedPlace, batchId: String, _ change: (SealedJobRecord) throws -> SealedJobRecord?
    ) throws -> (before: SealedJobRecord, after: SealedJobRecord) {
        Self.updating.lock()
        defer { Self.updating.unlock() }
        var written: (data: [UInt8], file: NewFile)?
        defer { written?.file.discard() }
        for _ in 0..<10 {
            let before = try readJobFile(place, expected: batchId)
            guard let after = try change(before) else { return (before, before) }
            if let written, written.data == after.encoded() {
                try written.file.replace()
                return (before, after)
            }
            written?.file.discard()
            written = nil
            let data = try after.checkedBytes()
            let file = try NewFile(self, place.file, shown: place.given)
            written = (data, file)
            try file.write(data)
        }
        throw SealedJobFileError(
            "the job file keeps changing while it is written", reason: "job_file_changed", path: place.given)
    }

    /// Remove a file that was checked, and only that one: it is moved to a
    /// private name first, and looked at again there. What arrived at its name
    /// meanwhile is put back. This counts on other writers leaving private
    /// temporary files alone.
    func removeCheckedFile(_ file: String, _ checked: SealedFileInfo) throws {
        guard try SealedFileInfo(named: file) == checked else { return }
        let temporary = Self.temporaryName(file)
        let taken = calls.open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW)
        guard taken >= 0 else { throw Self.systemError() }
        close(taken)
        guard calls.replace(file, temporary) == 0 else {
            let error = Self.systemError()
            removeQuietly(temporary)
            throw error
        }
        guard try SealedFileInfo(named: temporary) == checked || calls.nameNew(temporary, file) == 0 else {
            throw SealedJobFileError(
                "the stored body changed during cleanup. The moved file is \(SealedPlace.lastName(temporary))",
                reason: "body_changed", path: temporary)
        }
        removeQuietly(temporary)
        _ = syncFolder(of: file)
    }

    // MARK: - Reading

    enum Reading: Sendable, ContentNotShown {
        case read([UInt8], SealedFileInfo)
        case missing
        case tooLarge
        /// Not a regular file, one that cannot be read, or one that changed meanwhile.
        case unfit
    }

    /// A regular file of at most `limit` bytes. The name and the open file are
    /// both looked at, so that a change in between cannot select another file.
    func readRegularFile(_ file: String, limit: Int) -> Reading {
        do {
            let named = try SealedFileInfo(named: file)
            guard named.isRegular, named.size >= 0 else { return .unfit }
            guard named.size <= Int64(limit) else { return .tooLarge }
            return try readOpened(file, named, size: Int(named.size))
        } catch {
            return (error as? POSIXError)?.code == .ENOENT ? .missing : .unfit
        }
    }

    private func readOpened(_ file: String, _ named: SealedFileInfo, size: Int) throws -> Reading {
        let descriptor = calls.open(file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard descriptor >= 0 else { throw Self.systemError() }
        defer { close(descriptor) }
        let info = try SealedFileInfo(open: descriptor)
        guard info == named else { return .unfit }
        // One byte more than there should be, to notice a file that grew.
        var data = [UInt8](repeating: 0, count: size + 1)
        var filled = 0
        while filled < data.count {
            let count = data.withUnsafeMutableBytes { bytes in
                bytes.baseAddress.map { calls.read(descriptor, $0 + filled, bytes.count - filled) } ?? 0
            }
            if count < 0, errno == EINTR { continue }
            guard count >= 0 else { throw Self.systemError() }
            if count == 0 { break }
            filled += count
        }
        guard filled == size, try SealedFileInfo(named: file) == info else { return .unfit }
        data.removeLast()
        return .read(data, info)
    }

    /// The job file at its place, which with `expected` must still hold that batch.
    func readJobFile(_ place: SealedPlace, expected: String? = nil) throws -> SealedJobRecord {
        let unusable = { (message: String, reason: String) in
            SealedJobFileError(message, reason: reason, path: place.given)
        }
        let data: [UInt8]
        switch readRegularFile(place.file, limit: SealedLimits.jobFile) {
        case .missing: throw SealedPlace.missing(place.given)
        case .unfit: throw SealedPlace.unfit(place.given)
        case .tooLarge: throw unusable("the job file is too large", "job_file_invalid")
        case .read(let read, _): data = read
        }
        // A job that was open already had its file, so for that one an empty file is no job file any more.
        guard !data.isEmpty || expected != nil else { throw place.emptyFile(place.file) }
        let job: SealedJobRecord
        do {
            job = try SealedJobRecord(parsing: data)
        } catch let error as SealedJobFileError {
            throw unusable(error.message, error.reason)
        }
        if let expected, job.batchId != expected {
            throw unusable("\(SealedPlace.lastName(place.file)) now holds another batch", "job_file_changed")
        }
        if let body = job.body, !body.isSame(as: SealedPlace.lastName(place.body)) {
            throw unusable("the stored body must have this job file's companion name", "job_file_invalid")
        }
        return job
    }
}
