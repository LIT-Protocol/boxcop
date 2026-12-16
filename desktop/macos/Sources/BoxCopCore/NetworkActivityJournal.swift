import Foundation
#if os(macOS)
import Darwin
#else
import Glibc
#endif

/// Serial caller only. Two size-bounded, owner-only encrypted record files; no payloads.
public final class NetworkActivityJournal {
    public let limit: Int
    private let directory: URL
    private let encryption: JournalEncryption
    private var current: URL { directory.appendingPathComponent("connections.jsonl") }
    private var previous: URL { directory.appendingPathComponent("connections.previous.jsonl") }
    /// The current file ends in a torn record (crash or full disk). Never append to it.
    private var torn = false
    public init(directory: URL, limit: Int = 4 * 1024 * 1024, encryption: JournalEncryption? = nil) throws {
        self.encryption = encryption ?? JournalEncryption(purpose: "network")
        self.directory = directory; self.limit = max(1024, limit)
        var info = stat()
        guard lstat(directory.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else { throw CocoaError(.fileReadNoPermission) }
        try self.encryption.migrate(current, maximumBytes: self.limit * 2)
        try self.encryption.migrate(previous, maximumBytes: self.limit * 2)
        torn = Self.tornTail(try read(current)); _ = try read(previous)
    }
    /// Every record is written with its newline, so an unterminated tail is an interrupted write.
    private static func tornTail(_ data: Data) -> Bool { !data.isEmpty && data.last != 10 }
    private func read(_ url: URL) throws -> Data {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if fd < 0 { if errno == ENOENT { return Data() }; throw CocoaError(.fileReadNoPermission) }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(),
              info.st_mode & 0o077 == 0, info.st_size <= limit * 2 else { throw CocoaError(.fileReadNoPermission) }
        return try FileHandle(fileDescriptor: fd, closeOnDealloc: false).readToEnd() ?? Data()
    }
    public func events() throws -> [NetworkActivityEvent] {
        let decoder = JSONDecoder()
        return try [previous, current].flatMap { url -> [NetworkActivityEvent] in
            let data = try read(url)
            var rows = data.split(separator: 10)
            // One interrupted write must not make the whole history, and the service that loads it, unavailable.
            if Self.tornTail(data) { rows.removeLast() }
            return try rows.map { try decoder.decode(NetworkActivityEvent.self, from: encryption.open(Data($0))) }
        }
    }
    public func append(_ event: NetworkActivityEvent) throws {
        var data = try encryption.seal(JSONEncoder().encode(event)); data.append(10)
        guard data.count <= limit else { throw CocoaError(.fileWriteOutOfSpace) }
        var info = stat()
        if lstat(current.path, &info) == 0, torn || info.st_size > off_t(limit - data.count) {
            _ = try read(current)
            guard rename(current.path, previous.path) == 0 else { throw CocoaError(.fileWriteUnknown) }
        }
        torn = false
        let fd = open(current.path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw CocoaError(.fileWriteNoPermission) }
        defer { close(fd) }
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else { throw CocoaError(.fileWriteNoPermission) }
        // A failed write may have stored part of the record; the next append starts a new file.
        do { try FileHandle(fileDescriptor: fd, closeOnDealloc: false).write(contentsOf: data) }
        catch { torn = true; throw error }
    }
}

/// Serial caller only. Bounded, owner-only encrypted history of blocked network flows.
/// Kept separate from `connections.jsonl` so normal allowed traffic cannot evict blocked events.
public final class NetworkBlockedEventStore {
    public static let filename = "blocked-connections.jsonl"
    public static let defaultCapacity = 200
    public static let defaultMaxBytes = 4 * 1024 * 1024

    public let capacity: Int
    public let maxBytes: Int
    public var retainedIDs: Set<UUID> { ids }
    private let directory: URL
    private let encryption: JournalEncryption
    private var file: URL { directory.appendingPathComponent(Self.filename) }
    private var entries: [(id: UUID, line: Data)] = []
    private var retainedBytes = 0
    private var ids = Set<UUID>()
    private var loaded = false
    private var fileExists = false
    private var fileLines = 0
    private var fileBytes = 0
    private var torn = false

    public init(directory: URL, capacity: Int = defaultCapacity, maxBytes: Int = defaultMaxBytes, encryption: JournalEncryption? = nil) throws {
        self.directory = directory
        self.capacity = max(1, capacity)
        self.maxBytes = max(1024, maxBytes)
        self.encryption = encryption ?? JournalEncryption(purpose: "network")
        var info = stat()
        guard lstat(directory.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else {
            throw CocoaError(.fileReadNoPermission)
        }
    }

    /// Reads and authenticates retained blocked events, oldest first.
    /// Returns `nil` when no file exists yet; skips an incomplete trailing line from an interrupted append.
    public func load() throws -> [NetworkActivityEvent]? {
        guard let data = try JournalEncryption.readPrivate(file, maximumBytes: maxBytes * 2) else {
            entries = []; retainedBytes = 0; ids = []
            loaded = true; fileExists = false; fileLines = 0; fileBytes = 0; torn = false
            return nil
        }
        let hasTornTail = !data.isEmpty && data.last != 10
        var rows = data.split(separator: 10)
        if hasTornTail { rows.removeLast() }
        let decoder = JSONDecoder()
        var decoded: [(event: NetworkActivityEvent, line: Data)] = []
        var seen = Set<UUID>()
        for raw in rows {
            let sealed = Data(raw)
            let event = try decoder.decode(NetworkActivityEvent.self, from: encryption.open(sealed))
            guard event.threat != nil, seen.insert(event.id).inserted else { continue }
            var line = sealed
            line.append(10)
            decoded.append((event, line))
        }
        var totalBytes = decoded.reduce(0) { $0 + $1.line.count }
        while decoded.count > capacity || (!decoded.isEmpty && totalBytes > maxBytes) {
            totalBytes -= decoded.removeFirst().line.count
        }
        entries = decoded.map { ($0.event.id, $0.line) }
        retainedBytes = totalBytes
        ids = Set(entries.map(\.id))
        loaded = true
        fileExists = true
        fileLines = rows.count
        fileBytes = data.count
        torn = hasTornTail
        return decoded.map(\.event)
    }

    /// Persists one blocked network event. Returns `true` when added, `false` for allowed or duplicate events.
    @discardableResult
    public func append(_ event: NetworkActivityEvent) throws -> Bool {
        guard event.threat != nil else { return false }
        if !loaded { _ = try load() }
        guard !ids.contains(event.id) else { return false }
        var line = try encryption.seal(JSONEncoder().encode(event))
        line.append(10)
        guard line.count <= maxBytes else { throw CocoaError(.fileWriteOutOfSpace) }
        var nextEntries = entries
        var nextBytes = retainedBytes
        var nextIDs = ids
        nextEntries.append((event.id, line))
        nextBytes += line.count
        nextIDs.insert(event.id)
        while nextEntries.count > capacity || (!nextEntries.isEmpty && nextBytes > maxBytes) {
            let removed = nextEntries.removeFirst()
            nextBytes -= removed.line.count
            nextIDs.remove(removed.id)
        }
        if fileExists && !torn && fileLines < capacity * 2 && fileBytes + line.count <= maxBytes * 2,
           try appendLine(line) {
            fileLines += 1
            fileBytes += line.count
        } else {
            try rewrite(nextEntries, totalBytes: nextBytes)
        }
        entries = nextEntries
        retainedBytes = nextBytes
        ids = nextIDs
        return true
    }

    /// Atomically replaces the store with the given blocked events (oldest first), bounded by capacity and maxBytes.
    public func save(_ events: [NetworkActivityEvent]) throws {
        let existing = Dictionary(uniqueKeysWithValues: entries)
        let encoder = JSONEncoder()
        var nextEntries: [(id: UUID, line: Data)] = []
        var nextIDs = Set<UUID>()
        var nextBytes = 0
        for event in events where event.threat != nil {
            guard nextIDs.insert(event.id).inserted else { continue }
            let line: Data
            if let cached = existing[event.id] {
                line = cached
            } else {
                var sealed = try encryption.seal(encoder.encode(event))
                sealed.append(10)
                line = sealed
            }
            guard line.count <= maxBytes else { continue }
            nextEntries.append((event.id, line))
            nextBytes += line.count
        }
        while nextEntries.count > capacity || (!nextEntries.isEmpty && nextBytes > maxBytes) {
            let removed = nextEntries.removeFirst()
            nextBytes -= removed.line.count
            nextIDs.remove(removed.id)
        }
        try rewrite(nextEntries, totalBytes: nextBytes)
        entries = nextEntries
        retainedBytes = nextBytes
        ids = nextIDs
        loaded = true
    }

    /// Merges blocked events recovered from the raw connection journal into already-stored blocked events.
    /// Preserves stored order when nothing new is recovered; otherwise orders by timestamp and trims to `capacity`.
    public static func merge(stored: [NetworkActivityEvent], recovered: [NetworkActivityEvent],
                             capacity: Int = defaultCapacity) -> (events: [NetworkActivityEvent], changed: Bool) {
        let limit = max(1, capacity)
        var seen = Set<UUID>()
        let base = stored.filter { $0.threat != nil && seen.insert($0.id).inserted }
        let trimmedBase = Array(base.suffix(limit))
        let missing = recovered.filter { $0.threat != nil && seen.insert($0.id).inserted }
        guard !missing.isEmpty else { return (trimmedBase, false) }
        let combined = (base + missing).sorted { a, b in
            a.timestamp != b.timestamp ? a.timestamp < b.timestamp : a.id.uuidString < b.id.uuidString
        }
        let result = Array(combined.suffix(limit))
        return (result, result.map(\.id) != trimmedBase.map(\.id))
    }

    private func rewrite(_ nextEntries: [(id: UUID, line: Data)], totalBytes: Int) throws {
        var payload = Data(capacity: totalBytes)
        for entry in nextEntries { payload.append(entry.line) }
        try JournalEncryption.replacePrivate(file, data: payload)
        fileExists = true
        fileLines = nextEntries.count
        fileBytes = payload.count
        torn = false
    }

    /// Returns `false` if the file no longer exists so the caller can recreate it atomically.
    private func appendLine(_ line: Data) throws -> Bool {
        let fd = open(file.path, O_WRONLY | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT { fileExists = false; return false }
            throw CocoaError(.fileWriteNoPermission)
        }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(),
              info.st_mode & 0o077 == 0, info.st_nlink == 1 else {
            throw CocoaError(.fileWriteNoPermission)
        }
        do { try FileHandle(fileDescriptor: fd, closeOnDealloc: false).write(contentsOf: line) }
        catch { torn = true; throw error }
        return true
    }
}
