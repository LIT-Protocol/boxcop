import Foundation
import Darwin
import SystemConfiguration
import os
import BoxCopCore

/// Machine-wide extension control and journal service. Flow callbacks never wait for this queue.
final class NetworkActivityService: @unchecked Sendable {
    static let socketPath = "/var/run/local.boxcop.network.sock"
    static let root = URL(fileURLWithPath: "/Library/Application Support/BoxCopNetwork.noindex")
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "boxcop.network.activity-control")
    private let writer = DispatchQueue(label: "boxcop.network.activity-writer", qos: .utility)
    private let slots = DispatchSemaphore(value: 256)
    private let blockedSlots = DispatchSemaphore(value: 64)
    private let ownerUID: uid_t
    private let journal: NetworkActivityJournal?
    private let blockedHistory: NetworkBlockedEventHistory
    private var blockedEventsError: String?
    private var summary = NetworkActivitySummary()
    private var summaryStore: NetworkSummaryStore?
    private var summaryError: String?
    private var checkpointPending = false
    private var recent: [NetworkActivityEvent] = []
    private var recentBlocked: [NetworkActivityEvent] = []
    private var observed: UInt64 = 0
    private var dropped: UInt64 = 0
    private var failures: UInt64 = 0
    private var blocked: UInt64 = 0
    private var lastFlow: Date?
    private let startedAt = Date()
    private var socketFD: Int32 = -1
    private var lockFD: Int32 = -1
    private var source: DispatchSourceRead?
    private var credentials: CredentialProtection?

    /// Never downgrade the shared directory or owner checks to a history warning.
    static func validateDirectory(_ directory: URL) throws {
        var info = stat()
        guard lstat(directory.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else { throw CocoaError(.fileReadNoPermission) }
    }

    /// Do not append to a journal that could not be authenticated and replayed.
    static func restoreHistory(in directory: URL, encryption: JournalEncryption? = nil) -> (NetworkActivityJournal?, [NetworkActivityEvent]) {
        do {
            let journal = try NetworkActivityJournal(directory: directory, encryption: encryption)
            return (journal, try journal.events())
        } catch {
            let failure = error as NSError
            Logger(subsystem: "local.sentinel.endpoint.network-filter", category: "activity")
                .error("Connection history unavailable (\(failure.domain, privacy: .public) \(failure.code)).")
            return (nil, [])
        }
    }

    init() throws {
        guard geteuid() == 0 else { throw CocoaError(.fileReadNoPermission) }
        for path in ["/Library", "/Library/Application Support"] {
            var info = stat()
            guard lstat(path, &info) == 0,
                  info.st_mode & S_IFMT == S_IFDIR,
                  info.st_uid == 0,
                  info.st_mode & 0o022 == 0 else { throw CocoaError(.fileReadNoPermission) }
        }
        if mkdir(Self.root.path, 0o700) != 0 && errno != EEXIST { throw CocoaError(.fileWriteNoPermission) }
        try Self.validateDirectory(Self.root)
        // One service per machine. Close lockFD if initialization throws before `deinit` can run.
        let acquiredLockFD = open(Self.root.appendingPathComponent("service.lock").path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard acquiredLockFD >= 0 else { throw CocoaError(.fileLocking) }
        guard flock(acquiredLockFD, LOCK_EX | LOCK_NB) == 0 else {
            close(acquiredLockFD)
            throw CocoaError(.fileLocking)
        }
        var initialized = false
        defer { if !initialized { close(acquiredLockFD) } }
        let ownerFile = Self.root.appendingPathComponent("activity-owner.txt")
        let fd = open(ownerFile.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if fd >= 0 {
            defer { close(fd) }
            var info = stat()
            guard fstat(fd, &info) == 0, info.st_uid == 0, info.st_mode & S_IFMT == S_IFREG, info.st_mode & 0o077 == 0, info.st_size <= 32,
                  let data = try FileHandle(fileDescriptor: fd, closeOnDealloc: false).read(upToCount: 32),
                  let text = String(data: data, encoding: .utf8), let uid = UInt32(text), uid >= 501 else { throw CocoaError(.fileReadNoPermission) }
            ownerUID = uid
        } else {
            guard errno == ENOENT else { throw CocoaError(.fileReadNoPermission) }
            var uid: uid_t = 0
            var gid: gid_t = 0
            _ = SCDynamicStoreCopyConsoleUser(nil, &uid, &gid)
            guard uid >= 501 && uid < 60000 else { throw CocoaError(.fileReadNoPermission) }
            ownerUID = uid
            let data = Data(String(uid).utf8)
            guard FileManager.default.createFile(atPath: ownerFile.path, contents: data, attributes: [.posixPermissions: 0o600]) else { throw CocoaError(.fileWriteNoPermission) }
        }
        let (restored, retained) = Self.restoreHistory(in: Self.root)
        journal = restored
        lockFD = acquiredLockFD
        initialized = true
        recent = Array(retained.suffix(100))
        blockedHistory = NetworkBlockedEventHistory(directory: Self.root, recovered: retained)
        recentBlocked = blockedHistory.events
        blockedEventsError = blockedHistory.error
        do {
            summaryStore = try NetworkSummaryStore(directory: Self.root)
            summary = try summaryStore?.load() ?? NetworkActivitySummary()
        } catch {
            summaryError = "Previous summaries could not be loaded. Statistics start with this session."
        }
        if summaryError == nil {
            do { try summaryStore?.save(summary) }
            catch { summaryError = "Statistics could not be saved. They may be lost on restart." }
        }
    }

    deinit {
        if let source {
            // The cancel handler owns closing the listening socket after in-flight events drain.
            source.cancel()
        } else if socketFD >= 0 {
            close(socketFD)
            unlink(Self.socketPath)
        }
        if lockFD >= 0 { close(lockFD) }
    }

    func observe(_ event: NetworkActivityEvent, processToken: Data?, appToken: Data?) {
        let isBlocked = event.threat != nil
        lock.withLock {
            observed &+= 1
            if isBlocked { blocked &+= 1 }
            lastFlow = event.timestamp
        }
        let semaphore = isBlocked ? blockedSlots : slots
        guard semaphore.wait(timeout: .now()) == .success else {
            lock.withLock { dropped &+= 1 }
            return
        }
        writer.async { [self] in
            defer { semaphore.signal() }
            var enriched = event
            enriched.process = NetworkProcessInspection.inspect(processToken)
            enriched.responsibleApp = appToken == processToken ? enriched.process : NetworkProcessInspection.inspect(appToken)
            if (try? journal?.append(enriched)) == nil { lock.withLock { failures &+= 1 } }
            var blockedSnapshot: ([NetworkActivityEvent], String?)?
            if isBlocked {
                blockedHistory.record(enriched)
                blockedSnapshot = (blockedHistory.events, blockedHistory.error)
            }
            summary.record(enriched)
            if !checkpointPending {
                checkpointPending = true
                writer.asyncAfter(deadline: .now() + 5) { [self] in
                    checkpointPending = false
                    do {
                        guard let summaryStore else { throw CocoaError(.fileWriteUnknown) }
                        try summaryStore.save(summary)
                    } catch { summaryError = "Statistics could not be saved. They may be lost on restart." }
                }
            }
            lock.withLock {
                recent.append(enriched)
                if recent.count > 100 { recent.removeFirst(recent.count - 100) }
                if let blockedSnapshot {
                    recentBlocked = blockedSnapshot.0
                    blockedEventsError = blockedSnapshot.1
                }
            }
        }
    }

    func start() throws {
        credentials = CredentialProtection()
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw CocoaError(.fileWriteUnknown) }
        var started = false
        var bound = false
        defer {
            if !started {
                close(fd)
                if bound { unlink(Self.socketPath) }
            }
        }
        _ = fcntl(fd, F_SETFL, O_NONBLOCK)
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        unlink(Self.socketPath)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: Array(Self.socketPath.utf8) + [0]) }
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard result == 0 else { throw CocoaError(.fileWriteNoPermission) }
        bound = true
        guard chmod(Self.socketPath, 0o666) == 0, listen(fd, 8) == 0 else { throw CocoaError(.fileWriteNoPermission) }
        socketFD = fd
        let readSource = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        readSource.setEventHandler { [weak self] in self?.serve() }
        readSource.setCancelHandler {
            close(fd)
            unlink(Self.socketPath)
        }
        source = readSource
        started = true
        readSource.resume()
    }

    private func serve() {
        let fd = accept(socketFD, nil, nil)
        guard fd >= 0 else { return }
        defer { close(fd) }
        _ = fcntl(fd, F_SETFL, 0)
        var timeout = timeval(tv_sec: 2, tv_usec: 0)
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0, uid == 0 || uid == ownerUID else { return }
        var bytes: [UInt8] = []
        var buffer = [UInt8](repeating: 0, count: 1024)
        let deadline = ProcessInfo.processInfo.systemUptime + 2
        while bytes.count < 1024, ProcessInfo.processInfo.systemUptime < deadline {
            let remaining = 1024 - bytes.count
            let count = read(fd, &buffer, remaining)
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { return }
            let slice = buffer.prefix(count)
            if let newline = slice.firstIndex(of: 10) {
                bytes.append(contentsOf: slice[...newline])
                break
            }
            bytes.append(contentsOf: slice)
        }
        guard bytes.last == 10 else { return }
        let command = String(decoding: bytes.dropLast(), as: UTF8.self)
        if NetworkControlCommand.requiresSignedController(command) {
            guard CredentialProtection.authorizedController(fd) else { return }
        }
        let reply = handle(command)
        let output = Array((reply + "\n").utf8)
        output.withUnsafeBytes { data in
            guard let base = data.baseAddress else { return }
            var sent = 0
            while sent < data.count {
                let count = write(fd, base.advanced(by: sent), data.count - sent)
                if count < 0 && errno == EINTR { continue }
                if count <= 0 { break }
                sent += count
            }
        }
    }

    private func handle(_ command: String) -> String {
        let encoder = JSONEncoder()
        if command.hasPrefix("credential-allow "), let id = UUID(uuidString: String(command.dropFirst("credential-allow ".count))) {
            return credentials?.allowTemporarily(id) ?? "Unavailable"
        }
        if command == "credential-protection-on" { return credentials?.setEnabled(true) ?? "Unavailable" }
        if command == "credential-protection-off" { return credentials?.setEnabled(false) ?? "Unavailable" }
        if command == "credential-protection-status", let status = credentials?.status() {
            return (try? String(decoding: encoder.encode(status), as: UTF8.self)) ?? "Unavailable"
        }
        if command == "network-activity" {
            let (currentSummary, currentSummaryError) = writer.sync {
                let count = summary.rows.count
                summary.prune()
                if summary.rows.count != count {
                    do { try summaryStore?.save(summary) }
                    catch { summaryError = "Expired statistics could not be removed from the saved checkpoint." }
                }
                return (summary, summaryError)
            }
            var report = lock.withLock {
                NetworkActivitySnapshot(events: recent.reversed(), observed: observed, dropped: dropped,
                    writeFailures: failures, lastFlow: lastFlow, startedAt: startedAt, retentionBytes: (journal?.limit ?? 0) * 2,
                    threatProtection: threatProtection.status(), blocked: blocked,
                    userRules: threatProtection.userRulePatterns(), userRulesError: threatProtection.userRulesError(),
                    blockedEvents: recentBlocked.reversed(), blockedEventsError: blockedEventsError)
            }
            if journal == nil {
                report.journalError = "BoxCop couldn’t open the connection journal. Recording and export of full connection history are paused. Restart your Mac to retry."
            }
            report.summary = currentSummary
            report.summaryError = currentSummaryError
            return (try? String(decoding: encoder.encode(report), as: UTF8.self)) ?? "Activity unavailable"
        }
        if command.hasPrefix("network-workflow ") {
            guard let journal else { return "Network workflow history unavailable" }
            let token = String(command.dropFirst("network-workflow ".count))
            guard token == "start" || UUID(uuidString: token) != nil else { return "Invalid workflow cursor" }
            let (lost, failed) = lock.withLock { (dropped, failures) }
            return writer.sync {
                do {
                    let page = NetworkWorkflowPage(retained: try journal.events(), after: UUID(uuidString: token),
                        loggingDropped: lost, writeFailures: failed, providerStartedAt: startedAt)
                    return String(decoding: try encoder.encode(page), as: UTF8.self)
                } catch { return "Network workflow history unavailable" }
            }
        }
        if command == "network-activity-export" {
            guard let journal else { return "Could not read connection history." }
            return writer.sync {
                do { return String(decoding: try encoder.encode(journal.events()), as: UTF8.self) }
                catch { return "Could not read connection history." }
            }
        }
        if command == "network-threat-blocking-on" { return threatProtection.setEnabled(true) }
        if command == "network-threat-blocking-off" { return threatProtection.setEnabled(false) }
        if command.hasPrefix("network-rule-add ") {
            return threatProtection.addUserRule(String(command.dropFirst("network-rule-add ".count)))
        }
        if command.hasPrefix("network-rule-remove ") {
            return threatProtection.removeUserRule(String(command.dropFirst("network-rule-remove ".count)))
        }
        return "Unsupported command"
    }
}
