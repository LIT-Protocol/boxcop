import Foundation
import Darwin
import EndpointSecurity
import BoxCopCore

/// Kernel-level Endpoint Security muting for `CredentialSecurityClient`.
///
/// Reduces serial callback volume from non-agent system churn (such as Spotlight's
/// `mds_stores`/`mdworker_shared`, Time Machine, compilers, and OS library opens)
/// without weakening credential enforcement for tracked agents or hard/symlink aliases:
///
/// 1. Self-mutes BoxCop's own extension process (`es_mute_process`) at startup.
/// 2. Target-mutes read-only Sealed System Volume and `/dev/` prefixes for
///    `ES_EVENT_TYPE_AUTH_OPEN` only (`ES_MUTE_PATH_TYPE_TARGET_PREFIX`), never
///    matching `/System/Volumes/Data/` or any configured/resolved credential root.
/// 3. Dynamically mutes unscoped non-agent processes for the six `AUTH_*` file
///    events (`es_mute_process_events`) after allowing their first file event,
///    while keeping `AUTH_EXEC`, `NOTIFY_EXEC`, `NOTIFY_FORK`, and `NOTIFY_EXIT`
///    unmuted. Any muted PID is synchronously unmuted in `AUTH_EXEC` before an
///    in-place `execve(2)` can run a new image (with a `NOTIFY_EXEC` fallback),
///    and muted children of a newly discovered pre-existing agent are unmuted
///    and promoted into the process tracker.
///
/// Accessed strictly serially on the ES callback thread after startup.
struct CredentialEventMuter {
    struct Operations {
        var selfAuditToken: () -> audit_token_t?
        var muteSelfProcess: (OpaquePointer, audit_token_t) -> es_return_t
        var muteTargetOpenPrefix: (OpaquePointer, String) -> es_return_t
        var muteProcessFileEvents: (OpaquePointer, audit_token_t, [es_event_type_t]) -> es_return_t
        var unmuteProcessFileEvents: (OpaquePointer, audit_token_t, [es_event_type_t]) -> es_return_t
        var isProcessAlive: (pid_t) -> Bool

        static let live = Operations(
            selfAuditToken: { CredentialEventMuter.currentProcessAuditToken() },
            muteSelfProcess: { client, auditToken in
                var copy = auditToken
                return es_mute_process(client, &copy)
            },
            muteTargetOpenPrefix: { client, prefix in
                var event = ES_EVENT_TYPE_AUTH_OPEN
                return prefix.withCString { pointer in
                    es_mute_path_events(client, pointer, ES_MUTE_PATH_TYPE_TARGET_PREFIX, &event, 1)
                }
            },
            muteProcessFileEvents: { client, auditToken, events in
                var copy = auditToken
                var list = events
                return es_mute_process_events(client, &copy, &list, list.count)
            },
            unmuteProcessFileEvents: { client, auditToken, events in
                var copy = auditToken
                var list = events
                return es_unmute_process_events(client, &copy, &list, list.count)
            },
            isProcessAlive: { pid in
                guard pid > 0 else { return false }
                return kill(pid, 0) == 0 || errno != ESRCH
            }
        )
    }

    struct MutedProcess {
        let pid: pid_t
        let pidVersion: Int32
        let auditToken: audit_token_t
        let tokenData: Data
        let parentTokenData: Data?
        let responsibleTokenData: Data?
    }

    struct DescendantUnmuteResult {
        var promotedTokens: [Data] = []
        var unmuteFailed = false
    }

    /// Read-only Sealed System Volume and `devfs` prefixes that cannot contain
    /// user homes, credential files, or hard links under SIP. Trailing slashes
    /// ensure `/System/Volumes/Data/` and `/usr/local/` are never matched.
    static let candidateTargetOpenMutePrefixes: [String] = [
        "/System/Library/",
        "/System/Cryptexes/",
        "/System/DriverKit/",
        "/usr/lib/",
        "/usr/share/",
        "/dev/",
    ]

    /// Only file-authorization events are dynamically muted per process.
    /// Execution and lifecycle events (`AUTH_EXEC`, `NOTIFY_EXEC`, `NOTIFY_FORK`,
    /// `NOTIFY_EXIT`) stay unmuted so lineage and in-place `exec` unmuting
    /// remain intact.
    static let mutedFileEvents: [es_event_type_t] = CredentialSecurityClient.authFileEvents

    private let operations: Operations
    private let capacity: Int
    private var mutedByPID: [pid_t: MutedProcess] = [:]
    private var mutedByParent: [Data: Set<pid_t>] = [:]
    private var mutedByResponsible: [Data: Set<pid_t>] = [:]

    init(capacity: Int = 32768, operations: Operations = .live) {
        self.capacity = max(0, capacity)
        self.operations = operations
    }

    var mutedProcessCount: Int { mutedByPID.count }

    func isMuted(pid: pid_t) -> Bool {
        mutedByPID[pid] != nil
    }

    /// Configures startup kernel mutes before `es_subscribe`. Best-effort: a
    /// startup mute failure leaves enforcement intact on the userspace fast path.
    func configureStartupMutes(
        client: OpaquePointer,
        homeDirectories: [String],
        additionalProtectedPaths: [String] = []
    ) {
        if let selfToken = operations.selfAuditToken() {
            _ = operations.muteSelfProcess(client, selfToken)
        }
        for prefix in Self.safeTargetOpenMutePrefixes(
            homeDirectories: homeDirectories,
            additionalProtectedPaths: additionalProtectedPaths
        ) {
            _ = operations.muteTargetOpenPrefix(client, prefix)
        }
    }

    /// Filters candidate target-path `AUTH_OPEN` mute prefixes against valid
    /// home directories and resolved credential targets so no protected path
    /// (even in synthetic test fixtures) can ever be hidden from `AUTH_OPEN`.
    static func safeTargetOpenMutePrefixes(
        homeDirectories: [String],
        additionalProtectedPaths: [String] = []
    ) -> [String] {
        let protectedRoots = (homeDirectories + additionalProtectedPaths)
            .compactMap(normalizeProtectedRoot)
        return candidateTargetOpenMutePrefixes.filter { prefix in
            !protectedRoots.contains { root in
                overlaps(prefix: prefix, protectedRoot: root)
            }
        }
    }

    /// Dynamically mutes an unscoped non-agent process for `mutedFileEvents`
    /// after its event has been allowed. Returns `true` if a new kernel mute was
    /// installed.
    mutating func muteUnscopedProcessIfEligible(
        client: OpaquePointer,
        process: es_process_t,
        version: UInt32,
        trackerDegraded: Bool
    ) -> Bool {
        guard !trackerDegraded else { return false }
        let auditToken = process.audit_token
        let pid = Self.pid(of: auditToken)
        guard pid > 0 else { return false }
        let tokenData = Self.tokenData(auditToken)
        if let existing = mutedByPID[pid], existing.tokenData == tokenData {
            // Already muted; this event was already queued before the kernel
            // mute took effect.
            return false
        }
        if mutedByPID[pid] == nil, mutedByPID.count >= capacity {
            // Never evict an actively muted PID without unmuting it in the
            // kernel; fall back to the userspace fast path instead.
            return false
        }
        guard operations.muteProcessFileEvents(client, auditToken, Self.mutedFileEvents) == ES_RETURN_SUCCESS else {
            return false
        }
        let entry = MutedProcess(
            pid: pid,
            pidVersion: Self.pidVersion(of: auditToken),
            auditToken: auditToken,
            tokenData: tokenData,
            parentTokenData: version >= 4 ? Self.tokenData(process.parent_audit_token) : nil,
            responsibleTokenData: version >= 4 ? Self.tokenData(process.responsible_audit_token) : nil
        )
        insert(entry)
        return true
    }

    /// Synchronously unmutes a dynamically muted PID in `AUTH_EXEC` before the
    /// kernel resumes `execve(2)`. Returns `false` if unmuting a muted PID failed.
    mutating func unmuteBeforeExec(client: OpaquePointer, process: es_process_t) -> Bool {
        let auditToken = process.audit_token
        let pid = Self.pid(of: auditToken)
        guard let entry = remove(pid: pid) else { return true }
        let callerTokenData = Self.tokenData(auditToken)
        let currentResult = operations.unmuteProcessFileEvents(client, auditToken, Self.mutedFileEvents)
        if entry.tokenData != callerTokenData {
            // Clear any kernel entry still keyed to a pre-seteuid audit token.
            _ = operations.unmuteProcessFileEvents(client, entry.auditToken, Self.mutedFileEvents)
        }
        return currentResult == ES_RETURN_SUCCESS
    }

    /// Belt-and-suspenders unmute in `NOTIFY_EXEC` in case `AUTH_EXEC` was
    /// suppressed for the caller by macOS's default mute set.
    mutating func unmuteAfterNotifyExecIfNeeded(
        client: OpaquePointer,
        caller: es_process_t,
        target: es_process_t
    ) -> Bool {
        let pid = Self.pid(of: target.audit_token)
        let callerPID = Self.pid(of: caller.audit_token)
        let entry = remove(pid: pid) ?? (callerPID != pid ? remove(pid: callerPID) : nil)
        guard let entry else { return true }
        let targetToken = target.audit_token
        let targetData = Self.tokenData(targetToken)
        let targetResult = operations.unmuteProcessFileEvents(client, targetToken, Self.mutedFileEvents)
        let callerToken = caller.audit_token
        let callerData = Self.tokenData(callerToken)
        if callerData != targetData {
            _ = operations.unmuteProcessFileEvents(client, callerToken, Self.mutedFileEvents)
        }
        if entry.tokenData != targetData && entry.tokenData != callerData {
            _ = operations.unmuteProcessFileEvents(client, entry.auditToken, Self.mutedFileEvents)
        }
        if targetResult != ES_RETURN_SUCCESS && operations.isProcessAlive(pid) {
            return false
        }
        return true
    }

    /// Unmutes any dynamically muted processes whose `parent` or `responsible`
    /// audit token matches a newly tracked agent (and recursively any muted
    /// descendants of those processes). Uses O(1) secondary indices when no
    /// muted children match.
    mutating func unmuteDescendants(
        client: OpaquePointer,
        newlyScopedTokens: Set<Data>
    ) -> DescendantUnmuteResult {
        guard !mutedByPID.isEmpty, !newlyScopedTokens.isEmpty else {
            return DescendantUnmuteResult()
        }
        var result = DescendantUnmuteResult()
        var frontier = newlyScopedTokens
        var visitedTokens = newlyScopedTokens
        while !frontier.isEmpty {
            var matchingPIDs = Set<pid_t>()
            for ancestor in frontier {
                if let children = mutedByParent[ancestor] {
                    matchingPIDs.formUnion(children)
                }
                if let responsibleChildren = mutedByResponsible[ancestor] {
                    matchingPIDs.formUnion(responsibleChildren)
                }
            }
            guard !matchingPIDs.isEmpty else { break }
            var nextFrontier = Set<Data>()
            for pid in matchingPIDs {
                guard let entry = remove(pid: pid) else { continue }
                let status = operations.unmuteProcessFileEvents(client, entry.auditToken, Self.mutedFileEvents)
                if status != ES_RETURN_SUCCESS && operations.isProcessAlive(entry.pid) {
                    result.unmuteFailed = true
                }
                result.promotedTokens.append(entry.tokenData)
                if visitedTokens.insert(entry.tokenData).inserted {
                    nextFrontier.insert(entry.tokenData)
                }
            }
            frontier = nextFrontier
        }
        return result
    }

    /// Clears any stale entry for a newly forked child PID (for example if a
    /// prior PID's `NOTIFY_EXIT` lagged behind PID reuse).
    mutating func clearOnFork(child: es_process_t) {
        let pid = Self.pid(of: child.audit_token)
        _ = remove(pid: pid)
    }

    /// Removes the muted entry for an exiting process when `(pid, pidversion)`
    /// matches, preserving entries if the PID was already reused and remaining
    /// resilient to `seteuid` changes before exit.
    mutating func exit(process: es_process_t) {
        let pid = Self.pid(of: process.audit_token)
        let version = Self.pidVersion(of: process.audit_token)
        guard let existing = mutedByPID[pid], existing.pidVersion == version else { return }
        _ = remove(pid: pid)
    }

    static func pid(of auditToken: audit_token_t) -> pid_t {
        // Stable XNU layout in <mach/message.h>: (auid, euid, egid, ruid, rgid, pid, asid, pidversion).
        pid_t(bitPattern: auditToken.val.5)
    }

    static func pidVersion(of auditToken: audit_token_t) -> Int32 {
        Int32(bitPattern: auditToken.val.7)
    }

    static func tokenData(_ value: audit_token_t) -> Data {
        withUnsafeBytes(of: value) { Data($0) }
    }

    static func currentProcessAuditToken() -> audit_token_t? {
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size)
        let status = withUnsafeMutablePointer(to: &token) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        return status == KERN_SUCCESS ? token : nil
    }

    private mutating func insert(_ entry: MutedProcess) {
        _ = remove(pid: entry.pid)
        mutedByPID[entry.pid] = entry
        if let parent = entry.parentTokenData {
            mutedByParent[parent, default: []].insert(entry.pid)
        }
        if let responsible = entry.responsibleTokenData {
            mutedByResponsible[responsible, default: []].insert(entry.pid)
        }
    }

    @discardableResult
    private mutating func remove(pid: pid_t) -> MutedProcess? {
        guard let entry = mutedByPID.removeValue(forKey: pid) else { return nil }
        if let parent = entry.parentTokenData, var set = mutedByParent[parent] {
            set.remove(pid)
            mutedByParent[parent] = set.isEmpty ? nil : set
        }
        if let responsible = entry.responsibleTokenData, var set = mutedByResponsible[responsible] {
            set.remove(pid)
            mutedByResponsible[responsible] = set.isEmpty ? nil : set
        }
        return entry
    }

    private static func normalizeProtectedRoot(_ path: String) -> String? {
        guard path.hasPrefix("/"), !path.contains("\0") else { return nil }
        var trimmed = path
        while trimmed.count > 1 && trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        guard trimmed != "/" else { return nil }
        let components = trimmed.split(separator: "/", omittingEmptySubsequences: false).dropFirst()
        guard !components.contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) else { return nil }
        return trimmed
    }

    private static func overlaps(prefix: String, protectedRoot: String) -> Bool {
        let lowerPrefix = prefix.lowercased()
        let lowerRootPrefix = (protectedRoot + "/").lowercased()
        return lowerRootPrefix.hasPrefix(lowerPrefix) || lowerPrefix.hasPrefix(lowerRootPrefix)
    }
}
