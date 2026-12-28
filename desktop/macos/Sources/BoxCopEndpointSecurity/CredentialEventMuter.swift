import Foundation
import Darwin
import Darwin.bsm.libbsm
import EndpointSecurity
import BoxCopCore

/// Kernel-level Endpoint Security muting for `CredentialSecurityClient`.
///
/// Reduces serial callback volume from non-agent system churn (such as Spotlight's
/// `mds_stores`/`mdworker_shared`, Time Machine, compilers, and OS framework loads)
/// without weakening credential enforcement for tracked agents or hard/symlink aliases:
///
/// 1. Self-mutes BoxCop's own extension process (`es_mute_process`) at startup.
/// 2. Target-mutes audited, firmlink-free read-only Sealed System Volume subtrees
///    and `/dev/` for `ES_EVENT_TYPE_AUTH_OPEN` only (`ES_MUTE_PATH_TYPE_TARGET_PREFIX`),
///    filtered against `/usr/share/firmlinks`, configured homes, and the exact
///    credential paths enumerated by `CredentialFileIndex` (and reconciled on
///    index refresh).
/// 3. Queries macOS's default mute set (`es_muted_paths_events`) at startup and
///    dynamically mutes eligible unscoped non-agent processes for the six `AUTH_*`
///    file events (`es_mute_process_events`) after allowing their first file event,
///    skipping callers whose `AUTH_EXEC` is default-muted (and disabling dynamic
///    process muting if the default mute set cannot be inspected).
/// 4. Keeps `AUTH_EXEC`, `NOTIFY_EXEC`, `NOTIFY_FORK`, and `NOTIFY_EXIT` unmuted:
///    - `AUTH_EXEC` synchronously clears any dynamic mute on a muted PID before
///      `execve(2)` resumes; failed unmutes retain their recovery record and retry
///      on `NOTIFY_EXEC` and subsequent lifecycle events until confirmed cleared
///      or the exact `(pid, pidversion)` incarnation exits.
///    - Any process becoming scoped reconciles its own mute first and queues
///      bounded post-response unmuting for muted descendants (using O(1) in-place
///      secondary indices to avoid Copy-on-Write stalls).
///    - Sequence gaps trigger bounded reconciliation of all existing dynamic mutes.
///
/// Dynamic per-process muting state is accessed strictly serially on the ES
/// callback thread. Target-path startup/refresh state is coordinated by
/// `CredentialSecurityClient` under its lock and `ClientLifecycle`.
struct CredentialEventMuter {
    struct DefaultAuthExecMutes: Equatable {
        var literals: Set<String> = []
        var prefixes: [String] = []

        func matches(_ executablePath: String) -> Bool {
            if literals.contains(executablePath) { return true }
            return prefixes.contains { executablePath.hasPrefix($0) }
        }
    }

    struct Operations {
        var selfAuditToken: () -> audit_token_t?
        var muteSelfProcess: (OpaquePointer, audit_token_t) -> es_return_t
        var defaultMutedAuthExecPaths: (OpaquePointer) -> DefaultAuthExecMutes?
        var readFirmlinks: () -> [String]?
        var muteTargetOpenPrefix: (OpaquePointer, String) -> es_return_t
        var unmuteTargetOpenPrefix: (OpaquePointer, String) -> es_return_t
        var muteProcessFileEvents: (OpaquePointer, audit_token_t, [es_event_type_t]) -> es_return_t
        var unmuteProcessFileEvents: (OpaquePointer, audit_token_t, [es_event_type_t]) -> es_return_t
        var isProcessIncarnationAlive: (pid_t, Int32) -> Bool

        static let live = Operations(
            selfAuditToken: { CredentialEventMuter.currentProcessAuditToken() },
            muteSelfProcess: { client, auditToken in
                var copy = auditToken
                return es_mute_process(client, &copy)
            },
            defaultMutedAuthExecPaths: { client in
                CredentialEventMuter.queryDefaultMutedAuthExecPaths(client: client)
            },
            readFirmlinks: { CredentialEventMuter.loadSystemFirmlinks() },
            muteTargetOpenPrefix: { client, prefix in
                var event = ES_EVENT_TYPE_AUTH_OPEN
                return prefix.withCString { pointer in
                    es_mute_path_events(client, pointer, ES_MUTE_PATH_TYPE_TARGET_PREFIX, &event, 1)
                }
            },
            unmuteTargetOpenPrefix: { client, prefix in
                var event = ES_EVENT_TYPE_AUTH_OPEN
                return prefix.withCString { pointer in
                    es_unmute_path_events(client, pointer, ES_MUTE_PATH_TYPE_TARGET_PREFIX, &event, 1)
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
            isProcessIncarnationAlive: { pid, pidVersion in
                CredentialEventMuter.isProcessIncarnationAlive(pid: pid, pidVersion: pidVersion)
            }
        )
    }

    struct MutedProcess {
        let pid: pid_t
        var pidVersion: Int32
        let initialTokenData: Data
        /// Every audit token that must be confirmed unmuted before this entry is
        /// cleared (typically one; may hold pre- and post-credential-change tokens).
        var pendingTokens: [audit_token_t]
        var pendingTokenData: [Data]
        let parentTokenData: Data?
        let responsibleTokenData: Data?
        var needsUnmute: Bool
        var promoteToTracker: Bool
    }

    struct DrainResult {
        var promotedTokens: [Data] = []
        var hadFailure = false
        var remainingPendingCount = 0
    }

    /// Audited, firmlink-free read-only Sealed System Volume subtrees plus `devfs`.
    /// Broad prefixes that contain Data-volume firmlinks (`/System/Library/`,
    /// `/usr/share/`) are deliberately excluded; `/usr/share/firmlinks` is also
    /// checked at startup so newly introduced firmlinks are automatically skipped.
    static let candidateTargetOpenMutePrefixes: [String] = [
        "/System/Library/Frameworks/",
        "/System/Library/PrivateFrameworks/",
        "/System/Library/Dyld/",
        "/System/Library/Extensions/",
        "/System/Cryptexes/",
        "/System/DriverKit/",
        "/usr/lib/",
        "/dev/",
    ]

    /// Only file-authorization events are dynamically muted per process.
    /// Execution and lifecycle events (`AUTH_EXEC`, `NOTIFY_EXEC`, `NOTIFY_FORK`,
    /// `NOTIFY_EXIT`) stay unmuted so lineage and in-place `exec` unmuting
    /// remain intact.
    static let mutedFileEvents: [es_event_type_t] = CredentialSecurityClient.authFileEvents

    private static let maxTokensPerEntry = 8

    private let operations: Operations
    private let capacity: Int
    private let maxUnmutesPerCallback: Int
    private var dynamicProcessMutingEnabled: Bool
    private var defaultAuthExecMutes = DefaultAuthExecMutes()
    private var activeTargetOpenMutePrefixes: Set<String> = []
    private var firmlinks: [String]? = []

    private var mutedByPID: [pid_t: MutedProcess] = [:]
    private var mutedByParent: [Data: Set<pid_t>] = [:]
    private var mutedByResponsible: [Data: Set<pid_t>] = [:]
    private var pendingUnmutePIDs: Set<pid_t> = []
    private var pendingUnmuteQueue: [pid_t] = []
    private var pendingUnmuteHead = 0
    private var pendingDescendantAncestors: [Data] = []
    private var pendingDescendantAncestorSet: Set<Data> = []

    init(
        capacity: Int = 32768,
        maxUnmutesPerCallback: Int = 64,
        dynamicProcessMutingEnabled: Bool = false,
        defaultAuthExecMutes: DefaultAuthExecMutes = DefaultAuthExecMutes(),
        operations: Operations = .live
    ) {
        self.capacity = max(0, capacity)
        self.maxUnmutesPerCallback = max(1, maxUnmutesPerCallback)
        self.dynamicProcessMutingEnabled = dynamicProcessMutingEnabled
        self.defaultAuthExecMutes = defaultAuthExecMutes
        self.operations = operations
    }

    var mutedProcessCount: Int { mutedByPID.count }
    var pendingUnmuteCount: Int { pendingUnmutePIDs.count }
    var hasPendingWork: Bool { !pendingUnmutePIDs.isEmpty || !pendingDescendantAncestors.isEmpty }
    var isDynamicProcessMutingEnabled: Bool { dynamicProcessMutingEnabled }
    var activeTargetPrefixes: Set<String> { activeTargetOpenMutePrefixes }

    func isMuted(pid: pid_t) -> Bool {
        mutedByPID[pid] != nil
    }

    /// Configures startup kernel mutes before `es_subscribe`.
    /// Inspects Apple's default `AUTH_EXEC` mute set; if inspection fails,
    /// dynamic per-process muting remains disabled (fail-conservative).
    mutating func configureStartupMutes(
        client: OpaquePointer,
        homeDirectories: [String],
        additionalProtectedPaths: [String] = []
    ) {
        if let selfToken = operations.selfAuditToken() {
            _ = operations.muteSelfProcess(client, selfToken)
        }
        if let defaultMutes = operations.defaultMutedAuthExecPaths(client) {
            defaultAuthExecMutes = defaultMutes
            dynamicProcessMutingEnabled = true
        } else {
            defaultAuthExecMutes = DefaultAuthExecMutes()
            dynamicProcessMutingEnabled = false
        }
        firmlinks = operations.readFirmlinks()
        let safePrefixes = Self.safeTargetOpenMutePrefixes(
            homeDirectories: homeDirectories,
            additionalProtectedPaths: additionalProtectedPaths,
            firmlinks: firmlinks
        )
        activeTargetOpenMutePrefixes.removeAll()
        for prefix in safePrefixes {
            if operations.muteTargetOpenPrefix(client, prefix) == ES_RETURN_SUCCESS {
                activeTargetOpenMutePrefixes.insert(prefix)
            }
        }
    }

    /// Returns any currently active target-path `AUTH_OPEN` mute prefixes that
    /// now overlap `homeDirectories`, `additionalProtectedPaths`, or firmlinks.
    func overlappingActiveTargetOpenPrefixes(
        homeDirectories: [String],
        additionalProtectedPaths: [String]
    ) -> [String] {
        guard !activeTargetOpenMutePrefixes.isEmpty else { return [] }
        let safe = Set(Self.safeTargetOpenMutePrefixes(
            homeDirectories: homeDirectories,
            additionalProtectedPaths: additionalProtectedPaths,
            firmlinks: firmlinks
        ))
        return activeTargetOpenMutePrefixes.filter { !safe.contains($0) }.sorted()
    }

    /// Calls `unmuteTargetOpenPrefix` for `prefixes` without mutating self (so
    /// callers can invoke kernel unmute outside locks) and returns the prefixes
    /// that succeeded along with whether all succeeded.
    func unmuteTargetOpenPrefixes(
        client: OpaquePointer,
        prefixes: [String]
    ) -> (unmuted: [String], allSucceeded: Bool) {
        var unmuted: [String] = []
        var allSucceeded = true
        for prefix in prefixes {
            if operations.unmuteTargetOpenPrefix(client, prefix) == ES_RETURN_SUCCESS {
                unmuted.append(prefix)
            } else {
                allSucceeded = false
            }
        }
        return (unmuted, allSucceeded)
    }

    mutating func recordTargetOpenPrefixesUnmuted(_ prefixes: [String]) {
        for prefix in prefixes {
            activeTargetOpenMutePrefixes.remove(prefix)
        }
    }

    /// Convenience single-threaded reconciliation helper (used in unit tests).
    mutating func reconcileTargetOpenMutes(
        client: OpaquePointer,
        homeDirectories: [String],
        additionalProtectedPaths: [String]
    ) -> Bool {
        let overlapping = overlappingActiveTargetOpenPrefixes(
            homeDirectories: homeDirectories,
            additionalProtectedPaths: additionalProtectedPaths
        )
        guard !overlapping.isEmpty else { return true }
        let outcome = unmuteTargetOpenPrefixes(client: client, prefixes: overlapping)
        recordTargetOpenPrefixesUnmuted(outcome.unmuted)
        return outcome.allSucceeded
    }

    /// Filters candidate target-path `AUTH_OPEN` mute prefixes against valid
    /// home directories, resolved credential paths, and system firmlinks.
    /// When `firmlinks` is `nil` (unreadable), skips all SSV prefixes and only
    /// considers `/dev/`.
    static func safeTargetOpenMutePrefixes(
        homeDirectories: [String],
        additionalProtectedPaths: [String] = [],
        firmlinks: [String]? = []
    ) -> [String] {
        let candidates = firmlinks == nil ? ["/dev/"] : candidateTargetOpenMutePrefixes
        let excludedRoots = (homeDirectories + additionalProtectedPaths + (firmlinks ?? []))
            .compactMap(normalizeProtectedRoot)
        return candidates.filter { prefix in
            !excludedRoots.contains { root in
                overlaps(prefix: prefix, protectedRoot: root)
            }
        }
    }

    /// Dynamically mutes an eligible unscoped non-agent process for
    /// `mutedFileEvents` after its file event has been allowed.
    mutating func muteUnscopedProcessIfEligible(
        client: OpaquePointer,
        process: es_process_t,
        version: UInt32,
        lineageOrMuteUncertain: Bool
    ) -> Bool {
        guard dynamicProcessMutingEnabled, !lineageOrMuteUncertain else { return false }
        let executableFile = process.executable.pointee
        guard !executableFile.path_truncated else { return false }
        let executablePath = EndpointSecurityText.decode(executableFile.path)
        guard !executablePath.isEmpty, !defaultAuthExecMutes.matches(executablePath) else { return false }

        let auditToken = process.audit_token
        let pid = Self.pid(of: auditToken)
        guard pid > 0 else { return false }
        let tokenData = Self.tokenData(auditToken)
        if let existing = mutedByPID[pid] {
            if existing.needsUnmute {
                // Never re-mute a PID with an outstanding unmute obligation.
                return false
            }
            if existing.pendingTokenData.contains(tokenData) {
                // Already muted; this event was already queued before the kernel
                // mute took effect.
                return false
            }
        } else if mutedByPID.count >= capacity {
            // Never evict an actively muted PID without unmuting it in the
            // kernel; fall back to the userspace fast path instead.
            return false
        }
        guard operations.muteProcessFileEvents(client, auditToken, Self.mutedFileEvents) == ES_RETURN_SUCCESS else {
            return false
        }
        let pidVersion = Self.pidVersion(of: auditToken)
        if var existing = mutedByPID[pid], existing.pidVersion == pidVersion {
            // Same incarnation with an updated audit token (e.g. credential change):
            // preserve prior muted tokens so unmuting clears every token we muted.
            appendToken(&existing, auditToken: auditToken, tokenData: tokenData)
            mutedByPID[pid] = existing
            return true
        }
        let entry = MutedProcess(
            pid: pid,
            pidVersion: pidVersion,
            initialTokenData: tokenData,
            pendingTokens: [auditToken],
            pendingTokenData: [tokenData],
            parentTokenData: version >= 4 ? Self.tokenData(process.parent_audit_token) : nil,
            responsibleTokenData: version >= 4 ? Self.tokenData(process.responsible_audit_token) : nil,
            needsUnmute: false,
            promoteToTracker: false
        )
        insert(entry)
        return true
    }

    /// Synchronously unmutes a dynamically muted PID in `AUTH_EXEC` before the
    /// kernel resumes `execve(2)`. Retains the entry in `pendingUnmutePIDs` if
    /// any kernel unmute fails while the incarnation is alive.
    mutating func unmuteBeforeExec(client: OpaquePointer, process: es_process_t) -> Bool {
        let auditToken = process.audit_token
        let pid = Self.pid(of: auditToken)
        guard mutedByPID[pid] != nil else { return true }
        return attemptUnmute(client: client, pid: pid, additionalTokens: [auditToken], updatedPIDVersion: nil)
    }

    /// Retries any retained unmute from a failed `AUTH_EXEC` or acts as a
    /// fallback if `AUTH_EXEC` was suppressed for the caller. Updates the stored
    /// `pidVersion` to `target`'s post-exec incarnation before liveness checks.
    mutating func unmuteAfterNotifyExecIfNeeded(
        client: OpaquePointer,
        caller: es_process_t,
        target: es_process_t
    ) -> Bool {
        let targetPID = Self.pid(of: target.audit_token)
        let callerPID = Self.pid(of: caller.audit_token)
        let targetVersion = Self.pidVersion(of: target.audit_token)
        var ok = true
        if mutedByPID[targetPID] != nil {
            if !attemptUnmute(
                client: client,
                pid: targetPID,
                additionalTokens: [target.audit_token, caller.audit_token],
                updatedPIDVersion: targetVersion
            ) {
                ok = false
            }
        }
        if callerPID != targetPID, mutedByPID[callerPID] != nil {
            if !attemptUnmute(
                client: client,
                pid: callerPID,
                additionalTokens: [caller.audit_token],
                updatedPIDVersion: nil
            ) {
                ok = false
            }
        }
        return ok
    }

    /// Ensures a newly or currently scoped process is never left kernel-muted.
    mutating func unmuteScopedProcessIfMuted(client: OpaquePointer, process: es_process_t) -> Bool {
        let auditToken = process.audit_token
        let pid = Self.pid(of: auditToken)
        guard mutedByPID[pid] != nil else { return true }
        return attemptUnmute(
            client: client,
            pid: pid,
            additionalTokens: [auditToken],
            updatedPIDVersion: Self.pidVersion(of: auditToken)
        )
    }

    /// Queues newly scoped ancestor tokens so any muted children/grandchildren
    /// indexed under those tokens are unmuted and promoted in bounded batches
    /// after the current authorization response has been sent.
    mutating func enqueueDescendants(newlyScopedTokens: [Data]) {
        guard !mutedByPID.isEmpty else { return }
        for ancestor in newlyScopedTokens where pendingDescendantAncestorSet.insert(ancestor).inserted {
            pendingDescendantAncestors.append(ancestor)
        }
    }

    /// Marks every currently muted PID for bounded unmute reconciliation after a
    /// lifecycle event loss (sequence gap), without falsely promoting unrelated
    /// non-agent processes into `CredentialProcessTracker`.
    mutating func markAllMutedForReconciliation() {
        for pid in Array(mutedByPID.keys) {
            mutedByPID[pid]?.needsUnmute = true
            enqueuePendingUnmute(pid)
        }
    }

    /// Drains queued descendant lookups and pending unmutes in bounded FIFO work
    /// per callback (using O(1) in-place index removal so large sibling fan-outs
    /// never trigger quadratic Copy-on-Write stalls and failed entries rotate to
    /// the back instead of starving other PIDs).
    mutating func drainPendingWork(
        client: OpaquePointer,
        maxUnmutes: Int? = nil,
        skipPIDs: Set<pid_t> = []
    ) -> DrainResult {
        let budget = max(1, maxUnmutes ?? maxUnmutesPerCallback)
        var result = DrainResult()

        // Resolve queued descendant buckets in O(k) total with zero CoW copies.
        var cursor = 0
        while cursor < pendingDescendantAncestors.count {
            let ancestor = pendingDescendantAncestors[cursor]
            cursor += 1
            pendingDescendantAncestorSet.remove(ancestor)

            var matchedPIDs = Set<pid_t>()
            if let children = mutedByParent.removeValue(forKey: ancestor) {
                matchedPIDs.formUnion(children)
            }
            if let responsibleChildren = mutedByResponsible.removeValue(forKey: ancestor) {
                matchedPIDs.formUnion(responsibleChildren)
            }
            for pid in matchedPIDs {
                guard var entry = mutedByPID[pid] else { continue }
                let wasMarkedPromote = entry.promoteToTracker
                entry.needsUnmute = true
                entry.promoteToTracker = true
                mutedByPID[pid] = entry
                enqueuePendingUnmute(pid)
                if !wasMarkedPromote {
                    result.promotedTokens.append(entry.initialTokenData)
                    if pendingDescendantAncestorSet.insert(entry.initialTokenData).inserted {
                        pendingDescendantAncestors.append(entry.initialTokenData)
                    }
                }
            }
        }
        if cursor > 0 {
            pendingDescendantAncestors.removeAll(keepingCapacity: false)
        }

        // Unmute at most `budget` pending PIDs in fair FIFO order, deferring any
        // PID already attempted and failed in this same callback to the next event.
        var deferred: [pid_t] = []
        var attempts = 0
        while attempts < budget, let pid = dequeuePendingUnmute() {
            guard mutedByPID[pid] != nil else { continue }
            if skipPIDs.contains(pid) {
                deferred.append(pid)
                continue
            }
            attempts += 1
            if !attemptUnmute(client: client, pid: pid, additionalTokens: [], updatedPIDVersion: nil) {
                result.hadFailure = true
            }
        }
        for pid in deferred {
            enqueuePendingUnmute(pid)
        }
        result.remainingPendingCount = pendingUnmutePIDs.count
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
        audit_token_to_pid(auditToken)
    }

    static func pidVersion(of auditToken: audit_token_t) -> Int32 {
        audit_token_to_pidversion(auditToken)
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

    static func isProcessIncarnationAlive(pid: pid_t, pidVersion: Int32) -> Bool {
        guard pid > 0 else { return false }
        if kill(pid, 0) != 0 && errno == ESRCH {
            return false
        }
        var task: mach_port_name_t = 0
        guard task_name_for_pid(mach_task_self_, pid, &task) == KERN_SUCCESS else {
            // Fail-conservative: if we cannot inspect the live PID's audit token,
            // assume the original incarnation may still be running.
            return true
        }
        defer { mach_port_deallocate(mach_task_self_, task) }
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size)
        let status = withUnsafeMutablePointer(to: &token) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(task, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        guard status == KERN_SUCCESS else { return true }
        return audit_token_to_pid(token) == pid && audit_token_to_pidversion(token) == pidVersion
    }

    static func queryDefaultMutedAuthExecPaths(client: OpaquePointer) -> DefaultAuthExecMutes? {
        // Apple's ESClient.h annotates the out-param as `es_muted_paths_t *_Nonnull *_Nullable`
        // (reversed nullability); rebind a nil-initialized optional slot so a NULL write stays safe.
        var rawOut: UnsafeMutablePointer<es_muted_paths_t>?
        let status = withUnsafeMutablePointer(to: &rawOut) { optionalPtr in
            optionalPtr.withMemoryRebound(to: UnsafeMutablePointer<es_muted_paths_t>.self, capacity: 1) { nonNullPtr in
                es_muted_paths_events(client, nonNullPtr)
            }
        }
        guard status == ES_RETURN_SUCCESS, let mutedPaths = rawOut else {
            return nil
        }
        defer { es_release_muted_paths(mutedPaths) }
        var result = DefaultAuthExecMutes()
        let count = mutedPaths.pointee.count
        guard count > 0, let entries = mutedPaths.pointee.paths else { return result }
        for index in 0..<count {
            let entry = entries[index]
            guard entry.type == ES_MUTE_PATH_TYPE_LITERAL || entry.type == ES_MUTE_PATH_TYPE_PREFIX else {
                continue
            }
            let eventCount = entry.event_count
            var mutesAuthExec = false
            if eventCount == 0 {
                mutesAuthExec = true
            } else if let events = entry.events {
                for eventIndex in 0..<eventCount where events[eventIndex] == ES_EVENT_TYPE_AUTH_EXEC {
                    mutesAuthExec = true
                    break
                }
            }
            guard mutesAuthExec else { continue }
            let path = EndpointSecurityText.decode(entry.path)
            guard !path.isEmpty else { continue }
            if entry.type == ES_MUTE_PATH_TYPE_LITERAL {
                result.literals.insert(path)
            } else {
                result.prefixes.append(path)
            }
        }
        return result
    }

    static func loadSystemFirmlinks(from path: String = "/usr/share/firmlinks") -> [String]? {
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return nil }
        return parseFirmlinks(text)
    }

    static func parseFirmlinks(_ text: String) -> [String] {
        var paths: [String] = []
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#") else { continue }
            if let first = line.split(whereSeparator: \.isWhitespace).first {
                paths.append(String(first))
            }
        }
        return paths
    }

    private mutating func attemptUnmute(
        client: OpaquePointer,
        pid: pid_t,
        additionalTokens: [audit_token_t],
        updatedPIDVersion: Int32?
    ) -> Bool {
        guard var entry = mutedByPID[pid] else {
            pendingUnmutePIDs.remove(pid)
            return true
        }
        if let updatedPIDVersion {
            entry.pidVersion = updatedPIDVersion
        }
        for tok in additionalTokens {
            appendToken(&entry, auditToken: tok, tokenData: Self.tokenData(tok))
        }
        var remainingTokens: [audit_token_t] = []
        var remainingData: [Data] = []
        for (tok, data) in zip(entry.pendingTokens, entry.pendingTokenData) {
            if operations.unmuteProcessFileEvents(client, tok, Self.mutedFileEvents) != ES_RETURN_SUCCESS {
                remainingTokens.append(tok)
                remainingData.append(data)
            }
        }
        if remainingTokens.isEmpty {
            _ = remove(pid: pid)
            return true
        }
        if !operations.isProcessIncarnationAlive(entry.pid, entry.pidVersion) {
            // The kernel automatically unmutes exited processes; this incarnation is gone.
            _ = remove(pid: pid)
            return true
        }
        entry.pendingTokens = remainingTokens
        entry.pendingTokenData = remainingData
        entry.needsUnmute = true
        mutedByPID[pid] = entry
        enqueuePendingUnmute(pid)
        return false
    }

    private mutating func enqueuePendingUnmute(_ pid: pid_t) {
        if pendingUnmutePIDs.insert(pid).inserted {
            pendingUnmuteQueue.append(pid)
        }
    }

    private mutating func dequeuePendingUnmute() -> pid_t? {
        while pendingUnmuteHead < pendingUnmuteQueue.count {
            let pid = pendingUnmuteQueue[pendingUnmuteHead]
            pendingUnmuteHead += 1
            if pendingUnmuteHead >= 64 && pendingUnmuteHead * 2 >= pendingUnmuteQueue.count {
                pendingUnmuteQueue.removeFirst(pendingUnmuteHead)
                pendingUnmuteHead = 0
            }
            if pendingUnmutePIDs.remove(pid) != nil {
                return pid
            }
        }
        pendingUnmuteQueue.removeAll(keepingCapacity: false)
        pendingUnmuteHead = 0
        return nil
    }

    private func appendToken(_ entry: inout MutedProcess, auditToken: audit_token_t, tokenData: Data) {
        guard !entry.pendingTokenData.contains(tokenData) else { return }
        if entry.pendingTokens.count < Self.maxTokensPerEntry {
            entry.pendingTokens.append(auditToken)
            entry.pendingTokenData.append(tokenData)
        } else {
            entry.pendingTokens[entry.pendingTokens.count - 1] = auditToken
            entry.pendingTokenData[entry.pendingTokenData.count - 1] = tokenData
        }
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
        if entry.needsUnmute {
            enqueuePendingUnmute(entry.pid)
        }
    }

    @discardableResult
    private mutating func remove(pid: pid_t) -> MutedProcess? {
        pendingUnmutePIDs.remove(pid)
        guard let entry = mutedByPID.removeValue(forKey: pid) else { return nil }
        Self.removeFromIndex(&mutedByParent, key: entry.parentTokenData, pid: pid)
        Self.removeFromIndex(&mutedByResponsible, key: entry.responsibleTokenData, pid: pid)
        return entry
    }

    /// Mutates the bucket `Set` in place via dictionary `_modify` subscript so
    /// removing one sibling among thousands never triggers Copy-on-Write.
    private static func removeFromIndex(_ index: inout [Data: Set<pid_t>], key: Data?, pid: pid_t) {
        guard let key else { return }
        index[key]?.remove(pid)
        if index[key]?.isEmpty == true {
            index.removeValue(forKey: key)
        }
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
