import Foundation
import Darwin
import EndpointSecurity
import BoxCopCore

/// Lifecycle is serialized by the extension control queue. ES callbacks are serial.
public final class CredentialSecurityClient {
    public enum StartError: Error {
        case create(es_new_client_result_t)
        case subscribe(es_return_t)
    }
    static let authFileEvents: [es_event_type_t] = [
        ES_EVENT_TYPE_AUTH_OPEN,
        ES_EVENT_TYPE_AUTH_CLONE,
        ES_EVENT_TYPE_AUTH_RENAME,
        ES_EVENT_TYPE_AUTH_LINK,
        ES_EVENT_TYPE_AUTH_COPYFILE,
        ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
    ]
    static let subscribedEvents: [es_event_type_t] = authFileEvents + [
        ES_EVENT_TYPE_AUTH_EXEC,
        ES_EVENT_TYPE_NOTIFY_EXEC,
        ES_EVENT_TYPE_NOTIFY_FORK,
        ES_EVENT_TYPE_NOTIFY_EXIT,
    ]

    typealias FlagsResponder = (OpaquePointer, UnsafePointer<es_message_t>, UInt32, Bool) -> es_respond_result_t
    typealias AuthResponder = (OpaquePointer, UnsafePointer<es_message_t>, es_auth_result_t, Bool) -> es_respond_result_t

    private let lifecycle = ClientLifecycle()
    private let lock = NSLock()
    private var report = CredentialProtectionStatus(state: "active", detail: "Protecting recognized signed agents and tracked descendants. Restart agents after enabling protection.")
    private var tracker = CredentialProcessTracker()
    private var muter: CredentialEventMuter
    private var muterDegraded = false
    private var sequence: UInt64?
    private var degradedRecorded = false
    private var exceptions = CredentialExceptions()
    private let homes: [String]
    private var index: CredentialFileIndex.Snapshot
    private let policy: CredentialProtectionPolicy
    private let respondFlags: FlagsResponder
    private let respondAuth: AuthResponder

    public init(homeDirectories: [String]) throws {
        homes = homeDirectories
        index = CredentialFileIndex.loadSnapshot(homes: homeDirectories)
        policy = CredentialProtectionPolicy(homeDirectories: homeDirectories)
        muter = CredentialEventMuter()
        respondFlags = { es_respond_flags_result($0, $1, $2, $3) }
        respondAuth = { es_respond_auth_result($0, $1, $2, $3) }
        let lifecycle = self.lifecycle
        var created: OpaquePointer?
        let result = es_new_client(&created) { [weak self, lifecycle] client, message in
            guard lifecycle.beginCallback() else { return }
            // Keep `owner` alive until after `endCallback()` so releasing the last
            // reference here cannot run `deinit` while `inFlight` is still true.
            let owner = self
            do {
                defer { lifecycle.endCallback() }
                guard let owner else {
                    Self.respondAllowForUnhandledAuth(client, message)
                    return
                }
                owner.handle(client, message)
            }
            withExtendedLifetime(owner) {}
        }
        guard result == ES_NEW_CLIENT_RESULT_SUCCESS, let created else {
            throw StartError.create(result)
        }
        lifecycle.attach(created)
        muter.configureStartupMutes(
            client: created,
            homeDirectories: homeDirectories,
            additionalProtectedPaths: CredentialFileIndex.resolvedProtectedPaths(homes: homeDirectories)
        )
        var events = Self.subscribedEvents
        let subscribed = es_subscribe(created, &events, UInt32(events.count))
        guard subscribed == ES_RETURN_SUCCESS else {
            lifecycle.stop()
            throw StartError.subscribe(subscribed)
        }
    }

    /// Test-only initializer that exercises `handle(_:_:)` without creating a
    /// live kernel Endpoint Security client.
    init(
        forTestingHomeDirectories homeDirectories: [String],
        index: CredentialFileIndex.Snapshot? = nil,
        trackerCapacity: Int = 32768,
        muter: CredentialEventMuter = CredentialEventMuter(),
        respondFlags: @escaping FlagsResponder,
        respondAuth: @escaping AuthResponder
    ) {
        homes = homeDirectories
        self.index = index ?? CredentialFileIndex.loadSnapshot(homes: homeDirectories)
        policy = CredentialProtectionPolicy(homeDirectories: homeDirectories)
        tracker = CredentialProcessTracker(capacity: trackerCapacity)
        self.muter = muter
        self.respondFlags = respondFlags
        self.respondAuth = respondAuth
    }

    public func refreshFileIndex() {
        let updated = CredentialFileIndex.loadSnapshot(homes: homes)
        lock.withLock { index = updated }
    }

    public func status() -> CredentialProtectionStatus {
        lock.withLock { report }
    }

    public func allowTemporarily(_ id: UUID) -> Bool {
        lock.withLock { exceptions.approve(id) }
    }

    public func stop() {
        lifecycle.stop()
    }

    private func token(_ value: audit_token_t) -> Data {
        CredentialEventMuter.tokenData(value)
    }
    private func text(_ value: es_string_token_t) -> String {
        EndpointSecurityText.decode(value)
    }
    private func resolveScope(
        client: OpaquePointer,
        process: es_process_t,
        version: UInt32,
        alreadyTracked: Bool? = nil
    ) -> CredentialProtectionPolicy.Scope {
        // These pairs were verified from installed Developer ID apps. A name/path
        // alone never establishes identity. ES supplies kernel-validated signing data.
        // Skip decoding team/signing strings when CS_VALID is unset or CS_ADHOC is set.
        let processToken = token(process.audit_token)
        let wasTracked = alreadyTracked ?? tracker.contains(processToken)
        let flags = process.codesigning_flags
        let trusted = (flags & 0x1 != 0 && flags & 0x2 == 0)
            && CredentialAgentIdentity.recognized(team: text(process.team_id), identifier: text(process.signing_id), flags: flags)
        let resolved = tracker.scope(
            token: processToken,
            parent: version >= 4 ? token(process.parent_audit_token) : nil,
            responsible: version >= 4 ? token(process.responsible_audit_token) : nil,
            trustedAgent: trusted
        )
        if !wasTracked && (resolved == .agent || resolved == .installer) {
            let unmuted = muter.unmuteDescendants(client: client, newlyScopedTokens: [processToken])
            for promoted in unmuted.promotedTokens {
                _ = tracker.scope(token: promoted, parent: nil, responsible: nil, trustedAgent: true)
            }
            if unmuted.unmuteFailed {
                muterDegraded = true
            }
        }
        return resolved
    }
    func handle(_ client: OpaquePointer, _ pointer: UnsafePointer<es_message_t>) {
        let message = pointer.pointee
        if message.version >= 4 {
            if let previous = sequence, message.global_seq_num != previous &+ 1 { tracker.lostEvents() }
            sequence = message.global_seq_num
        } else { tracker.lostEvents() }
        let current = resolveScope(client: client, process: message.process.pointee, version: message.version)
        switch message.event_type {
        case ES_EVENT_TYPE_AUTH_EXEC:
            // Unmute any dynamically muted PID synchronously BEFORE allowing execve(2)
            // to resume, so an in-place exec into a recognized agent can never inherit
            // a muted file-event state. Never cache AUTH_EXEC.
            let unmuted = muter.unmuteBeforeExec(client: client, process: message.process.pointee)
            let result = respondAuth(client, pointer, ES_AUTH_RESULT_ALLOW, false)
            recordResponseFailureIfNeeded(result)
            if !unmuted {
                muterDegraded = true
            }
        case ES_EVENT_TYPE_NOTIFY_EXEC:
            let caller = message.process.pointee
            let target = message.event.exec.target.pointee
            if !muter.unmuteAfterNotifyExecIfNeeded(client: client, caller: caller, target: target) {
                muterDegraded = true
            }
            let targetToken = token(target.audit_token)
            let wasTracked = tracker.contains(targetToken)
            // Preserve scope across exec even when audit-token credentials change.
            _ = tracker.scope(token: targetToken, parent: token(caller.audit_token), responsible: nil, trustedAgent: false)
            _ = resolveScope(client: client, process: target, version: message.version, alreadyTracked: wasTracked)
        case ES_EVENT_TYPE_NOTIFY_FORK:
            let child = message.event.fork.child.pointee
            muter.clearOnFork(child: child)
            tracker.fork(parent: token(message.process.pointee.audit_token), child: token(child.audit_token))
        case ES_EVENT_TYPE_NOTIFY_EXIT:
            let proc = message.process.pointee
            tracker.exit(token: token(proc.audit_token))
            muter.exit(process: proc)
        case ES_EVENT_TYPE_AUTH_OPEN:
            let event = message.event.open
            let scoped = current == .agent || current == .installer
            let reads = event.fflag & Int32(FREAD) != 0
            // Fast path: non-agent or write-only opens skip path decoding, policy evaluation, and locking.
            if !scoped || !reads {
                let result = respondFlags(client, pointer, UInt32.max, false)
                recordResponseFailureIfNeeded(result)
                if !scoped {
                    _ = muter.muteUnscopedProcessIfEligible(
                        client: client,
                        process: message.process.pointee,
                        version: message.version,
                        trackerDegraded: tracker.degraded || muterDegraded || degradedRecorded
                    )
                }
                break
            }
            let file = event.file.pointee
            let request = CredentialFileAuthRequest(
                operation: "open",
                includeAncestors: false,
                candidates: [CredentialFileCandidate(file)],
                hasUnknownDestination: false
            )
            evaluateAndRespond(request, scope: current, message: message) { denied in
                respondFlags(client, pointer, denied ? 0 : UInt32.max, false)
            }
        case ES_EVENT_TYPE_AUTH_CLONE,
             ES_EVENT_TYPE_AUTH_RENAME,
             ES_EVENT_TYPE_AUTH_LINK,
             ES_EVENT_TYPE_AUTH_COPYFILE,
             ES_EVENT_TYPE_AUTH_EXCHANGEDATA:
            let scoped = current == .agent || current == .installer
            // Fast path: unscoped processes skip path decoding, policy evaluation, and locking.
            if !scoped {
                let result = respondAuth(client, pointer, ES_AUTH_RESULT_ALLOW, false)
                recordResponseFailureIfNeeded(result)
                _ = muter.muteUnscopedProcessIfEligible(
                    client: client,
                    process: message.process.pointee,
                    version: message.version,
                    trackerDegraded: tracker.degraded || muterDegraded || degradedRecorded
                )
                break
            }
            guard let request = Self.fileAuthRequest(for: message) else {
                let result = respondAuth(client, pointer, ES_AUTH_RESULT_ALLOW, false)
                recordResponseFailureIfNeeded(result)
                break
            }
            evaluateAndRespond(request, scope: current, message: message) { denied in
                respondAuth(client, pointer, denied ? ES_AUTH_RESULT_DENY : ES_AUTH_RESULT_ALLOW, false)
            }
        default:
            Self.respondAllowForUnhandledAuth(client, pointer)
        }
        if (tracker.degraded || muterDegraded) && !degradedRecorded {
            markDegraded()
        }
    }

    private func markDegraded() {
        lock.withLock { markDegradedLocked() }
        degradedRecorded = true
    }

    private func evaluateAndRespond(
        _ request: CredentialFileAuthRequest,
        scope: CredentialProtectionPolicy.Scope,
        message: es_message_t,
        respond: (Bool) -> es_respond_result_t
    ) {
        let processToken = token(message.process.pointee.audit_token)
        let pathDecisions = request.candidates.map {
            policy.evaluate(
                path: $0.path,
                truncated: $0.truncated,
                reads: true,
                scope: scope,
                includeAncestors: request.includeAncestors
            )
        }
        let outcome = lock.withLock {
            Self.resolveOutcome(
                request: request,
                pathDecisions: pathDecisions,
                scope: scope,
                processToken: processToken,
                index: index,
                exceptions: exceptions
            )
        }
        let denied: Bool
        if case .deny = outcome { denied = true } else { denied = false }
        // Respond before taking the reporting lock. No I/O, inference or IPC.
        let result = respond(denied)
        guard result != ES_RESPOND_RESULT_SUCCESS || outcome != .allow else { return }
        var degraded = false
        lock.withLock {
            if result != ES_RESPOND_RESULT_SUCCESS {
                report.responseFailures &+= 1
                markDegradedLocked()
                degraded = true
            }
            switch outcome {
            case .allow:
                break
            case let .unresolved(path):
                report.unresolved &+= 1
                report.lastUnresolvedPath = String(path.prefix(1024))
                markDegradedLocked()
                degraded = true
            case let .deny(category, fileID, allowable):
                if result == ES_RESPOND_RESULT_SUCCESS {
                    report.blocked &+= 1
                    let event = CredentialBlockEvent(
                        process: String(text(message.process.pointee.executable.pointee.path).suffix(512)),
                        credential: category,
                        operation: request.operation,
                        allowable: allowable
                    )
                    report.events.append(event)
                    if allowable {
                        let access = CredentialExceptions.Access(
                            process: processToken,
                            device: fileID.device,
                            inode: fileID.inode,
                            operation: request.operation
                        )
                        exceptions.record(event.id, access: access)
                    }
                    if report.events.count > 50 { report.events.removeFirst() }
                }
            }
        }
        if degraded { degradedRecorded = true }
    }

    private func recordResponseFailureIfNeeded(_ result: es_respond_result_t) {
        guard result != ES_RESPOND_RESULT_SUCCESS else { return }
        lock.withLock {
            report.responseFailures &+= 1
            markDegradedLocked()
        }
        degradedRecorded = true
    }

    static func fileAuthRequest(for message: es_message_t) -> CredentialFileAuthRequest? {
        switch message.event_type {
        case ES_EVENT_TYPE_AUTH_OPEN:
            return CredentialFileAuthRequest(
                operation: "open",
                includeAncestors: false,
                candidates: [CredentialFileCandidate(message.event.open.file.pointee)],
                hasUnknownDestination: false
            )
        case ES_EVENT_TYPE_AUTH_CLONE:
            return CredentialFileAuthRequest(
                operation: "clone",
                includeAncestors: true,
                candidates: [CredentialFileCandidate(message.event.clone.source.pointee)],
                hasUnknownDestination: false
            )
        case ES_EVENT_TYPE_AUTH_RENAME:
            let event = message.event.rename
            switch event.destination_type {
            case ES_DESTINATION_TYPE_EXISTING_FILE:
                // es_event_rename_t does not expose renameatx_np flags (such as RENAME_SWAP),
                // which swaps existing_file into source's path. Inspect both operands.
                return CredentialFileAuthRequest(
                    operation: "rename",
                    includeAncestors: true,
                    candidates: [
                        CredentialFileCandidate(event.source.pointee),
                        CredentialFileCandidate(event.destination.existing_file.pointee),
                    ],
                    hasUnknownDestination: false
                )
            case ES_DESTINATION_TYPE_NEW_PATH:
                return CredentialFileAuthRequest(
                    operation: "rename",
                    includeAncestors: true,
                    candidates: [CredentialFileCandidate(event.source.pointee)],
                    hasUnknownDestination: false
                )
            default:
                return CredentialFileAuthRequest(
                    operation: "rename",
                    includeAncestors: true,
                    candidates: [CredentialFileCandidate(event.source.pointee)],
                    hasUnknownDestination: true
                )
            }
        case ES_EVENT_TYPE_AUTH_LINK:
            return CredentialFileAuthRequest(
                operation: "link",
                includeAncestors: true,
                candidates: [CredentialFileCandidate(message.event.link.source.pointee)],
                hasUnknownDestination: false
            )
        case ES_EVENT_TYPE_AUTH_COPYFILE:
            return CredentialFileAuthRequest(
                operation: "copyfile",
                includeAncestors: true,
                candidates: [CredentialFileCandidate(message.event.copyfile.source.pointee)],
                hasUnknownDestination: false
            )
        case ES_EVENT_TYPE_AUTH_EXCHANGEDATA:
            let event = message.event.exchangedata
            return CredentialFileAuthRequest(
                operation: "exchangedata",
                includeAncestors: true,
                candidates: [
                    CredentialFileCandidate(event.file1.pointee),
                    CredentialFileCandidate(event.file2.pointee),
                ],
                hasUnknownDestination: false
            )
        default:
            return nil
        }
    }

    static func evaluate(
        request: CredentialFileAuthRequest,
        policy: CredentialProtectionPolicy,
        scope: CredentialProtectionPolicy.Scope,
        processToken: Data,
        index: CredentialFileIndex.Snapshot,
        exceptions: CredentialExceptions
    ) -> CredentialFileAuthOutcome {
        guard scope == .agent || scope == .installer else { return .allow }
        let pathDecisions = request.candidates.map {
            policy.evaluate(
                path: $0.path,
                truncated: $0.truncated,
                reads: true,
                scope: scope,
                includeAncestors: request.includeAncestors
            )
        }
        return resolveOutcome(
            request: request,
            pathDecisions: pathDecisions,
            scope: scope,
            processToken: processToken,
            index: index,
            exceptions: exceptions
        )
    }

    private static func resolveOutcome(
        request: CredentialFileAuthRequest,
        pathDecisions: [CredentialProtectionPolicy.Decision],
        scope: CredentialProtectionPolicy.Scope,
        processToken: Data,
        index: CredentialFileIndex.Snapshot,
        exceptions: CredentialExceptions
    ) -> CredentialFileAuthOutcome {
        var firstUnresolved: String?
        let scoped = scope == .agent || scope == .installer
        for (candidate, initial) in zip(request.candidates, pathDecisions) {
            var decision = initial
            if scoped {
                if let category = index.files[candidate.fileID] {
                    decision = .deny(category)
                } else if request.includeAncestors, let category = index.directories[candidate.fileID] {
                    decision = .deny(category)
                }
            }
            switch decision {
            case let .deny(category):
                // Temporary 5-minute exceptions are limited to direct read opens of
                // non-directory files. Copy/clone/link/rename/exchange and directory
                // operations can move or duplicate credentials outside protected paths
                // permanently, outliving the exception window.
                let allowable = request.operation == "open" && !candidate.isDirectory
                if allowable {
                    let access = CredentialExceptions.Access(
                        process: processToken,
                        device: candidate.fileID.device,
                        inode: candidate.fileID.inode,
                        operation: request.operation
                    )
                    if exceptions.allows(access) {
                        continue
                    }
                }
                return .deny(category: category, fileID: candidate.fileID, allowable: allowable)
            case .unresolvedPath:
                if firstUnresolved == nil { firstUnresolved = candidate.path }
            case .allow:
                break
            }
        }
        if let path = firstUnresolved {
            return .unresolved(path: path)
        }
        if request.hasUnknownDestination {
            return .unresolved(path: "<unknown-rename-destination>")
        }
        return .allow
    }

    /// Always answer any AUTH message even after the client begins tearing down so
    /// the kernel does not wait for the ES deadline.
    static func respondAllowForUnhandledAuth(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>) {
        guard message.pointee.action_type == ES_ACTION_TYPE_AUTH else { return }
        if usesFlagsResponse(message.pointee.event_type) {
            es_respond_flags_result(client, message, UInt32.max, false)
        } else {
            es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false)
        }
    }

    static func usesFlagsResponse(_ eventType: es_event_type_t) -> Bool {
        eventType == ES_EVENT_TYPE_AUTH_OPEN
    }

    private func markDegradedLocked() {
        report.state = "degraded"
        report.detail = "Some events or paths could not be handled reliably. Coverage is incomplete. Turn protection off and on, then restart agents."
    }
    deinit { lifecycle.stopAsyncIfNeeded() }
}

/// Coordinates exclusive access for `es_delete_client()` (Apple's ESClient.h forbids
/// calling `es_delete_client()` concurrently with any other `es_*` call) without
/// holding a lock across `es_delete_client()` itself.
final class ClientLifecycle: @unchecked Sendable {
    private let condition = NSCondition()
    private var client: OpaquePointer?
    private var stopping = false
    private var inFlight = false
    private let unsubscribe: (OpaquePointer) -> Void
    private let destroy: (OpaquePointer) -> Void

    init(
        unsubscribe: @escaping (OpaquePointer) -> Void = { _ = es_unsubscribe_all($0) },
        destroy: @escaping (OpaquePointer) -> Void = { _ = es_delete_client($0) }
    ) {
        self.unsubscribe = unsubscribe
        self.destroy = destroy
    }

    func attach(_ client: OpaquePointer) {
        condition.lock()
        self.client = client
        condition.unlock()
    }

    func beginCallback() -> Bool {
        condition.lock()
        defer { condition.unlock() }
        guard !stopping else { return false }
        inFlight = true
        return true
    }

    func endCallback() {
        condition.lock()
        inFlight = false
        condition.broadcast()
        condition.unlock()
    }

    func stop() {
        condition.lock()
        let handle = client
        client = nil
        condition.unlock()
        guard let handle else { return }
        unsubscribe(handle)
        condition.lock()
        stopping = true
        while inFlight { condition.wait() }
        condition.unlock()
        destroy(handle)
    }

    func stopAsyncIfNeeded() {
        condition.lock()
        let handle = client
        client = nil
        if handle != nil { stopping = true }
        condition.unlock()
        guard let handle else { return }
        DispatchQueue.global(qos: .utility).async { [self] in
            self.condition.lock()
            while self.inFlight { self.condition.wait() }
            self.condition.unlock()
            self.destroy(handle)
        }
    }
}

struct CredentialFileCandidate: Equatable {
    let path: String
    let truncated: Bool
    let fileID: CredentialFileID
    let isDirectory: Bool

    init(path: String, truncated: Bool = false, fileID: CredentialFileID, isDirectory: Bool = false) {
        self.path = path
        self.truncated = truncated
        self.fileID = fileID
        self.isDirectory = isDirectory
    }

    init(_ file: es_file_t) {
        path = EndpointSecurityText.decode(file.path)
        truncated = file.path_truncated
        fileID = CredentialFileID(file.stat)
        isDirectory = file.stat.st_mode & S_IFMT == S_IFDIR
    }
}

struct CredentialFileAuthRequest: Equatable {
    let operation: String
    let includeAncestors: Bool
    let candidates: [CredentialFileCandidate]
    let hasUnknownDestination: Bool
}

enum CredentialFileAuthOutcome: Equatable {
    case allow
    case deny(category: String, fileID: CredentialFileID, allowable: Bool)
    case unresolved(path: String)
}

/// ES uses null data for empty signing/team identifiers (for example unsigned code).
enum EndpointSecurityText {
    static func decode(_ token: es_string_token_t) -> String {
        guard token.length > 0, let data = token.data else { return "" }
        return String(decoding: UnsafeRawBufferPointer(start: data, count: token.length), as: UTF8.self)
    }
}
