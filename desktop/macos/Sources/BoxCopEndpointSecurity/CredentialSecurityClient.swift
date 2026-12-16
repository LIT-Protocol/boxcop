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
    /// All AUTH events are available since macOS 12 or earlier (deployment target is 14), so
    /// none needs an availability guard. Every AUTH event listed here must be answered on
    /// every path: see `CredentialESResponse`.
    static let subscriptions: [es_event_type_t] = [
        ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_LINK, ES_EVENT_TYPE_AUTH_CLONE,
        ES_EVENT_TYPE_AUTH_EXCHANGEDATA, ES_EVENT_TYPE_AUTH_COPYFILE,
        ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_NOTIFY_EXIT
    ]
    private var client: OpaquePointer?
    private let lock = NSLock()
    private var report = CredentialProtectionStatus(state: "active", detail: "Protecting recognized signed agents and tracked descendants. Restart agents after enabling protection.")
    private var tracker = CredentialProcessTracker()
    private var sequence: UInt64?
    private var degradedRecorded = false
    private let homes: [String]
    /// Policy, file index and exceptions; guarded by `lock`.
    private var authorizer: CredentialAuthorizer

    public init(homeDirectories: [String]) throws {
        homes = homeDirectories
        authorizer = CredentialAuthorizer(policy: CredentialProtectionPolicy(homeDirectories: homeDirectories),
                                          fileIndex: CredentialFileIndex.load(homes: homeDirectories))
        var created: OpaquePointer?
        let result = es_new_client(&created) { [weak self] client, message in
            guard let self else {
                // Tearing down: answer every AUTH event (allow) so ES never times the client out.
                _ = CredentialESResponse.respond(client, message, allow: true)
                return
            }
            self.handle(client, message)
        }
        guard result == ES_NEW_CLIENT_RESULT_SUCCESS, let created else {
            throw StartError.create(result)
        }
        var events = Self.subscriptions
        let subscribed = es_subscribe(created, &events, UInt32(events.count))
        guard subscribed == ES_RETURN_SUCCESS else {
            es_delete_client(created)
            throw StartError.subscribe(subscribed)
        }
        client = created
    }

    public func refreshFileIndex() {
        let updated = CredentialFileIndex.load(homes: homes)
        lock.withLock { authorizer.fileIndex = updated }
    }

    public func status() -> CredentialProtectionStatus {
        lock.withLock { report }
    }

    public func allowTemporarily(_ id: UUID) -> Bool {
        lock.withLock { authorizer.exceptions.approve(id) }
    }

    public func stop() {
        if let client {
            es_delete_client(client)
            self.client = nil
        }
    }

    private func token(_ value: audit_token_t) -> Data {
        withUnsafeBytes(of: value) { Data($0) }
    }
    private func text(_ value: es_string_token_t) -> String {
        EndpointSecurityText.decode(value)
    }
    private func scope(_ process: es_process_t, version: UInt32) -> CredentialProtectionPolicy.Scope {
        // These pairs were verified from installed Developer ID apps. A name/path
        // alone never establishes identity. ES supplies kernel-validated signing data.
        let trusted = CredentialAgentIdentity.recognized(team: text(process.team_id), identifier: text(process.signing_id), flags: process.codesigning_flags)
        return tracker.scope(token: token(process.audit_token),
                             parent: version >= 4 ? token(process.parent_audit_token) : nil,
                             responsible: version >= 4 ? token(process.responsible_audit_token) : nil,
                             trustedAgent: trusted)
    }
    private func executable(_ process: es_process_t) -> CredentialExecutableIdentity {
        let file = process.executable.pointee
        return CredentialExecutableIdentity.make(
            teamID: text(process.team_id), signingID: text(process.signing_id),
            codeSigningFlags: process.codesigning_flags, platformBinary: process.is_platform_binary,
            cdhash: withUnsafeBytes(of: process.cdhash) { Data($0) },
            executablePath: text(file.path), executable: CredentialFileID(file.stat))
    }
    private func reference(_ file: UnsafeMutablePointer<es_file_t>) -> CredentialFileReference {
        let value = file.pointee
        return CredentialFileReference(path: text(value.path), truncated: value.path_truncated,
                                       kind: .init(mode: value.stat.st_mode), identity: CredentialFileID(value.stat))
    }
    /// Files whose contents each subscribed AUTH event would expose. Destinations are not
    /// evaluated (overwriting a credential is write protection, out of scope here).
    private func sources(_ message: es_message_t) -> (CredentialOperation, [CredentialFileReference])? {
        switch message.event_type {
        case ES_EVENT_TYPE_AUTH_OPEN: return (.open, [reference(message.event.open.file)])
        // rename(2)/renamex_np: the moved file or folder.
        case ES_EVENT_TYPE_AUTH_RENAME: return (.rename, [reference(message.event.rename.source)])
        // link(2): a new hard link to the source file.
        case ES_EVENT_TYPE_AUTH_LINK: return (.link, [reference(message.event.link.source)])
        // clonefile(2): copy-on-write copy of a file or a whole folder.
        case ES_EVENT_TYPE_AUTH_CLONE: return (.clone, [reference(message.event.clone.source)])
        // The copyfile(2) syscall (kernel-side copy).
        case ES_EVENT_TYPE_AUTH_COPYFILE: return (.copyfile, [reference(message.event.copyfile.source)])
        // exchangedata(2): swaps the contents of two files, so either side leaks.
        case ES_EVENT_TYPE_AUTH_EXCHANGEDATA:
            return (.exchangedata, [reference(message.event.exchangedata.file1), reference(message.event.exchangedata.file2)])
        default: return nil
        }
    }

    private func handle(_ client: OpaquePointer, _ pointer: UnsafePointer<es_message_t>) {
        let message = pointer.pointee
        if message.version >= 4 {
            if let previous = sequence, message.global_seq_num != previous &+ 1 { tracker.lostEvents() }
            sequence = message.global_seq_num
        } else { tracker.lostEvents() }
        let current = scope(message.process.pointee, version: message.version)
        switch message.event_type {
        case ES_EVENT_TYPE_NOTIFY_EXEC:
            let target = message.event.exec.target.pointee
            // Preserve scope across exec even when audit-token credentials change.
            _ = tracker.scope(token: token(target.audit_token), parent: token(message.process.pointee.audit_token), responsible: nil, trustedAgent: false)
            _ = scope(target, version: message.version)
        case ES_EVENT_TYPE_NOTIFY_FORK:
            tracker.fork(parent: token(message.process.pointee.audit_token), child: token(message.event.fork.child.pointee.audit_token))
        case ES_EVENT_TYPE_NOTIFY_EXIT:
            tracker.exit(token: token(message.process.pointee.audit_token))
        default:
            if message.action_type == ES_ACTION_TYPE_AUTH { authorize(client, pointer, scope: current) }
        }
        if tracker.degraded && !degradedRecorded {
            lock.withLock { markDegradedLocked() }
            degradedRecorded = true
        }
    }

    private func authorize(_ client: OpaquePointer, _ pointer: UnsafePointer<es_message_t>, scope current: CredentialProtectionPolicy.Scope) {
        let message = pointer.pointee
        let scoped = current == .agent || current == .installer
        let reads = message.event_type != ES_EVENT_TYPE_AUTH_OPEN || message.event.open.fflag & Int32(FREAD) != 0
        // Fast path: non-agent processes and write-only opens skip path decoding, policy
        // evaluation and locking. So does any AUTH event this client does not evaluate.
        guard scoped, reads, let evaluated = sources(message) else {
            if !CredentialESResponse.respond(client, pointer, allow: true) {
                lock.withLock {
                    report.responseFailures &+= 1
                    markDegradedLocked()
                }
                degradedRecorded = true
            }
            return
        }
        let (operation, files) = evaluated
        let process = executable(message.process.pointee)
        let verdict = lock.withLock {
            authorizer.decide(operation, sources: files, reads: true, scope: current, executable: process)
        }
        let denied: String?
        if case let .deny(category) = verdict.decision { denied = category } else { denied = nil }
        // Respond before taking the reporting lock. No I/O, inference or IPC.
        let responded = CredentialESResponse.respond(client, pointer, allow: denied == nil)
        lock.withLock {
            if !responded {
                report.responseFailures &+= 1
                markDegradedLocked()
                degradedRecorded = true
            }
            if let path = verdict.unresolvedPath {
                report.unresolved &+= 1
                report.lastUnresolvedPath = path
                markDegradedLocked()
                degradedRecorded = true
            }
            if let denied, let file = verdict.file, responded {
                report.blocked &+= 1
                let event = CredentialBlockEvent(process: String(text(message.process.pointee.executable.pointee.path).suffix(512)),
                                                 credential: denied, operation: operation)
                report.events.append(event)
                authorizer.exceptions.record(event.id, access: .init(executable: process, file: file.identity, operation: operation))
                if report.events.count > 50 { report.events.removeFirst() }
            }
        }
    }
    private func markDegradedLocked() {
        report.state = "degraded"
        report.detail = "Some events or paths could not be handled reliably. Coverage is incomplete. Turn protection off and on, then restart agents."
    }
    deinit { stop() }
}

/// Answers AUTH events with the API each one requires. ES kills a client that leaves an
/// AUTH event unanswered past its deadline, so every path through the handler ends here.
enum CredentialESResponse {
    enum Kind: Equatable { case flags, auth, none }

    /// AUTH_OPEN must use es_respond_flags_result; every other AUTH event must use
    /// es_respond_auth_result; NOTIFY events take no response.
    static func kind(event: es_event_type_t, action: es_action_type_t) -> Kind {
        guard action == ES_ACTION_TYPE_AUTH else { return .none }
        return event == ES_EVENT_TYPE_AUTH_OPEN ? .flags : .auth
    }

    /// Returns false only when ES rejected the response. Never caches: scope depends on the
    /// process tree, which ES cache keys do not include.
    @discardableResult
    static func respond(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, allow: Bool) -> Bool {
        switch kind(event: message.pointee.event_type, action: message.pointee.action_type) {
        case .none: return true
        case .flags: return es_respond_flags_result(client, message, allow ? UInt32.max : 0, false) == ES_RESPOND_RESULT_SUCCESS
        case .auth: return es_respond_auth_result(client, message, allow ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, false) == ES_RESPOND_RESULT_SUCCESS
        }
    }
}

/// ES uses null data for empty signing/team identifiers (for example unsigned code).
enum EndpointSecurityText {
    static func decode(_ token: es_string_token_t) -> String {
        guard token.length > 0, let data = token.data else { return "" }
        return String(decoding: UnsafeRawBufferPointer(start: data, count: token.length), as: UTF8.self)
    }
}
