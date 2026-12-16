import Foundation

/// A file's identity on disk. Hard links and symlink targets share it.
public struct CredentialFileIdentity: Hashable, Sendable {
    public let device: Int32
    public let inode: UInt64
    public init(device: Int32, inode: UInt64) { self.device = device; self.inode = inode }
}

/// Which executable a process runs, in a form a process in the agent tree cannot claim
/// for a different program. Built only from kernel-supplied ES process metadata.
public struct CredentialExecutableIdentity: Hashable, Sendable {
    public let value: String

    /// Preference order:
    /// 1. Valid, non-ad-hoc signature with a team ID: `team:<team>:<signing id>`. Covers
    ///    updates of the same signed product; another team cannot obtain the pair.
    /// 2. Valid Apple platform binary (`/usr/bin/ssh`, `git` shims): `platform:<signing id>`.
    ///    Platform binaries have no team ID, and only Apple can sign one.
    /// 3. Any other valid signature, typically ad-hoc (Homebrew bottles, linker-signed
    ///    builds): the code directory hash, which pins the exact binary contents.
    /// 4. Otherwise (unsigned or invalid code): executable path plus file identity. This is
    ///    the weakest: whoever can rewrite that file in place inherits the exception.
    public static func make(teamID: String, signingID: String, codeSigningFlags: UInt32, platformBinary: Bool,
                            cdhash: Data, executablePath: String, executable: CredentialFileIdentity) -> Self {
        // CS_VALID and CS_ADHOC from cs_blobs.h.
        let valid = codeSigningFlags & 0x1 != 0, adhoc = codeSigningFlags & 0x2 != 0
        if valid, !adhoc, !teamID.isEmpty, !signingID.isEmpty { return .init(value: "team:\(teamID):\(signingID)") }
        if valid, platformBinary, !signingID.isEmpty { return .init(value: "platform:\(signingID)") }
        if valid, !cdhash.isEmpty, cdhash.contains(where: { $0 != 0 }) {
            return .init(value: "cdhash:" + cdhash.map { String(format: "%02x", $0) }.joined())
        }
        return .init(value: "file:\(executable.device):\(executable.inode):\(executablePath)")
    }
    init(value: String) { self.value = value }
}

/// The file operations Endpoint Security authorizes for credential protection.
public enum CredentialOperation: String, Codable, Sendable, CaseIterable {
    case open, rename, link, clone, copyfile, exchangedata

    /// Completes "Blocked <process> from … <credential>".
    public var verb: String {
        switch self {
        case .open: return "reading"
        case .rename: return "moving"
        case .link: return "hard-linking"
        case .clone: return "cloning"
        case .copyfile: return "copying"
        case .exchangedata: return "swapping"
        }
    }
}

/// "Allow for 5 minutes" grants one executable one operation on one file identity, and is
/// only consulted for processes already in a tracked agent/installer tree (everything else
/// is never denied). A retried `git`, `ssh` or `gh` is a new process running the same
/// executable and is covered; a different program, a different file or a different
/// operation is not. The exception is executable-wide within the agent tree: approving an
/// interpreter (`python3`, `node`, `cat`) lets any script it runs there read that file
/// until expiry. Expiry is monotonic (uptime) and nothing persists across restart.
public struct CredentialExceptions {
    public struct Access: Hashable {
        public let executable: CredentialExecutableIdentity
        public let file: CredentialFileIdentity
        public let operation: CredentialOperation
        public init(executable: CredentialExecutableIdentity, file: CredentialFileIdentity, operation: CredentialOperation) {
            self.executable = executable; self.file = file; self.operation = operation
        }
    }
    public static let duration: TimeInterval = 300
    private var blocked: [UUID: Access] = [:]
    private var order: [UUID] = []
    private var approved: [Access: TimeInterval] = [:]
    public init() {}
    public mutating func record(_ id: UUID, access: Access) {
        // Retain only the recent events offered by the UI; all maps are bounded.
        // The oldest goes first, so the newest blocks stay approvable.
        order.removeAll { $0 == id || blocked[$0] == nil }
        while order.count >= 50 { blocked[order.removeFirst()] = nil }
        order.append(id)
        blocked[id] = access
    }
    public mutating func approve(_ id: UUID, now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Bool {
        guard let access = blocked.removeValue(forKey: id) else { return false }
        approved = approved.filter { $0.value > now }
        guard approved.count < 50 || approved[access] != nil else { return false }
        approved[access] = now + Self.duration
        return true
    }
    public func allows(_ access: Access, now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Bool {
        approved[access].map { $0 > now } ?? false
    }
}

/// One file named by an ES authorization event, as ES reported it.
public struct CredentialFileReference: Equatable, Sendable {
    public let path: String
    public let truncated: Bool
    public let kind: CredentialProtectionPolicy.FileKind
    public let identity: CredentialFileIdentity
    public init(path: String, truncated: Bool = false, kind: CredentialProtectionPolicy.FileKind, identity: CredentialFileIdentity) {
        self.path = path; self.truncated = truncated; self.kind = kind; self.identity = identity
    }
}

/// The whole credential decision for one ES event, free of ES types so it is unit-tested.
/// `sources` are the files whose contents the operation would expose: the opened file, the
/// source of rename/link/clone/copyfile, or both sides of exchangedata. Destinations are not
/// evaluated: overwriting a credential is write protection, which this layer does not do.
public struct CredentialAuthorizer {
    public struct Verdict: Equatable {
        public let decision: CredentialProtectionPolicy.Decision
        /// The file the decision is about; the key for an exception when denied.
        public let file: CredentialFileReference?
        /// A temporary exception turned a deny into this allow.
        public let excepted: Bool
        /// A source path could not be evaluated (fail-open coverage gap to report).
        public let unresolvedPath: String?
    }

    public let policy: CredentialProtectionPolicy
    public var fileIndex: [CredentialFileIdentity: String]
    public var exceptions = CredentialExceptions()

    public init(policy: CredentialProtectionPolicy, fileIndex: [CredentialFileIdentity: String] = [:]) {
        self.policy = policy; self.fileIndex = fileIndex
    }

    /// Unscoped processes and write-only opens are always allowed; the ES glue answers
    /// those before calling here. `executable` is only needed for scoped processes.
    public func decide(_ operation: CredentialOperation, sources: [CredentialFileReference], reads: Bool = true,
                       scope: CredentialProtectionPolicy.Scope, executable: CredentialExecutableIdentity,
                       now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Verdict {
        guard scope == .agent || scope == .installer, operation != .open || reads else {
            return Verdict(decision: .allow, file: nil, excepted: false, unresolvedPath: nil)
        }
        var unresolved: String?
        var excepted: CredentialFileReference?
        for file in sources {
            var decision = policy.evaluate(path: file.path, truncated: file.truncated, reads: true, scope: scope, kind: file.kind)
            if decision == .allow, operation != .open, file.kind == .directory {
                decision = policy.evaluateFolder(path: file.path, truncated: file.truncated, scope: scope)
            }
            // Identity covers existing hard links and symlink aliases of indexed credentials.
            if let category = fileIndex[file.identity] { decision = .deny(category) }
            switch decision {
            case .allow: continue
            case .unresolvedPath:
                unresolved = unresolved ?? String(file.path.prefix(1024))
            case .deny:
                if exceptions.allows(.init(executable: executable, file: file.identity, operation: operation), now: now) {
                    excepted = excepted ?? file
                    continue
                }
                return Verdict(decision: decision, file: file, excepted: false, unresolvedPath: unresolved)
            }
        }
        if let excepted { return Verdict(decision: .allow, file: excepted, excepted: true, unresolvedPath: unresolved) }
        return Verdict(decision: unresolved == nil ? .allow : .unresolvedPath, file: nil, excepted: false, unresolvedPath: unresolved)
    }
}
