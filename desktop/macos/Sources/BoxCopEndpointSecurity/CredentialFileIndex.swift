import Foundation
import Darwin
import BoxCopCore

struct CredentialFileID: Hashable {
    let device: Int32
    let inode: UInt64
    init(device: Int32, inode: UInt64) { self.device = device; self.inode = inode }
    init(_ info: stat) { device = info.st_dev; inode = info.st_ino }
}

/// Metadata only, outside ES callbacks. Existing aliases/hard links match by inode.
/// Periodic refresh narrows but does not eliminate the window for newly created
/// credentials accessed exclusively through aliases. No secret bytes are read.
enum CredentialFileIndex {
    struct Snapshot {
        /// Regular credential files matched on both `AUTH_OPEN` and file-transfer events.
        var files: [CredentialFileID: String] = [:]
        /// Protected parent directories (for example `~/.aws`, `~/.ssh`) matched only
        /// on whole-entry transfer events (`clone`, `rename`, `link`, `copyfile`,
        /// `exchangedata`) so case aliases or symlinked directories cannot be moved
        /// or cloned without blocking directory opens on `AUTH_OPEN`.
        var directories: [CredentialFileID: String] = [:]
        /// Canonical paths of all homes, protected subdirectories, and enumerated
        /// credential files discovered during the index pass, shared with startup
        /// and refresh target-path mute reconciliation.
        var resolvedProtectedPaths: Set<String> = []
    }

    static func load(homes: [String]) -> [CredentialFileID: String] {
        loadSnapshot(homes: homes).files
    }

    static func loadSnapshot(homes: [String]) -> Snapshot {
        let policy = CredentialProtectionPolicy(homeDirectories: homes)
        var snapshot = Snapshot()
        for home in homes {
            if let canonicalHome = canonicalPath(home) {
                snapshot.resolvedProtectedPaths.insert(canonicalHome)
            }
            var names = Array(CredentialProtectionPolicy.files.keys)
            names += CredentialProtectionPolicy.conventionalSSHKeys.map { ".ssh/" + $0 }
            // Every entry is put through the same policy as ES events below, so the index
            // never protects a file the path rules would allow at its canonical path.
            for (folder, depth) in [(".ssh", 1), (".aws/sso/cache", 1), (".gnupg/private-keys-v1.d", 1),
                                    (".config/gcloud/legacy_credentials", 2)] {
                names += entries(home: home, folder: folder, depth: depth)
            }
            for name in names {
                let path = home + "/" + name
                var info = stat()
                if stat(path, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
                   case let .deny(category) = policy.evaluate(path: path, reads: true, scope: .agent) {
                    snapshot.files[CredentialFileID(info)] = category
                    if let canonical = canonicalPath(path) {
                        snapshot.resolvedProtectedPaths.insert(canonical)
                    }
                }
            }
            for (relative, category) in CredentialProtectionPolicy.protectedSubdirectories {
                let path = home + "/" + relative
                var info = stat()
                if stat(path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
                   case .deny = policy.evaluate(path: path, reads: true, scope: .agent, includeAncestors: true) {
                    snapshot.directories[CredentialFileID(info)] = category
                    if let canonical = canonicalPath(path) {
                        snapshot.resolvedProtectedPaths.insert(canonical)
                    }
                }
            }
        }
        return snapshot
    }

    /// Resolves configured homes and every enumerated credential file/directory
    /// using the same discovery pass as `loadSnapshot(homes:)`.
    static func resolvedProtectedPaths(homes: [String]) -> [String] {
        Array(loadSnapshot(homes: homes).resolvedProtectedPaths)
    }

    private static func canonicalPath(_ path: String) -> String? {
        guard let pointer = realpath(path, nil) else { return nil }
        defer { free(pointer) }
        return String(cString: pointer)
    }

    /// Up to 1024 entries per folder; oversized folders remain covered by path rules.
    /// A folder that is itself a link (`~/.ssh` kept in a dotfiles checkout) enumerates
    /// as empty unless resolved first. Names stay relative to the logical folder.
    private static func entries(home: String, folder: String, depth: Int) -> [String] {
        var names: [String] = []
        let root = URL(fileURLWithPath: home + "/" + folder).resolvingSymlinksInPath()
        guard let enumerator = FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil) else { return [] }
        while let url = enumerator.nextObject() as? URL, names.count < 1024 {
            if enumerator.level >= depth { enumerator.skipDescendants() }
            names.append(folder + "/" + url.pathComponents.suffix(enumerator.level).joined(separator: "/"))
        }
        return names
    }
}
