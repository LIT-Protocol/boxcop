import Foundation
import Darwin
import BoxCopCore

typealias CredentialFileID = CredentialFileIdentity

extension CredentialFileIdentity {
    init(_ info: stat) { self.init(device: info.st_dev, inode: info.st_ino) }
}

extension CredentialProtectionPolicy.FileKind {
    init(mode: mode_t) {
        switch mode & S_IFMT {
        case S_IFREG: self = .regular
        case S_IFDIR: self = .directory
        default: self = .other
        }
    }
}

/// Metadata only, outside ES callbacks. Existing aliases/hard links match by inode.
/// Periodic refresh narrows but does not eliminate the window for newly created
/// credentials accessed exclusively through aliases. No secret bytes are read.
enum CredentialFileIndex {
    /// Fixed credential locations. Folders below are enumerated (bounded) and every entry
    /// is put through the same policy as ES events, so the index never protects a file the
    /// path rules would allow at its canonical path.
    static let files = [
        ".aws/credentials", ".config/gcloud/application_default_credentials.json",
        ".config/gcloud/credentials.db", ".config/gcloud/access_tokens.db",
        ".azure/msal_token_cache.json", ".azure/msal_token_cache.bin",
        ".azure/service_principal_entries.json", ".azure/service_principal_entries.bin", ".azure/accessTokens.json",
        ".config/gh/hosts.yml", ".kube/config", ".docker/config.json", ".git-credentials",
        ".gnupg/secring.gpg", ".pypirc", ".netrc"
    ]
    static let folders = [".ssh", ".aws/sso/cache", ".gnupg/private-keys-v1.d", ".config/gcloud/legacy_credentials"]

    static func load(homes: [String]) -> [CredentialFileID: String] {
        let policy = CredentialProtectionPolicy(homeDirectories: homes)
        var result: [CredentialFileID: String] = [:]
        for home in homes {
            var names = files
            for folder in folders { names += entries(home: home, folder: folder) }
            for name in names {
                let path = home + "/" + name
                var info = stat()
                // stat follows a symlinked credential to the file it names.
                if stat(path, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
                   case let .deny(category) = policy.evaluate(path: path, reads: true, scope: .agent, kind: .regular) {
                    result[CredentialFileID(info)] = category
                }
            }
        }
        return result
    }

    /// Up to 1024 entries per folder, one level deep (two for gcloud's per-account folders).
    /// Oversized folders remain covered by path rules.
    private static func entries(home: String, folder: String) -> [String] {
        var names: [String] = []
        let depth = folder == ".config/gcloud/legacy_credentials" ? 2 : 1
        // A folder that is itself a link (`~/.ssh` kept in a dotfiles checkout) enumerates
        // as empty unless resolved first. Names stay relative to the logical folder.
        let root = URL(fileURLWithPath: home + "/" + folder).resolvingSymlinksInPath()
        guard let enumerator = FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil) else { return [] }
        while let url = enumerator.nextObject() as? URL, names.count < 1024 {
            if enumerator.level >= depth { enumerator.skipDescendants() }
            names.append(folder + "/" + url.pathComponents.suffix(enumerator.level).joined(separator: "/"))
        }
        return names
    }
}
