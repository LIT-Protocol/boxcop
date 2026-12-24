import Foundation

/// A small, deterministic policy for Endpoint Security file-read and file-transfer
/// authorization events (`AUTH_OPEN`, `AUTH_CLONE`, `AUTH_RENAME`, `AUTH_LINK`,
/// `AUTH_COPYFILE`, `AUTH_EXCHANGEDATA`). No file contents, I/O or inference.
/// Paths must come from ES, homes from trusted account discovery, and scope from
/// an authenticated process tracker (never an executable basename alone).
public struct CredentialProtectionPolicy {
    public enum Scope { case agent, installer, other, unknown }
    public enum Decision: Equatable {
        case allow
        case deny(String)
        case unresolvedPath
    }
    /// Fixed credential files, relative to a home folder. `~/.npmrc` is deliberately
    /// absent: npm treats an unreadable user configuration as empty and falls back to
    /// the public registry, which would silently turn off BoxCop's registry routing and
    /// install-script containment for agent-run npm.
    public static let files: [String: String] = [
        ".aws/credentials": "AWS credentials",
        ".config/gcloud/application_default_credentials.json": "Google Cloud credentials",
        ".config/gcloud/credentials.db": "Google Cloud credentials",
        ".config/gcloud/access_tokens.db": "Google Cloud credentials",
        ".azure/msal_token_cache.json": "Azure CLI credentials",
        ".azure/msal_token_cache.bin": "Azure CLI credentials",
        ".azure/service_principal_entries.json": "Azure CLI credentials",
        ".azure/service_principal_entries.bin": "Azure CLI credentials",
        ".azure/accessTokens.json": "Azure CLI credentials",
        ".config/gh/hosts.yml": "GitHub CLI token",
        ".kube/config": "Kubernetes credentials",
        ".docker/config.json": "Docker registry credentials",
        ".cargo/credentials.toml": "Cargo registry credentials",
        ".cargo/credentials": "Cargo registry credentials",
        ".git-credentials": "Git credentials",
        ".gnupg/secring.gpg": "GnuPG private key",
        ".pypirc": "Registry or service credentials",
        ".netrc": "Registry or service credentials",
    ]
    /// Folders in which every entry below is a credential.
    public static let credentialFolders: [(relativePath: String, category: String)] = [
        (".gnupg/private-keys-v1.d", "GnuPG private key"),
        (".config/gcloud/legacy_credentials", "Google Cloud credentials"),
    ]
    /// Entries directly inside `~/.ssh` that are not private keys. Exact names: a key
    /// called `config_work` is still a key.
    private static let sshPublicNames: Set<String> = [
        "config", "known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2", "environment", "rc",
    ]
    /// Conventional private key names, indexed by inode even when `~/.ssh` is too large
    /// to enumerate.
    public static let conventionalSSHKeys = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"]

    /// Any file directly inside `~/.ssh` is treated as a private key unless it is the
    /// configuration, a host list, an authorized-keys file or a `.pub` file, so keys with
    /// unconventional names (`~/.ssh/work_github`) are covered. Other files kept there
    /// are protected too; files in subfolders of `~/.ssh` are not.
    static func isSSHPrivateKey(_ relative: String) -> Bool {
        guard relative.hasPrefix(".ssh/") else { return false }
        let name = String(relative.dropFirst(".ssh/".count))
        guard !name.isEmpty, !name.contains("/"), !name.hasSuffix(".pub") else { return false }
        return !sshPublicNames.contains(name)
    }

    /// Strict ancestor directories inside a user's home that contain protected
    /// credentials. Checked only for operations that move, clone, link, copy or
    /// exchange paths (never `AUTH_OPEN`, so listing `~/.ssh` or `~/.config` keeps
    /// working).
    public static let protectedSubdirectories: [(relativePath: String, category: String)] = [
        (".aws", "AWS credential folder"),
        (".aws/sso", "AWS SSO credential folder"),
        (".aws/sso/cache", "AWS SSO cache folder"),
        (".ssh", "SSH folder"),
        (".config", "config folder (contains Google Cloud credentials)"),
        (".config/gcloud", "Google Cloud credential folder"),
        (".config/gcloud/legacy_credentials", "Google Cloud credential folder"),
        (".config/gh", "GitHub CLI credential folder"),
        (".azure", "Azure CLI credential folder"),
        (".kube", "Kubernetes credential folder"),
        (".docker", "Docker credential folder"),
        (".cargo", "Cargo credential folder"),
        (".gnupg", "GnuPG folder"),
        (".gnupg/private-keys-v1.d", "GnuPG private key folder"),
    ]

    private let homes: [String]

    public init(homeDirectories: [String]) {
        homes = homeDirectories.filter { Self.valid($0) && $0 != "/" }
    }

    private static func valid(_ path: String) -> Bool {
        if path == "/" { return true }
        return path.hasPrefix("/") && !path.contains("\0") &&
        !path.split(separator: "/", omittingEmptySubsequences: false).dropFirst().contains(where: {
            $0.isEmpty || $0 == "." || $0 == ".."
        })
    }

    /// Only read-equivalent operations are denied; write protection belongs to a
    /// separate policy. Pass `includeAncestors: true` for whole-entry operations
    /// (such as `rename`, `clonefile`, `copyfile`, `exchangedata`, or `link`) so
    /// moving or cloning a containing directory like `~/.aws` cannot bypass rules.
    /// An unresolved path is an explicit coverage gap, not a match or safe verdict.
    public func evaluate(path: String, truncated: Bool = false, reads: Bool, scope: Scope, includeAncestors: Bool = false) -> Decision {
        guard reads, scope == .agent || scope == .installer else { return .allow }
        guard !truncated, Self.valid(path) else { return .unresolvedPath }
        for home in homes {
            if includeAncestors {
                if path == home || path == "/" || home.hasPrefix(path + "/") {
                    return .deny("credential parent folder")
                }
            }
            guard path.hasPrefix(home + "/") else { continue }
            let relative = String(path.dropFirst(home.count + 1))
            if let category = Self.files[relative] { return .deny(category) }
            if Self.isSSHPrivateKey(relative) {
                return .deny("SSH private key")
            }
            if let folder = Self.credentialFolders.first(where: { relative.hasPrefix($0.relativePath + "/") }) {
                return .deny(folder.category)
            }
            if relative.hasPrefix(".aws/sso/cache/"), relative.hasSuffix(".json") {
                return .deny("AWS SSO credentials")
            }
            if includeAncestors, let match = Self.protectedSubdirectories.first(where: { $0.relativePath == relative }) {
                return .deny(match.category)
            }
        }
        return .allow
    }
}
