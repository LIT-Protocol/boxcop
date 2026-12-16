import Foundation

/// A small, deterministic policy for Endpoint Security file authorizations. No file
/// contents, I/O or inference. Paths must come from ES, homes from trusted account
/// discovery, and scope from an authenticated process tracker (never an executable
/// basename alone). File kinds come from the `stat` ES already attaches to the event.
public struct CredentialProtectionPolicy {
    public enum Scope { case agent, installer, other, unknown }
    public enum Decision: Equatable {
        case allow
        case deny(String)
        case unresolvedPath
    }
    /// The file type from the event's `stat`. Only regular files can be SSH private keys;
    /// sockets (ControlMaster) and subdirectories (`config.d`) in `~/.ssh` are not keys.
    public enum FileKind: Sendable { case regular, directory, other }

    /// Exact home-relative credential files.
    private static let files: [String: String] = [
        ".aws/credentials": "AWS credentials",
        ".config/gcloud/application_default_credentials.json": "Google Cloud credentials",
        ".config/gcloud/credentials.db": "Google Cloud credentials",
        ".config/gcloud/access_tokens.db": "Google Cloud credentials",
        // Azure CLI MSAL token cache (plaintext on macOS), service principal secrets, and the
        // pre-MSAL token file older CLI versions leave behind.
        ".azure/msal_token_cache.json": "Azure CLI credentials",
        ".azure/msal_token_cache.bin": "Azure CLI credentials",
        ".azure/service_principal_entries.json": "Azure CLI credentials",
        ".azure/service_principal_entries.bin": "Azure CLI credentials",
        ".azure/accessTokens.json": "Azure CLI credentials",
        ".config/gh/hosts.yml": "GitHub CLI token",
        ".kube/config": "Kubernetes credentials",
        ".docker/config.json": "Docker registry credentials",
        ".git-credentials": "Git credentials",
        ".gnupg/secring.gpg": "GnuPG private key",
        // `~/.npmrc` is deliberately absent: npm silently falls back to the public registry
        // with `script-shell` unset when it cannot read it, which would turn off BoxCop's
        // install gate and install-script containment for exactly the processes protected here.
        ".pypirc": "Registry or service credentials",
        ".netrc": "Registry or service credentials"
    ]
    /// Home-relative folders whose every descendant is credential material.
    private static let folders: [(prefix: String, category: String)] = [
        (".config/gcloud/legacy_credentials/", "Google Cloud credentials"),
        (".gnupg/private-keys-v1.d/", "GnuPG private key")
    ]
    /// Home-relative folders that hold protected entries. Renaming or cloning one moves or
    /// copies the credentials inside it without opening them.
    private static let containers: Set<String> = [
        ".ssh", ".aws", ".aws/sso", ".aws/sso/cache", ".config", ".config/gcloud",
        ".config/gcloud/legacy_credentials", ".config/gh", ".azure", ".kube", ".docker",
        ".gnupg", ".gnupg/private-keys-v1.d"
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

    /// Any regular file directly in `~/.ssh` is treated as a private key unless it is one of
    /// the files OpenSSH reads that hold no secrets. `config*` covers `config` and the
    /// `config.local`/`config_work` style files people `Include`. Keys in subdirectories of
    /// `~/.ssh` are not covered.
    static func isSSHPrivateKey(name: String, kind: FileKind) -> Bool {
        guard kind == .regular, !name.isEmpty, !name.contains("/") else { return false }
        return !(name.hasPrefix("config") || name.hasPrefix("known_hosts") ||
                 name.hasPrefix("authorized_keys") || name.hasSuffix(".pub"))
    }

    private static func category(relative: String, kind: FileKind) -> String? {
        if let category = files[relative] { return category }
        if relative.hasPrefix(".aws/sso/cache/"), relative.hasSuffix(".json") { return "AWS SSO credentials" }
        for folder in folders where relative.hasPrefix(folder.prefix) && relative.count > folder.prefix.count {
            return folder.category
        }
        if relative.hasPrefix(".ssh/"), isSSHPrivateKey(name: String(relative.dropFirst(5)), kind: kind) {
            return "SSH private key"
        }
        return nil
    }

    /// Read access to a single file. Only read opens are denied; write protection belongs
    /// to a separate policy. An unresolved path is an explicit coverage gap, not a match or
    /// safe verdict.
    public func evaluate(path: String, truncated: Bool = false, reads: Bool, scope: Scope,
                         kind: FileKind = .regular) -> Decision {
        guard reads, scope == .agent || scope == .installer else { return .allow }
        guard !truncated, Self.valid(path) else { return .unresolvedPath }
        for home in homes {
            guard path.hasPrefix(home + "/") else { continue }
            if let category = Self.category(relative: String(path.dropFirst(home.count + 1)), kind: kind) {
                return .deny(category)
            }
        }
        return .allow
    }

    /// Moving or cloning a folder carries its contents along. Denies a scoped process that
    /// renames or clones a home directory, an ancestor of one, or a folder holding protected
    /// credentials (`~/.ssh` → `/tmp/x`). Ordinary folders are allowed.
    public func evaluateFolder(path: String, truncated: Bool = false, scope: Scope) -> Decision {
        guard scope == .agent || scope == .installer else { return .allow }
        guard !truncated, Self.valid(path) else { return .unresolvedPath }
        for home in homes {
            if path == home || home.hasPrefix(path == "/" ? "/" : path + "/") {
                return .deny("Home folder containing credentials")
            }
            guard path.hasPrefix(home + "/") else { continue }
            let relative = String(path.dropFirst(home.count + 1))
            if Self.containers.contains(relative) { return .deny("Folder containing credentials") }
            if let category = Self.category(relative: relative, kind: .directory) { return .deny(category) }
        }
        return .allow
    }
}
