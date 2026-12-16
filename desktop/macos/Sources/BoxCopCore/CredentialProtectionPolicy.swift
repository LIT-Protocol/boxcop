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
    // Conventional key names only. Custom key locations require explicit rules.
    private static let sshKeys: Set<String> = [
        ".ssh/id_rsa",
        ".ssh/id_dsa",
        ".ssh/id_ecdsa",
        ".ssh/id_ed25519",
        ".ssh/id_ecdsa_sk",
        ".ssh/id_ed25519_sk"
    ]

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
            switch relative {
            case ".aws/credentials": return .deny("AWS credentials")
            case ".config/gcloud/application_default_credentials.json": return .deny("Google Cloud credentials")
            case ".npmrc", ".pypirc", ".netrc": return .deny("Registry or service credentials")
            default: break
            }
            if Self.sshKeys.contains(relative) {
                return .deny("SSH private key")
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
