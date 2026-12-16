import XCTest
@testable import BoxCopCore

final class CredentialProtectionPolicyTests: XCTestCase {
    let policy = CredentialProtectionPolicy(homeDirectories: ["/Users/alice", "/Volumes/Homes/bob"])

    static let protected: [(String, String)] = [
        (".aws/credentials", "AWS credentials"),
        (".aws/sso/cache/session.json", "AWS SSO credentials"),
        (".ssh/id_ed25519", "SSH private key"),
        (".ssh/id_rsa", "SSH private key"),
        (".ssh/github-work", "SSH private key"),
        (".ssh/deploy.pem", "SSH private key"),
        (".config/gcloud/application_default_credentials.json", "Google Cloud credentials"),
        (".config/gcloud/credentials.db", "Google Cloud credentials"),
        (".config/gcloud/access_tokens.db", "Google Cloud credentials"),
        (".config/gcloud/legacy_credentials/alice@example.com/adc.json", "Google Cloud credentials"),
        (".azure/msal_token_cache.json", "Azure CLI credentials"),
        (".azure/service_principal_entries.json", "Azure CLI credentials"),
        (".azure/accessTokens.json", "Azure CLI credentials"),
        (".config/gh/hosts.yml", "GitHub CLI token"),
        (".kube/config", "Kubernetes credentials"),
        (".docker/config.json", "Docker registry credentials"),
        (".git-credentials", "Git credentials"),
        (".gnupg/private-keys-v1.d/0123456789ABCDEF.key", "GnuPG private key"),
        (".gnupg/secring.gpg", "GnuPG private key"),
        (".pypirc", "Registry or service credentials"),
        (".netrc", "Registry or service credentials")
    ]

    func testCredentialReadsDeniedForBothScopesAndAllConfiguredHomes() {
        for home in ["/Users/alice", "/Volumes/Homes/bob"] {
            for (file, category) in Self.protected {
                for scope in [CredentialProtectionPolicy.Scope.agent, .installer] {
                    XCTAssertEqual(policy.evaluate(path: home + "/" + file, reads: true, scope: scope), .deny(category), file)
                }
            }
        }
    }

    /// npm silently falls back to the public registry with `script-shell` unset when it cannot
    /// read ~/.npmrc, which would disable the install gate and script containment.
    func testNpmrcIsNotDeniedSoNpmKeepsBoxCopRouting() {
        XCTAssertEqual(policy.evaluate(path: "/Users/alice/.npmrc", reads: true, scope: .agent), .allow)
        XCTAssertEqual(policy.evaluate(path: "/Users/alice/.npmrc", reads: true, scope: .installer), .allow)
    }

    /// In-process keychain readers (git-credential-osxkeychain) descend from agents.
    func testKeychainsAreNotDenied() {
        XCTAssertEqual(policy.evaluate(path: "/Users/alice/Library/Keychains/login.keychain-db", reads: true, scope: .agent), .allow)
    }

    func testRootDirectoryIsNotAnUnresolvedCredentialPath() {
        XCTAssertEqual(policy.evaluate(path: "/", reads: true, scope: .agent), .allow)
    }
    func testDoesNotBlockUnrelatedFilesOrPublicKeys() {
        for path in ["/Users/alice2/.aws/credentials", "/Users/alice/.aws/credentials.backup",
                     "/Users/alice/.ssh/id_ed25519.pub", "/Users/alice/.ssh/id_ed25519-cert.pub", "/Users/alice/.ssh/known_hosts",
                     "/Users/alice/.ssh/known_hosts.old", "/Users/alice/.ssh/known_hosts2", "/Users/alice/.ssh/config",
                     "/Users/alice/.ssh/config.local", "/Users/alice/.ssh/authorized_keys", "/Users/alice/.ssh/authorized_keys2",
                     "/Users/alice/project/.npmrc", "/Users/alice/.aws/config", "/Users/alice/.docker/daemon.json",
                     "/Users/alice/.config/gh/config.yml", "/Users/alice/.kube/cache/discovery/x.json",
                     "/Users/alice/.gnupg/pubring.kbx", "/Users/alice/.gnupg/gpg.conf", "/Users/alice/.azure/config",
                     "/Users/alice/.config/gcloud/configurations/config_default", "/Users/alice/project/.git-credentials",
                     "/Users/alice/project/.ssh/id_rsa"] {
            XCTAssertEqual(policy.evaluate(path: path, reads: true, scope: .agent), .allow, path)
        }
    }

    func testOnlyRegularFilesDirectlyInSSHFolderAreKeys() {
        let key = "/Users/alice/.ssh/work_key"
        XCTAssertEqual(policy.evaluate(path: key, reads: true, scope: .agent, kind: .regular), .deny("SSH private key"))
        // ControlMaster sockets and include folders are not keys.
        XCTAssertEqual(policy.evaluate(path: "/Users/alice/.ssh/cm-alice@host:22", reads: true, scope: .agent, kind: .other), .allow)
        XCTAssertEqual(policy.evaluate(path: "/Users/alice/.ssh/config.d", reads: true, scope: .agent, kind: .directory), .allow)
        XCTAssertEqual(policy.evaluate(path: "/Users/alice/.ssh/sockets", reads: true, scope: .agent, kind: .directory), .allow)
        XCTAssertEqual(policy.evaluate(path: "/Users/alice/.ssh/config.d/work", reads: true, scope: .agent), .allow)
        XCTAssertEqual(policy.evaluate(path: "/Users/alice/.ssh/keys/id_rsa", reads: true, scope: .agent), .allow)
        XCTAssertEqual(policy.evaluate(path: "/Users/alice/.ssh", reads: true, scope: .agent, kind: .directory), .allow)
    }

    func testScopeAndAccessModeAreRequired() {
        let path = "/Users/alice/.aws/credentials"
        for scope in [CredentialProtectionPolicy.Scope.other, .unknown] {
            XCTAssertEqual(policy.evaluate(path: path, reads: true, scope: scope), .allow)
            XCTAssertEqual(policy.evaluateFolder(path: "/Users/alice/.ssh", scope: scope), .allow)
        }
        XCTAssertEqual(policy.evaluate(path: path, reads: false, scope: .agent), .allow)
    }

    func testAmbiguousPathsAreReportedAsGaps() {
        for path in ["relative", "/Users/alice/../alice/.netrc", "/Users//alice/.netrc", "/Users/alice/.netrc\0suffix"] {
            XCTAssertEqual(policy.evaluate(path: path, reads: true, scope: .agent), .unresolvedPath)
            XCTAssertEqual(policy.evaluateFolder(path: path, scope: .agent), .unresolvedPath)
        }
        XCTAssertEqual(policy.evaluate(path: "/Users/alice/.netrc", truncated: true, reads: true, scope: .agent), .unresolvedPath)
    }

    func testInvalidHomeCannotBecomeBroadRule() {
        let invalid = CredentialProtectionPolicy(homeDirectories: ["/", "", "Users/alice", "/Users/alice/.."])
        XCTAssertEqual(invalid.evaluate(path: "/.netrc", reads: true, scope: .installer), .allow)
        XCTAssertEqual(invalid.evaluateFolder(path: "/tmp", scope: .installer), .allow)
    }

    func testFoldersHoldingCredentialsCannotBeMovedOrClonedAway() {
        for folder in [".ssh", ".aws", ".aws/sso/cache", ".config", ".config/gcloud", ".config/gcloud/legacy_credentials",
                       ".config/gh", ".azure", ".kube", ".docker", ".gnupg", ".gnupg/private-keys-v1.d"] {
            XCTAssertEqual(policy.evaluateFolder(path: "/Users/alice/" + folder, scope: .agent), .deny("Folder containing credentials"), folder)
        }
        XCTAssertEqual(policy.evaluateFolder(path: "/Users/alice/.config/gcloud/legacy_credentials/a@example.com", scope: .agent),
                       .deny("Google Cloud credentials"))
        for home in ["/Users/alice", "/Users", "/Volumes/Homes", "/Volumes/Homes/bob"] {
            XCTAssertEqual(policy.evaluateFolder(path: home, scope: .agent), .deny("Home folder containing credentials"), home)
        }
        for ordinary in ["/Users/alice/project", "/Users/alice/.config/nvim", "/Users/alice/.ssh/config.d", "/Users/alice2",
                         "/Users/al", "/tmp/x", "/Volumes/Home"] {
            XCTAssertEqual(policy.evaluateFolder(path: ordinary, scope: .agent), .allow, ordinary)
        }
    }
}
