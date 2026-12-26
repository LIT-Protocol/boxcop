import XCTest
@testable import BoxCopCore

final class CredentialProtectionPolicyTests: XCTestCase {
    let policy = CredentialProtectionPolicy(homeDirectories: ["/Users/alice", "/Volumes/Homes/bob"])

    func testCredentialReadsDeniedForBothScopesAndAllConfiguredHomes() {
        for home in ["/Users/alice", "/Volumes/Homes/bob"] {
            for file in [".aws/credentials", ".aws/sso/cache/session.json", ".ssh/id_ed25519",
                         ".config/gcloud/application_default_credentials.json", ".pypirc", ".netrc",
                         ".cargo/credentials.toml", ".cargo/credentials",
                         ".ssh/work_github", ".ssh/config_work", ".ssh/known_hosts_key", ".config/gh/hosts.yml", ".kube/config", ".docker/config.json",
                         ".git-credentials", ".azure/msal_token_cache.json", ".config/gcloud/credentials.db",
                         ".config/gcloud/legacy_credentials/a@example.com/adc.json",
                         ".gnupg/private-keys-v1.d/ABCDEF.key", ".gnupg/secring.gpg"] {
                for scope in [CredentialProtectionPolicy.Scope.agent, .installer] {
                    guard case .deny = policy.evaluate(path: home + "/" + file, reads: true, scope: scope) else {
                        return XCTFail("Expected credential denial: \(file)")
                    }
                }
            }
        }
    }

    func testRootDirectoryIsNotAnUnresolvedCredentialPath() {
        XCTAssertEqual(policy.evaluate(path: "/", reads: true, scope: .agent), .allow)
    }
    func testDoesNotBlockUnrelatedFilesOrPublicKeys() {
        for path in ["/Users/alice2/.aws/credentials", "/Users/alice/.aws/credentials.backup",
                     "/Users/alice/.ssh/id_ed25519.pub", "/Users/alice/.ssh/known_hosts",
                     "/Users/alice/project/.npmrc", "/Users/alice/.aws/config",
                     // npm treats an unreadable user configuration as empty and would
                     // drop BoxCop's registry routing, so it stays readable.
                     "/Users/alice/.npmrc",
                     "/Users/alice/.ssh/config", "/Users/alice/.ssh/config.d/work", "/Users/alice/.ssh/authorized_keys",
                     "/Users/alice/.ssh/known_hosts.old", "/Users/alice/.ssh/work_github.pub",
                     "/Users/alice/.gnupg/pubring.kbx", "/Users/alice/.docker/daemon.json", "/Users/alice/.kube/cache/x",
                     "/Users/alice/.cargo/config.toml", "/Users/alice/.cargo/registry/cache/example.crate"] {
            XCTAssertEqual(policy.evaluate(path: path, reads: true, scope: .agent), .allow)
        }
    }

    func testScopeAndAccessModeAreRequired() {
        let path = "/Users/alice/.aws/credentials"
        for scope in [CredentialProtectionPolicy.Scope.other, .unknown] {
            XCTAssertEqual(policy.evaluate(path: path, reads: true, scope: scope), .allow)
        }
        XCTAssertEqual(policy.evaluate(path: path, reads: false, scope: .agent), .allow)
    }

    func testAmbiguousPathsAreReportedAsGaps() {
        for path in ["relative", "/Users/alice/../alice/.netrc", "/Users//alice/.netrc", "/Users/alice/.netrc\0suffix"] {
            XCTAssertEqual(policy.evaluate(path: path, reads: true, scope: .agent), .unresolvedPath)
        }
        XCTAssertEqual(policy.evaluate(path: "/Users/alice/.netrc", truncated: true, reads: true, scope: .agent), .unresolvedPath)
    }

    func testInvalidHomeCannotBecomeBroadRule() {
        let invalid = CredentialProtectionPolicy(homeDirectories: ["/", "", "Users/alice", "/Users/alice/.."])
        XCTAssertEqual(invalid.evaluate(path: "/.netrc", reads: true, scope: .installer), .allow)
    }

    func testAncestorDirectoriesBlockedOnlyForFileOperations() {
        let ancestors = [
            "/",
            "/Users",
            "/Users/alice",
            "/Users/alice/.aws",
            "/Users/alice/.aws/sso",
            "/Users/alice/.aws/sso/cache",
            "/Users/alice/.ssh",
            "/Users/alice/.config",
            "/Users/alice/.config/gcloud",
            "/Users/alice/.cargo",
        ]
        for path in ancestors {
            XCTAssertEqual(policy.evaluate(path: path, reads: true, scope: .agent), .allow,
                           "AUTH_OPEN must keep allowing directory open on \(path)")
            guard case .deny = policy.evaluate(path: path, reads: true, scope: .agent, includeAncestors: true) else {
                XCTFail("Expected file-operation denial for ancestor \(path)")
                continue
            }
        }
        for unrelated in ["/Users/alice/.aws2", "/Users/alice/.config/git", "/Users/alice/.ssh-backup",
                          "/Users/alice/.cargo-backup", "/Users/alice/.cargo/config.toml",
                          "/Users/alice2", "/Users/alice/.ssh/known_hosts", "/Users/alice/project"] {
            XCTAssertEqual(policy.evaluate(path: unrelated, reads: true, scope: .agent, includeAncestors: true), .allow,
                           "Unexpected denial for \(unrelated)")
        }
    }

    func testCredentialBlockEventDecodesLegacyPayloadAndFormatsActionVerb() throws {
        let legacy = #"{"id":"11111111-1111-1111-1111-111111111111","date":0,"process":"/bin/cat","credential":"AWS credentials"}"#
        let decoded = try JSONDecoder().decode(CredentialBlockEvent.self, from: Data(legacy.utf8))
        XCTAssertNil(decoded.operation)
        XCTAssertNil(decoded.allowable)
        XCTAssertTrue(decoded.canAllowTemporarily)
        XCTAssertEqual(decoded.actionVerb, "reading")

        XCTAssertFalse(CredentialBlockEvent(process: "/bin/cp", credential: "AWS credentials", operation: "clone").canAllowTemporarily)
        XCTAssertFalse(CredentialBlockEvent(process: "/bin/mv", credential: "AWS credential folder", operation: "rename", allowable: false).canAllowTemporarily)
        XCTAssertTrue(CredentialBlockEvent(process: "/bin/cat", credential: "AWS credentials", operation: "open", allowable: true).canAllowTemporarily)

        var exceptions = CredentialExceptions()
        let id = UUID()
        let openAccess = CredentialExceptions.Access(process: Data([1]), device: 7, inode: 9, operation: "open")
        let cloneAccess = CredentialExceptions.Access(process: Data([1]), device: 7, inode: 9, operation: "clone")
        exceptions.record(id, access: openAccess)
        XCTAssertTrue(exceptions.approve(id))
        XCTAssertTrue(exceptions.allows(openAccess))
        XCTAssertFalse(exceptions.allows(cloneAccess))

        let expected: [(String?, String)] = [
            (nil, "reading"),
            ("open", "reading"),
            ("clone", "cloning"),
            ("rename", "renaming"),
            ("link", "linking"),
            ("copyfile", "copying"),
            ("exchangedata", "exchanging"),
            ("future_op", "accessing"),
        ]
        for (op, verb) in expected {
            XCTAssertEqual(CredentialBlockEvent(process: "/bin/cp", credential: "SSH private key", operation: op).actionVerb, verb)
        }
    }
}
