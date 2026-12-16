import XCTest
@testable import BoxCopCore

final class CredentialAuthorizerTests: XCTestCase {
    let home = "/Users/alice"
    let now: TimeInterval = 1000
    let key = CredentialFileIdentity(device: 1, inode: 10)
    let otherFile = CredentialFileIdentity(device: 1, inode: 11)
    let ssh = CredentialExecutableIdentity.make(teamID: "", signingID: "com.apple.openssh", codeSigningFlags: 0x1, platformBinary: true,
                                                cdhash: Data(repeating: 7, count: 20), executablePath: "/usr/bin/ssh",
                                                executable: .init(device: 1, inode: 100))
    let python = CredentialExecutableIdentity.make(teamID: "", signingID: "python3", codeSigningFlags: 0x1 | 0x2, platformBinary: false,
                                                   cdhash: Data(repeating: 9, count: 20), executablePath: "/opt/homebrew/bin/python3",
                                                   executable: .init(device: 1, inode: 200))

    private func authorizer() -> CredentialAuthorizer {
        CredentialAuthorizer(policy: CredentialProtectionPolicy(homeDirectories: [home]))
    }
    private func file(_ relative: String, _ identity: CredentialFileIdentity? = nil, kind: CredentialProtectionPolicy.FileKind = .regular) -> CredentialFileReference {
        CredentialFileReference(path: home + "/" + relative, kind: kind, identity: identity ?? key)
    }

    // MARK: Executable identity (A3)

    func testExecutableIdentityPrefersSigningIdentityThenPlatformThenCdhashThenFile() {
        let exe = CredentialFileIdentity(device: 2, inode: 3), hash = Data(repeating: 0xab, count: 20)
        XCTAssertEqual(CredentialExecutableIdentity.make(teamID: "ABCDE12345", signingID: "gh", codeSigningFlags: 0x1, platformBinary: false,
                                                         cdhash: hash, executablePath: "/x", executable: exe).value, "team:ABCDE12345:gh")
        XCTAssertEqual(CredentialExecutableIdentity.make(teamID: "", signingID: "com.apple.git", codeSigningFlags: 0x1, platformBinary: true,
                                                         cdhash: hash, executablePath: "/x", executable: exe).value, "platform:com.apple.git")
        // Ad-hoc signatures name no publisher: the team/signing ID claim is ignored, the cdhash pins the binary.
        XCTAssertEqual(CredentialExecutableIdentity.make(teamID: "ABCDE12345", signingID: "gh", codeSigningFlags: 0x3, platformBinary: false,
                                                         cdhash: hash, executablePath: "/x", executable: exe).value, "cdhash:" + String(repeating: "ab", count: 20))
        // Invalid signature: no signing claim is trusted; fall back to the executable file.
        XCTAssertEqual(CredentialExecutableIdentity.make(teamID: "ABCDE12345", signingID: "gh", codeSigningFlags: 0, platformBinary: true,
                                                         cdhash: hash, executablePath: "/x", executable: exe).value, "file:2:3:/x")
        XCTAssertEqual(CredentialExecutableIdentity.make(teamID: "", signingID: "", codeSigningFlags: 0x1, platformBinary: false,
                                                         cdhash: Data(count: 20), executablePath: "/x", executable: exe).value, "file:2:3:/x")
    }

    // MARK: Exceptions (A3)

    func testOnlyTheOldestBlockIsForgottenWhenTheStoreIsFull() {
        var exceptions = CredentialExceptions()
        let ids = (0..<51).map { _ in UUID() }
        for (index, id) in ids.enumerated() {
            exceptions.record(id, access: .init(executable: ssh, file: .init(device: 1, inode: UInt64(100 + index)), operation: .open))
        }
        XCTAssertFalse(exceptions.approve(ids[0], now: now), "The oldest block was evicted")
        XCTAssertTrue(exceptions.approve(ids[49], now: now), "A recent block stays approvable after the 51st")
        XCTAssertTrue(exceptions.approve(ids[50], now: now))
    }

    func testExceptionCoversRetriesOfTheSameExecutableOnTheSameFileOnly() {
        var exceptions = CredentialExceptions()
        let id = UUID()
        let access = CredentialExceptions.Access(executable: ssh, file: key, operation: .open)
        XCTAssertFalse(exceptions.approve(id, now: now))
        XCTAssertFalse(exceptions.allows(access, now: now), "Unapproved block must stay denied")
        exceptions.record(id, access: access)
        XCTAssertFalse(exceptions.allows(access, now: now), "Recording a block does not approve it")
        XCTAssertTrue(exceptions.approve(id, now: now))
        XCTAssertFalse(exceptions.approve(id, now: now), "An event can be approved once")
        XCTAssertTrue(exceptions.allows(access, now: now + 299))
        XCTAssertFalse(exceptions.allows(access, now: now + 300), "Expired exception must deny")
        XCTAssertFalse(exceptions.allows(.init(executable: python, file: key, operation: .open), now: now), "Different executable")
        XCTAssertFalse(exceptions.allows(.init(executable: ssh, file: otherFile, operation: .open), now: now), "Different file")
        XCTAssertFalse(exceptions.allows(.init(executable: ssh, file: .init(device: 2, inode: 10), operation: .open), now: now), "Different device")
        XCTAssertFalse(exceptions.allows(.init(executable: ssh, file: key, operation: .link), now: now), "A read approval does not allow hard-linking")
    }

    func testAuthorizerAppliesExceptionToANewProcessOfTheSameExecutable() {
        var auth = authorizer()
        let target = file(".ssh/id_ed25519")
        let first = auth.decide(.open, sources: [target], scope: .agent, executable: ssh, now: now)
        XCTAssertEqual(first.decision, .deny("SSH private key"))
        XCTAssertEqual(first.file, target)
        let id = UUID()
        auth.exceptions.record(id, access: .init(executable: ssh, file: target.identity, operation: .open))
        XCTAssertTrue(auth.exceptions.approve(id, now: now))
        // A retried `ssh` is a new process (new audit token) running the same executable.
        let retry = auth.decide(.open, sources: [target], scope: .agent, executable: ssh, now: now + 10)
        XCTAssertEqual(retry.decision, .allow)
        XCTAssertTrue(retry.excepted)
        XCTAssertEqual(auth.decide(.open, sources: [target], scope: .agent, executable: python, now: now + 10).decision, .deny("SSH private key"))
        XCTAssertEqual(auth.decide(.open, sources: [file(".ssh/id_rsa", otherFile)], scope: .agent, executable: ssh, now: now + 10).decision,
                       .deny("SSH private key"))
        XCTAssertEqual(auth.decide(.open, sources: [target], scope: .agent, executable: ssh, now: now + 301).decision, .deny("SSH private key"))
    }

    // MARK: Authorization decisions (A1, A2, A4)

    func testUnscopedProcessesAndWriteOnlyOpensAreAllowed() {
        let auth = authorizer()
        for scope in [CredentialProtectionPolicy.Scope.other, .unknown] {
            for operation in CredentialOperation.allCases {
                XCTAssertEqual(auth.decide(operation, sources: [file(".ssh/id_rsa")], scope: scope, executable: ssh, now: now).decision, .allow)
            }
        }
        XCTAssertEqual(auth.decide(.open, sources: [file(".ssh/id_rsa")], reads: false, scope: .agent, executable: ssh, now: now).decision, .allow)
    }

    func testCopyLikeOperationsOnAProtectedSourceAreDenied() {
        let auth = authorizer()
        for operation in [CredentialOperation.rename, .link, .clone, .copyfile, .exchangedata] {
            let verdict = auth.decide(operation, sources: [file(".config/gh/hosts.yml")], scope: .agent, executable: python, now: now)
            XCTAssertEqual(verdict.decision, .deny("GitHub CLI token"), operation.rawValue)
            XCTAssertEqual(auth.decide(operation, sources: [file(".config/gh/hosts.yml")], scope: .installer, executable: python, now: now).decision,
                           .deny("GitHub CLI token"))
        }
    }

    func testUnrelatedFilesAreAllowedForEveryOperation() {
        let auth = authorizer()
        for operation in CredentialOperation.allCases {
            for relative in ["project/README.md", ".ssh/id_rsa.pub", ".npmrc", ".config/nvim"] {
                let kind: CredentialProtectionPolicy.FileKind = relative == ".config/nvim" ? .directory : .regular
                XCTAssertEqual(auth.decide(operation, sources: [file(relative, otherFile, kind: kind)], scope: .agent, executable: python, now: now).decision,
                               .allow, "\(operation) \(relative)")
            }
        }
    }

    func testMovingOrCloningAFolderThatHoldsCredentialsIsDeniedButOpeningItIsNot() {
        let auth = authorizer()
        let folder = file(".ssh", otherFile, kind: .directory)
        XCTAssertEqual(auth.decide(.rename, sources: [folder], scope: .agent, executable: python, now: now).decision, .deny("Folder containing credentials"))
        XCTAssertEqual(auth.decide(.clone, sources: [folder], scope: .agent, executable: python, now: now).decision, .deny("Folder containing credentials"))
        XCTAssertEqual(auth.decide(.rename, sources: [CredentialFileReference(path: home, kind: .directory, identity: otherFile)],
                                   scope: .agent, executable: python, now: now).decision, .deny("Home folder containing credentials"))
        // Listing ~/.ssh (opendir) stays allowed; only the keys inside are protected.
        XCTAssertEqual(auth.decide(.open, sources: [folder], scope: .agent, executable: python, now: now).decision, .allow)
        XCTAssertEqual(auth.decide(.rename, sources: [file("project", otherFile, kind: .directory)], scope: .agent, executable: python, now: now).decision, .allow)
    }

    func testExchangeDataDeniesWhenEitherSideIsProtected() {
        let auth = authorizer()
        let decoy = file("project/decoy", otherFile)
        for sources in [[decoy, file(".kube/config")], [file(".kube/config"), decoy]] {
            let verdict = auth.decide(.exchangedata, sources: sources, scope: .agent, executable: python, now: now)
            XCTAssertEqual(verdict.decision, .deny("Kubernetes credentials"))
            XCTAssertEqual(verdict.file?.identity, key)
        }
        XCTAssertEqual(auth.decide(.exchangedata, sources: [decoy, file("project/other", .init(device: 1, inode: 12))],
                                   scope: .agent, executable: python, now: now).decision, .allow)
    }

    func testIndexedIdentityCatchesAliasesAtUnprotectedPaths() {
        var auth = authorizer()
        auth.fileIndex = [key: "AWS credentials"]
        let alias = CredentialFileReference(path: "/tmp/innocent", kind: .regular, identity: key)
        for operation in CredentialOperation.allCases {
            XCTAssertEqual(auth.decide(operation, sources: [alias], scope: .agent, executable: python, now: now).decision, .deny("AWS credentials"))
        }
        XCTAssertEqual(auth.decide(.open, sources: [alias], scope: .unknown, executable: python, now: now).decision, .allow)
    }

    func testUnresolvedPathsFailOpenAndAreReported() {
        let auth = authorizer()
        let truncated = CredentialFileReference(path: home + "/.ssh/id_rsa", truncated: true, kind: .regular, identity: otherFile)
        let verdict = auth.decide(.rename, sources: [truncated], scope: .agent, executable: python, now: now)
        XCTAssertEqual(verdict.decision, .unresolvedPath)
        XCTAssertEqual(verdict.unresolvedPath, home + "/.ssh/id_rsa")
        // A protected other side still denies.
        XCTAssertEqual(auth.decide(.exchangedata, sources: [truncated, file(".netrc")], scope: .agent, executable: python, now: now).decision,
                       .deny("Registry or service credentials"))
    }

    func testExceptionForOneSideOfExchangeDoesNotCoverTheOther() {
        var auth = authorizer()
        let a = file(".kube/config"), b = file(".git-credentials", otherFile)
        let id = UUID()
        auth.exceptions.record(id, access: .init(executable: python, file: a.identity, operation: .exchangedata))
        XCTAssertTrue(auth.exceptions.approve(id, now: now))
        XCTAssertEqual(auth.decide(.exchangedata, sources: [a, b], scope: .agent, executable: python, now: now).decision, .deny("Git credentials"))
        XCTAssertEqual(auth.decide(.exchangedata, sources: [a, file("project/x", .init(device: 1, inode: 99))],
                                   scope: .agent, executable: python, now: now).decision, .allow)
    }
}
