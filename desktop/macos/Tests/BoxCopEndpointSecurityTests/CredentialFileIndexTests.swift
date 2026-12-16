import XCTest
import Darwin
import BoxCopCore
@testable import BoxCopEndpointSecurity

final class CredentialFileIndexTests: XCTestCase {
    private var root: URL!
    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    }
    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: root) }

    @discardableResult
    private func write(_ relative: String) throws -> URL {
        let url = root.appendingPathComponent(relative)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("synthetic fixture".utf8).write(to: url)
        return url
    }
    private func identity(_ url: URL) -> CredentialFileID {
        var info = stat()
        XCTAssertEqual(stat(url.path, &info), 0)
        return CredentialFileID(info)
    }

    func testExistingAliasesMatchWithoutReadingContentsAndRefreshTracksReplacement() throws {
        let secret = try write(".aws/credentials")
        let alias = root.appendingPathComponent("alias")
        try FileManager.default.linkItem(at: secret, to: alias)
        let old = CredentialFileIndex.load(homes: [root.path])
        XCTAssertEqual(old[identity(alias)], "AWS credentials")
        let symlink = root.appendingPathComponent("symlink")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: secret)
        XCTAssertEqual(old[identity(symlink)], "AWS credentials")
        try FileManager.default.removeItem(at: secret)
        try write(".aws/credentials")
        XCTAssertNil(old[identity(secret)])
        XCTAssertEqual(CredentialFileIndex.load(homes: [root.path])[identity(secret)], "AWS credentials")
    }

    func testIndexesExtendedCredentialSetAndNonConventionalSSHKeys() throws {
        let expected: [String: String] = [
            ".ssh/work_github": "SSH private key", ".ssh/id_ed25519": "SSH private key",
            ".git-credentials": "Git credentials", ".docker/config.json": "Docker registry credentials",
            ".config/gh/hosts.yml": "GitHub CLI token", ".kube/config": "Kubernetes credentials",
            ".gnupg/private-keys-v1.d/ABCDEF.key": "GnuPG private key", ".gnupg/secring.gpg": "GnuPG private key",
            ".azure/msal_token_cache.json": "Azure CLI credentials",
            ".config/gcloud/credentials.db": "Google Cloud credentials",
            ".config/gcloud/legacy_credentials/a@example.com/adc.json": "Google Cloud credentials",
            ".aws/sso/cache/token.json": "AWS SSO credentials"
        ]
        var urls: [String: URL] = [:]
        for relative in expected.keys { urls[relative] = try write(relative) }
        let ignored = try [".npmrc", ".ssh/id_ed25519.pub", ".ssh/known_hosts", ".ssh/config", ".ssh/config.d/work",
                           ".gnupg/pubring.kbx", ".docker/daemon.json"].map(write)
        let index = CredentialFileIndex.load(homes: [root.path])
        for (relative, category) in expected {
            XCTAssertEqual(index[identity(urls[relative]!)], category, relative)
        }
        for url in ignored {
            XCTAssertNil(index[identity(url)], url.path)
        }
        XCTAssertEqual(index.count, expected.count)
    }

    func testSymlinkedCredentialFolderIsStillIndexed() throws {
        // `~/.ssh` kept elsewhere (a dotfiles checkout) and linked into the home folder.
        let key = try write("dotfiles/ssh/work_github")
        let publicKey = try write("dotfiles/ssh/work_github.pub")
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent(".ssh"),
                                                   withDestinationURL: root.appendingPathComponent("dotfiles/ssh"))
        let index = CredentialFileIndex.load(homes: [root.path])
        XCTAssertEqual(index[identity(key)], "SSH private key")
        XCTAssertNil(index[identity(publicKey)])
    }

    func testFileKindComesFromStatMode() {
        XCTAssertEqual(CredentialProtectionPolicy.FileKind(mode: S_IFREG | 0o600), .regular)
        XCTAssertEqual(CredentialProtectionPolicy.FileKind(mode: S_IFDIR | 0o700), .directory)
        XCTAssertEqual(CredentialProtectionPolicy.FileKind(mode: S_IFSOCK | 0o600), .other)
        XCTAssertEqual(CredentialProtectionPolicy.FileKind(mode: S_IFLNK | 0o777), .other)
    }
}
