import XCTest
import Darwin
@testable import BoxCopEndpointSecurity

final class CredentialFileIndexTests: XCTestCase {
    func testExistingAliasesMatchWithoutReadingContentsAndRefreshTracksReplacement() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root.appendingPathComponent(".aws"), withIntermediateDirectories: true)
        let secret = root.appendingPathComponent(".aws/credentials")
        try Data("synthetic fixture".utf8).write(to: secret)
        let alias = root.appendingPathComponent("alias")
        try FileManager.default.linkItem(at: secret, to: alias)
        var info = stat()
        XCTAssertEqual(stat(alias.path, &info), 0)
        let old = CredentialFileIndex.load(homes: [root.path])
        XCTAssertEqual(old[CredentialFileID(info)], "AWS credentials")
        let symlink = root.appendingPathComponent("symlink")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: secret)
        XCTAssertEqual(stat(symlink.path, &info), 0)
        XCTAssertEqual(old[CredentialFileID(info)], "AWS credentials")
        try FileManager.default.removeItem(at: secret)
        try Data("replacement fixture".utf8).write(to: secret)
        XCTAssertEqual(stat(secret.path, &info), 0)
        XCTAssertNil(old[CredentialFileID(info)])
        XCTAssertEqual(CredentialFileIndex.load(homes: [root.path])[CredentialFileID(info)], "AWS credentials")
    }

    private func identity(_ url: URL) -> CredentialFileID {
        var info = stat()
        XCTAssertEqual(stat(url.path, &info), 0)
        return CredentialFileID(info)
    }
    private func write(_ root: URL, _ relative: String) throws -> URL {
        let url = root.appendingPathComponent(relative)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("synthetic fixture".utf8).write(to: url)
        return url
    }

    func testIndexesTheWiderCredentialSetAndLeavesNpmConfigurationOut() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let expected: [String: String] = [
            ".ssh/work_github": "SSH private key", ".ssh/id_ed25519": "SSH private key",
            ".git-credentials": "Git credentials", ".docker/config.json": "Docker registry credentials",
            ".cargo/credentials.toml": "Cargo registry credentials", ".cargo/credentials": "Cargo registry credentials",
            ".config/gh/hosts.yml": "GitHub CLI token", ".kube/config": "Kubernetes credentials",
            ".gnupg/private-keys-v1.d/ABCDEF.key": "GnuPG private key",
            ".config/gcloud/legacy_credentials/a@example.com/adc.json": "Google Cloud credentials",
            ".aws/sso/cache/token.json": "AWS SSO credentials"
        ]
        var urls: [String: URL] = [:]
        for relative in expected.keys { urls[relative] = try write(root, relative) }
        let ignored = try [".npmrc", ".ssh/id_ed25519.pub", ".ssh/known_hosts", ".ssh/config", ".gnupg/pubring.kbx",
                           ".docker/daemon.json", ".cargo/config.toml"].map { try write(root, $0) }
        let snapshot = CredentialFileIndex.loadSnapshot(homes: [root.path])
        let index = snapshot.files
        for (relative, category) in expected { XCTAssertEqual(index[identity(urls[relative]!)], category, relative) }
        for url in ignored { XCTAssertNil(index[identity(url)], url.path) }
        XCTAssertEqual(index.count, expected.count)
        XCTAssertEqual(snapshot.directories[identity(root.appendingPathComponent(".cargo"))], "Cargo credential folder")
    }

    func testSymlinkedCredentialFolderIsStillIndexed() throws {
        // `~/.ssh` kept elsewhere (a dotfiles checkout) and linked into the home folder.
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let key = try write(root, "dotfiles/ssh/work_github")
        let publicKey = try write(root, "dotfiles/ssh/work_github.pub")
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent(".ssh"),
                                                   withDestinationURL: root.appendingPathComponent("dotfiles/ssh"))
        let index = CredentialFileIndex.load(homes: [root.path])
        XCTAssertEqual(index[identity(key)], "SSH private key")
        XCTAssertNil(index[identity(publicKey)])
    }

    func testSymlinkedCargoHomeIsIndexedAndTracksReplacement() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let cred = try write(root, "dotfiles/cargo/credentials.toml")
        let legacy = try write(root, "dotfiles/cargo/credentials")
        let config = try write(root, "dotfiles/cargo/config.toml")
        let cargoDir = root.appendingPathComponent("dotfiles/cargo")
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent(".cargo"),
                                                   withDestinationURL: cargoDir)
        let first = CredentialFileIndex.loadSnapshot(homes: [root.path])
        XCTAssertEqual(first.files[identity(cred)], "Cargo registry credentials")
        XCTAssertEqual(first.files[identity(legacy)], "Cargo registry credentials")
        XCTAssertNil(first.files[identity(config)])
        XCTAssertEqual(first.directories[identity(cargoDir)], "Cargo credential folder")
        try FileManager.default.removeItem(at: cred)
        try Data("[registry]\ntoken = \"replacement\"\n".utf8).write(to: cred)
        XCTAssertNil(first.files[identity(cred)])
        let refreshed = CredentialFileIndex.loadSnapshot(homes: [root.path])
        XCTAssertEqual(refreshed.files[identity(cred)], "Cargo registry credentials")
    }
}
