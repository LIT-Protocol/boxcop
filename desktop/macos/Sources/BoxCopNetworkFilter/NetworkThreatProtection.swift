import Foundation
import CryptoKit
import BoxCopCore
import Darwin

/// Policy evaluation is independent of the logging service and its bounded queue.
final class NetworkThreatProtection: @unchecked Sendable {
    private let policy: NetworkThreatPolicy?
    private let loadError: String?
    private let lock = NSLock()
    private var enabled = true
    private var settingsError: String?
    private var userRules = try! NetworkUserRulePolicy()
    private var userRulesLoadError: String?
    private let settingsURL = NetworkActivityService.root.appendingPathComponent("threat-blocking.txt")
    private let userRuleStore = NetworkUserRuleStore(directory: NetworkActivityService.root, requireRootOwner: true)
    private struct Manifest: Decodable {
        let source: String
        let revision: String
        let publishedAt: String
        let sha256: String
        let count: Int
        let exactOnly: [String]?
    }

    init() {
        do {
            guard let root = Bundle.main.resourceURL?.appendingPathComponent("ThreatDomains") else { throw CocoaError(.fileNoSuchFile) }
            let manifest = try JSONDecoder().decode(Manifest.self, from: Data(contentsOf: root.appendingPathComponent("manifest.json")))
            let data = try Data(contentsOf: root.appendingPathComponent("domains.txt"))
            guard data.count <= 8 * 1024 * 1024,
                  SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == manifest.sha256,
                  let text = String(data: data, encoding: .utf8) else { throw CocoaError(.fileReadCorruptFile) }
            let loaded = try NetworkThreatPolicy(text: text, source: manifest.source, revision: manifest.revision, publishedAt: manifest.publishedAt,
                                                 exactOnly: manifest.exactOnly ?? [])
            guard loaded.domains.count == manifest.count else { throw CocoaError(.fileReadCorruptFile) }
            policy = loaded
            loadError = nil
        } catch {
            policy = nil
            loadError = "Bundled threat list unavailable. Connections are only observed."
        }
        var rootValidated = false
        do {
            for path in ["/Library", "/Library/Application Support", NetworkActivityService.root.path] {
                var info = stat()
                if lstat(path, &info) != 0 {
                    if errno == ENOENT && path == NetworkActivityService.root.path { return }
                    throw CocoaError(.fileReadNoPermission)
                }
                guard info.st_mode & S_IFMT == S_IFDIR, info.st_uid == 0, info.st_mode & 0o022 == 0 else {
                    throw CocoaError(.fileReadNoPermission)
                }
            }
            rootValidated = true
            let fd = open(settingsURL.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            if fd < 0 {
                if errno != ENOENT {
                    throw CocoaError(.fileReadNoPermission)
                }
            } else {
                defer { close(fd) }
                var info = stat()
                guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == 0,
                      info.st_mode & 0o077 == 0, info.st_size <= 16 else { throw CocoaError(.fileReadNoPermission) }
                let data = try FileHandle(fileDescriptor: fd, closeOnDealloc: false).readToEnd() ?? Data()
                guard let setting = String(data: data, encoding: .utf8), ["enabled", "disabled"].contains(setting) else {
                    throw CocoaError(.fileReadCorruptFile)
                }
                enabled = setting == "enabled"
            }
        } catch {
            enabled = false
            settingsError = "Cannot read blocking preference. Re-enable threat blocking to retry."
        }
        if rootValidated {
            do {
                userRules = try userRuleStore.load()
                userRulesLoadError = nil
            } catch {
                userRules = try! NetworkUserRulePolicy()
                userRulesLoadError = Self.unreadableUserRulesMessage
            }
        } else {
            // The storage directory exists but failed validation: saved rules were not read, so say so
            // instead of presenting an empty list as if no rules were saved.
            userRulesLoadError = Self.unreadableUserRulesMessage
        }
    }

    private static let unreadableUserRulesMessage =
        "Cannot read saved outbound rules. Custom rules are inactive; adding or removing a rule replaces the unreadable saved list."

    /// Rules an edit should start from. After a failed load, retry once so a recovered file is not overwritten
    /// with only the new rule; report whether the edit will replace a still-unreadable saved list.
    private func userRulesForEdit() -> (rules: NetworkUserRulePolicy, replacesUnreadable: Bool) {
        let (current, failed) = lock.withLock { (userRules, userRulesLoadError != nil) }
        guard failed else { return (current, false) }
        if let reloaded = try? userRuleStore.load() {
            lock.withLock {
                userRules = reloaded
                userRulesLoadError = nil
            }
            return (reloaded, false)
        }
        return (current, true)
    }

    func match(urlHost: String?, remoteHostname: String?) -> NetworkThreatMatch? {
        let (active, rules) = lock.withLock { (enabled, userRules) }
        if let threat = policy?.match(urlHost: urlHost, remoteHostname: remoteHostname, enabled: active) {
            return threat
        }
        return rules.match(urlHost: urlHost, remoteHostname: remoteHostname, enabled: active)
    }

    func userRulePatterns() -> [String] {
        lock.withLock { userRules.patterns }
    }

    func userRulesError() -> String? {
        lock.withLock { userRulesLoadError }
    }

    func status() -> NetworkThreatStatus {
        lock.withLock {
            NetworkThreatStatus(
                enabled: enabled,
                domainCount: policy?.domains.count ?? 0,
                source: policy?.source ?? "Unavailable",
                revision: policy?.revision ?? "unavailable",
                publishedAt: policy?.publishedAt ?? "unavailable",
                error: loadError ?? settingsError
            )
        }
    }

    /// Invoked only for the signed app on the control socket (NetworkControlCommand.requiresSignedController).
    func setEnabled(_ value: Bool) -> String {
        do {
            // Parent directory has already been validated and created by NetworkActivityService.
            try Data((value ? "enabled" : "disabled").utf8).write(to: settingsURL, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: settingsURL.path)
            lock.withLock {
                enabled = value
                settingsError = nil
            }
            return value ? "Threat-domain blocking enabled." : "Threat-domain blocking off. Connections are still logged."
        } catch {
            return "Could not save the blocking preference; no change was applied."
        }
    }

    /// Invoked only for the signed app on the control socket (NetworkControlCommand.requiresSignedController).
    func addUserRule(_ raw: String) -> String {
        let (current, replacesUnreadable) = userRulesForEdit()
        do {
            let (updated, rule, added) = try current.adding(raw)
            if !added {
                return "\(rule.pattern) is already on your outbound block list."
            }
            try userRuleStore.save(updated)
            lock.withLock {
                userRules = updated
                userRulesLoadError = nil
            }
            let message = rule.isWildcard
                ? "Added wildcard rule \(rule.pattern) (matches subdomains only, not the bare domain)."
                : "Added exact-host rule \(rule.pattern)."
            return replacesUnreadable ? message + " The unreadable saved rule list was replaced." : message
        } catch let error as NetworkHostRuleError {
            return error.localizedDescription
        } catch {
            return "Could not save outbound rules; no change was applied."
        }
    }

    /// Invoked only for the signed app on the control socket (NetworkControlCommand.requiresSignedController).
    func removeUserRule(_ raw: String) -> String {
        let (current, _) = userRulesForEdit()
        do {
            let (updated, rule, removed) = try current.removing(raw)
            if !removed {
                return "\(rule.pattern) is not on your outbound block list."
            }
            try userRuleStore.save(updated)
            lock.withLock {
                userRules = updated
                userRulesLoadError = nil
            }
            return "Removed outbound rule \(rule.pattern)."
        } catch let error as NetworkHostRuleError {
            return error.localizedDescription
        } catch {
            return "Could not save outbound rules; no change was applied."
        }
    }
}
