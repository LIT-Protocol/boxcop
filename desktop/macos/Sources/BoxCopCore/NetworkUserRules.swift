import Foundation
import Darwin

/// Validation errors for user-configured outbound hostname rules.
/// Shared by the rule editor UI, IPC client validation, and the network extension filter so they always agree.
public enum NetworkHostRuleError: Error, LocalizedError, Equatable, Sendable {
    case empty
    case urlOrWhitespace
    case portOrBrackets
    case nonASCII
    case missingWildcardDomain
    case invalidWildcardPlacement
    case wildcardTooBroad
    case ipAddressUnsupported
    case emptyOrLeadingDot
    case singleLabelHost
    case invalidHostname
    case tooManyRules(Int)

    public var errorDescription: String? {
        switch self {
        case .empty:
            return "Enter a hostname such as example.test or a wildcard such as *.example.test."
        case .urlOrWhitespace:
            return "Enter a hostname only, without a URL scheme, path, or spaces (for example, example.test or *.example.test)."
        case .portOrBrackets:
            return "Enter a hostname without a port number or IP address."
        case .nonASCII:
            return "Use ASCII or Punycode hostnames only (for example, xn--bcher-kva.example)."
        case .missingWildcardDomain:
            return "A wildcard rule must name a domain after '*.', such as *.example.test."
        case .invalidWildcardPlacement:
            return "Only a single leading '*.' wildcard is supported (for example, *.example.test)."
        case .wildcardTooBroad:
            return "A wildcard rule needs at least a domain and top-level domain after '*.' (for example, *.example.test)."
        case .ipAddressUnsupported:
            return "IP addresses are not supported; enter a domain name such as example.test."
        case .emptyOrLeadingDot:
            return "Hostnames cannot start with a dot or contain empty labels (use *.example.test for subdomains)."
        case .singleLabelHost:
            return "Enter a full domain with at least two labels (for example, example.test)."
        case .invalidHostname:
            return "Enter a valid hostname using letters, digits, hyphens, and dots (for example, example.test or *.example.test)."
        case .tooManyRules(let limit):
            return "At most \(limit) outbound rules are supported. Remove an existing rule first."
        }
    }
}

/// A single validated user outbound hostname rule.
///
/// - `.exact("example.test")` matches only `example.test` (case-insensitive, optional trailing DNS dot).
/// - `.wildcard("example.test")` (written `*.example.test`) matches any direct or nested subdomain of
///   `example.test` (such as `api.example.test` or `a.b.example.test`). It does **not** match the bare
///   domain `example.test` and does **not** match unrelated hostnames ending in similar text such as
///   `notexample.test`.
public enum NetworkHostRule: Hashable, Sendable, Comparable {
    case exact(String)
    case wildcard(String)

    public var pattern: String {
        switch self {
        case .exact(let host): return host
        case .wildcard(let base): return "*.\(base)"
        }
    }

    public var isWildcard: Bool {
        if case .wildcard = self { return true }
        return false
    }

    public var summaryLabel: String {
        isWildcard ? "Subdomains only" : "Exact host"
    }

    public static func < (lhs: NetworkHostRule, rhs: NetworkHostRule) -> Bool {
        lhs.pattern < rhs.pattern
    }

    /// Parse and normalize a user-entered or persisted outbound hostname rule.
    public static func parse(_ raw: String) throws -> NetworkHostRule {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw NetworkHostRuleError.empty }
        if trimmed.contains("://") || trimmed.contains("/") || trimmed.contains("?") || trimmed.contains("#")
            || trimmed.contains(where: \.isWhitespace) {
            throw NetworkHostRuleError.urlOrWhitespace
        }
        guard trimmed.utf8.allSatisfy({ $0 < 128 }) else {
            throw NetworkHostRuleError.nonASCII
        }
        if trimmed.contains(":") || trimmed.contains("[") || trimmed.contains("]") {
            throw NetworkHostRuleError.portOrBrackets
        }
        if trimmed.contains("*") {
            if trimmed == "*" || trimmed == "*." {
                throw NetworkHostRuleError.missingWildcardDomain
            }
            guard trimmed.hasPrefix("*.") else {
                throw NetworkHostRuleError.invalidWildcardPlacement
            }
            let remainder = String(trimmed.dropFirst(2))
            guard !remainder.contains("*") else {
                throw NetworkHostRuleError.invalidWildcardPlacement
            }
            let base = try validateDomain(remainder, isWildcard: true)
            return .wildcard(base)
        }
        let host = try validateDomain(trimmed, isWildcard: false)
        return .exact(host)
    }

    private static func validateDomain(_ raw: String, isWildcard: Bool) throws -> String {
        var candidate = raw
        if candidate.hasSuffix(".") {
            candidate.removeLast()
        }
        if candidate.isEmpty {
            throw isWildcard ? NetworkHostRuleError.missingWildcardDomain : NetworkHostRuleError.emptyOrLeadingDot
        }
        if candidate.hasPrefix(".") || candidate.hasSuffix(".") || candidate.contains("..") {
            throw NetworkHostRuleError.emptyOrLeadingDot
        }
        let lowered = candidate.lowercased()
        let labels = lowered.split(separator: ".", omittingEmptySubsequences: false)
        if labels.count < 2 {
            let labelValid = labels.allSatisfy { label in
                !label.isEmpty && label.utf8.count <= 63 && label.first != "-" && label.last != "-" &&
                label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
            }
            if !labelValid {
                throw NetworkHostRuleError.invalidHostname
            }
            throw isWildcard ? NetworkHostRuleError.wildcardTooBroad : NetworkHostRuleError.singleLabelHost
        }
        if labels.allSatisfy({ !$0.isEmpty && $0.utf8.allSatisfy({ (48...57).contains($0) }) }) {
            throw NetworkHostRuleError.ipAddressUnsupported
        }
        guard let normalized = NetworkThreatPolicy.normalize(lowered) else {
            throw NetworkHostRuleError.invalidHostname
        }
        return normalized
    }

    /// Whether this rule matches an already-normalized ASCII hostname.
    public func matchesNormalized(_ host: String) -> Bool {
        switch self {
        case .exact(let target):
            return host == target
        case .wildcard(let base):
            guard host.count > base.count + 1 else { return false }
            guard host.hasSuffix(base) else { return false }
            let dotIndex = host.index(host.endIndex, offsetBy: -(base.count + 1))
            return host[dotIndex] == "."
        }
    }
}

/// Immutable in-memory matcher for user-configured outbound rules (separate from the bundled threat list).
///
/// Exact rules (`example.test`) match only that exact hostname.
/// Explicit wildcard rules (`*.example.test`) match direct and nested subdomains at DNS label boundaries
/// only — never the bare domain (`example.test`) and never unrelated hostnames with similar suffixes
/// (`notexample.test`).
public struct NetworkUserRulePolicy: Equatable, Sendable {
    public static let matchSource = "User outbound rule"
    public static let maxRules = 500
    public static let maxFileBytes = 256 * 1024

    public let rules: [NetworkHostRule]
    private let exactHosts: Set<String>
    private let wildcardBases: Set<String>

    public init(rules: [NetworkHostRule] = []) throws {
        var unique: [NetworkHostRule] = []
        var seen = Set<NetworkHostRule>()
        for rule in rules {
            if seen.insert(rule).inserted {
                unique.append(rule)
            }
        }
        guard unique.count <= Self.maxRules else {
            throw NetworkHostRuleError.tooManyRules(Self.maxRules)
        }
        unique.sort()
        var exact = Set<String>()
        var wildcards = Set<String>()
        for rule in unique {
            switch rule {
            case .exact(let host): exact.insert(host)
            case .wildcard(let base): wildcards.insert(base)
            }
        }
        self.rules = unique
        self.exactHosts = exact
        self.wildcardBases = wildcards
    }

    public init(text: String) throws {
        guard text.utf8.count <= Self.maxFileBytes else {
            throw CocoaError(.fileReadCorruptFile)
        }
        var parsed: [NetworkHostRule] = []
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            parsed.append(try NetworkHostRule.parse(line))
        }
        try self.init(rules: parsed)
    }

    public var patterns: [String] {
        rules.map(\.pattern)
    }

    public func serialize() -> String {
        if rules.isEmpty { return "" }
        return patterns.joined(separator: "\n") + "\n"
    }

    public func adding(_ raw: String) throws -> (policy: NetworkUserRulePolicy, rule: NetworkHostRule, added: Bool) {
        let rule = try NetworkHostRule.parse(raw)
        if rules.contains(rule) {
            return (self, rule, false)
        }
        let updated = try NetworkUserRulePolicy(rules: rules + [rule])
        return (updated, rule, true)
    }

    public func removing(_ raw: String) throws -> (policy: NetworkUserRulePolicy, rule: NetworkHostRule, removed: Bool) {
        let rule = try NetworkHostRule.parse(raw)
        let filtered = rules.filter { $0 != rule }
        let removed = filtered.count != rules.count
        let updated = try NetworkUserRulePolicy(rules: filtered)
        return (updated, rule, removed)
    }

    /// Match flow hostnames against user rules. Both independent macOS fields are checked so a benign URL
    /// cannot mask a blocked socket hostname.
    public func match(urlHost: String?, remoteHostname: String?, enabled: Bool = true) -> NetworkThreatMatch? {
        guard enabled, !rules.isEmpty else { return nil }
        for candidate in [urlHost, remoteHostname] {
            guard let host = NetworkThreatPolicy.normalize(candidate) else { continue }
            if exactHosts.contains(host) {
                return NetworkThreatMatch(
                    hostname: host,
                    source: Self.matchSource,
                    revision: "1",
                    reason: "Exact hostname matches your outbound rule \(host)",
                    rule: host
                )
            }
            if let matchedBase = matchingWildcardBase(for: host) {
                let pattern = "*.\(matchedBase)"
                return NetworkThreatMatch(
                    hostname: host,
                    source: Self.matchSource,
                    revision: "1",
                    reason: "Subdomain matches your outbound wildcard rule \(pattern)",
                    rule: pattern
                )
            }
        }
        return nil
    }

    private func matchingWildcardBase(for host: String) -> String? {
        guard !wildcardBases.isEmpty else { return nil }
        // Walk every strict parent domain at dot boundaries, stopping when fewer than two labels remain.
        var cursor = host.startIndex
        while let dot = host[cursor...].firstIndex(of: ".") {
            let parentStart = host.index(after: dot)
            guard parentStart < host.endIndex else { break }
            let parent = host[parentStart...]
            guard parent.contains(".") else { break }
            let parentString = String(parent)
            if wildcardBases.contains(parentString) {
                return parentString
            }
            cursor = parentStart
        }
        return nil
    }
}

/// Private, bounded file persistence for user outbound rules (`user-rules.txt`).
public struct NetworkUserRuleStore: Sendable {
    public static let filename = "user-rules.txt"
    public let url: URL
    public let requireRootOwner: Bool

    public init(directory: URL, requireRootOwner: Bool = false) {
        self.url = directory.appendingPathComponent(Self.filename)
        self.requireRootOwner = requireRootOwner
    }

    public func load() throws -> NetworkUserRulePolicy {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT { return try NetworkUserRulePolicy() }
            throw CocoaError(.fileReadNoPermission)
        }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0,
              info.st_mode & S_IFMT == S_IFREG,
              info.st_mode & 0o077 == 0,
              (!requireRootOwner || info.st_uid == 0),
              info.st_size <= Int64(NetworkUserRulePolicy.maxFileBytes) else {
            throw CocoaError(.fileReadNoPermission)
        }
        let data = try FileHandle(fileDescriptor: fd, closeOnDealloc: false).readToEnd() ?? Data()
        guard let text = String(data: data, encoding: .utf8) else {
            throw CocoaError(.fileReadCorruptFile)
        }
        return try NetworkUserRulePolicy(text: text)
    }

    public func save(_ policy: NetworkUserRulePolicy) throws {
        var existing = stat()
        if lstat(url.path, &existing) == 0 {
            guard existing.st_mode & S_IFMT == S_IFREG,
                  (!requireRootOwner || existing.st_uid == 0) else {
                throw CocoaError(.fileWriteNoPermission)
            }
        }
        // Create the replacement as 0600 from the start (never briefly umask-readable), flush it, then rename it
        // over the old file so readers see either the old or the new list, never a partial write.
        let bytes = Array(policy.serialize().utf8)
        let temp = url.deletingLastPathComponent()
            .appendingPathComponent(".\(Self.filename).\(UUID().uuidString).tmp")
        let fd = open(temp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw CocoaError(.fileWriteNoPermission) }
        var written = 0
        var ok = fchmod(fd, 0o600) == 0
        while ok && written < bytes.count {
            let count = bytes.withUnsafeBytes { write(fd, $0.baseAddress!.advanced(by: written), bytes.count - written) }
            if count < 0 && errno == EINTR { continue }
            if count <= 0 { ok = false; break }
            written += count
        }
        ok = ok && fsync(fd) == 0
        ok = close(fd) == 0 && ok
        guard ok, rename(temp.path, url.path) == 0 else {
            unlink(temp.path)
            throw CocoaError(.fileWriteUnknown)
        }
    }
}
