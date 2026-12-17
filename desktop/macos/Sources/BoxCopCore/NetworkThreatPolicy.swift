import Foundation

public struct NetworkThreatMatch: Codable, Sendable {
    public let hostname: String
    public let source: String
    public let revision: String
    public let reason: String
    public let rule: String?
    public init(hostname: String, source: String, revision: String, reason: String, rule: String? = nil) {
        self.hostname = hostname; self.source = source; self.revision = revision; self.reason = reason; self.rule = rule
    }
}

public struct NetworkThreatStatus: Codable, Sendable {
    public let enabled: Bool
    public let domainCount: Int
    public let source: String
    public let revision: String
    public let publishedAt: String
    public let error: String?
    public init(enabled: Bool, domainCount: Int, source: String, revision: String, publishedAt: String, error: String?) {
        self.enabled = enabled; self.domainCount = domainCount; self.source = source
        self.revision = revision; self.publishedAt = publishedAt; self.error = error
    }
}

/// Immutable in-memory list matches. No network, DNS lookup or payload inspection.
///
/// The bundled list is HaGeZi's `wildcard/*-onlydomains` format: each entry names a domain
/// together with all of its subdomains. A hostname therefore matches when it, or any parent
/// domain of at least two labels, is listed. Matching is by whole DNS labels, so a listed
/// `listed.example` blocks `cdn.listed.example` but not `notlisted.example`, and a bare
/// top-level domain is never looked up. A listed entry that is a public suffix (`firm.in`:
/// names under it belong to unrelated owners) is named in the manifest's `exactOnly` and
/// matches only itself. User rules (NetworkUserRulePolicy) keep their own
/// exact / `*.` semantics.
public struct NetworkThreatPolicy: Sendable {
    public static let testHostname = "malware-test.boxcop.test"
    public let domains: Set<String>
    public let exactOnly: Set<String>
    public let source: String
    public let revision: String
    public let publishedAt: String
    public init(text: String, source: String, revision: String, publishedAt: String, exactOnly: [String] = []) throws {
        guard text.utf8.count <= 8 * 1024 * 1024 else { throw CocoaError(.fileReadCorruptFile) }
        var domains = Set<String>()
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            guard let domain = Self.normalize(line) else { throw CocoaError(.fileReadCorruptFile) }
            domains.insert(domain)
        }
        guard !domains.isEmpty, domains.count <= 500_000 else { throw CocoaError(.fileReadCorruptFile) }
        self.domains = domains; self.exactOnly = Set(exactOnly.map { $0.lowercased() }); self.source = source; self.revision = revision; self.publishedAt = publishedAt
    }
    public static func normalize(_ value: String?) -> String? {
        guard var host = value, host.utf8.count <= 254, host.utf8.allSatisfy({ $0 < 128 }) else { return nil }
        if host.hasSuffix(".") { host.removeLast() }
        host = host.lowercased()
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, host.utf8.count <= 253,
              let tld = labels.last,
              tld.utf8.contains(where: { (97...122).contains($0) }),
              labels.allSatisfy({ label in
                  !label.isEmpty && label.utf8.count <= 63 && label.first != "-" && label.last != "-" &&
                  label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
              }) else { return nil }
        return host
    }
    public func match(urlHost: String?, remoteHostname: String?, enabled: Bool) -> NetworkThreatMatch? {
        guard enabled else { return nil }
        // Check both independent macOS fields: a benign URL must not mask a listed socket hostname.
        for candidate in [urlHost, remoteHostname] {
            guard let host = Self.normalize(candidate) else { continue }
            if host == Self.testHostname {
                return .init(hostname: host, source: "BoxCop harmless test", revision: "1", reason: "Reserved test hostname; no malware involved")
            }
            if let listed = listedDomain(covering: host) {
                let reason = listed == host
                    ? "Hostname appears in the bundled threat list"
                    : "Parent domain \(listed) appears in the bundled threat list, which covers its subdomains"
                return .init(hostname: host, source: source, revision: revision, reason: reason, rule: listed)
            }
        }
        return nil
    }
    /// The listed entry equal to `host` or to one of its parent domains, checked from the most
    /// specific name down to two labels. `host` must already be normalized.
    public func listedDomain(covering host: String) -> String? {
        var candidate = Substring(host)
        while true {
            guard let dot = candidate.firstIndex(of: ".") else { return nil }
            if domains.contains(String(candidate)), candidate.count == host.count || !exactOnly.contains(String(candidate)) {
                return String(candidate)
            }
            candidate = candidate[candidate.index(after: dot)...]
        }
    }
}
