import XCTest
@testable import BoxCopCore

final class NetworkUserRulesTests: XCTestCase {
    private func directory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    func testWildcardMatchesDirectAndNestedSubdomainsNotBareOrSimilarSuffix() throws {
        let policy = try NetworkUserRulePolicy(text: "*.example.test\n")

        // Direct subdomain
        for host in ["api.example.test", "API.EXAMPLE.TEST.", "cdn-1.example.test"] {
            let match = policy.match(urlHost: host, remoteHostname: nil)
            XCTAssertEqual(match?.hostname, host.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased())
            XCTAssertEqual(match?.rule, "*.example.test")
            XCTAssertEqual(match?.source, NetworkUserRulePolicy.matchSource)
        }

        // Nested subdomain
        for host in ["a.b.example.test", "deep.nested.sub.example.test"] {
            let match = policy.match(urlHost: nil, remoteHostname: host)
            XCTAssertEqual(match?.hostname, host)
            XCTAssertEqual(match?.rule, "*.example.test")
        }

        // Bare domain is NOT covered by *.example.test
        XCTAssertNil(policy.match(urlHost: "example.test", remoteHostname: "EXAMPLE.TEST."))

        // Unrelated hostnames ending in similar text are NOT covered
        for host in [
            "notexample.test",
            "bad-example.test",
            "sub.notexample.test",
            "example.test.other.test",
            "example.test.com",
            "other.test",
        ] {
            XCTAssertNil(policy.match(urlHost: host, remoteHostname: nil), "Should not match \(host)")
        }
    }

    func testSavedExactHostRulesPreserveExactSemanticsAlongsideWildcards() throws {
        let policy = try NetworkUserRulePolicy(text: """
            # Saved exact-host rule and a separate wildcard rule
            exact.example.test
            *.wild.example.test
            """)

        // Saved exact-host rule matches itself only, not its subdomains
        let exactMatch = policy.match(urlHost: "EXACT.EXAMPLE.TEST.", remoteHostname: nil)
        XCTAssertEqual(exactMatch?.hostname, "exact.example.test")
        XCTAssertEqual(exactMatch?.rule, "exact.example.test")
        XCTAssertNil(policy.match(urlHost: "sub.exact.example.test", remoteHostname: nil))
        XCTAssertNil(policy.match(urlHost: "notexact.example.test", remoteHostname: nil))

        // Wildcard rule matches its subdomains only, not its bare domain
        XCTAssertNil(policy.match(urlHost: "wild.example.test", remoteHostname: nil))
        let wildMatch = policy.match(urlHost: "a.b.wild.example.test", remoteHostname: nil)
        XCTAssertEqual(wildMatch?.rule, "*.wild.example.test")

        // Combining exact + wildcard covers both bare domain and subdomains explicitly
        let combined = try NetworkUserRulePolicy(text: "both.example.test\n*.both.example.test\n")
        XCTAssertEqual(combined.match(urlHost: "both.example.test", remoteHostname: nil)?.rule, "both.example.test")
        XCTAssertEqual(combined.match(urlHost: "sub.both.example.test", remoteHostname: nil)?.rule, "*.both.example.test")
        XCTAssertEqual(combined.match(urlHost: "a.b.both.example.test", remoteHostname: nil)?.rule, "*.both.example.test")
        XCTAssertNil(combined.match(urlHost: "notboth.example.test", remoteHostname: nil))
    }

    func testBothHostnameSourcesAreCheckedAndDisabledPolicyAllows() throws {
        let policy = try NetworkUserRulePolicy(text: "*.example.test\n")
        XCTAssertEqual(policy.match(urlHost: "safe.test", remoteHostname: "sub.example.test")?.hostname, "sub.example.test")
        XCTAssertEqual(policy.match(urlHost: "sub.example.test", remoteHostname: "safe.test")?.hostname, "sub.example.test")
        XCTAssertNil(policy.match(urlHost: "sub.example.test", remoteHostname: nil, enabled: false))
        XCTAssertNil(policy.match(urlHost: "192.0.2.1", remoteHostname: "::1"))
    }

    func testBundledThreatListCoversSubdomainsAndStaysSeparate() throws {
        let threatList = try NetworkThreatPolicy(
            text: "listed.example.test\n",
            source: "Synthetic threat list",
            revision: "1",
            publishedAt: "2026-12-01T00:00:00Z"
        )
        let userRules = try NetworkUserRulePolicy(text: "*.custom.example.test\n")

        // Threat list entries cover the domain and its subdomains (HaGeZi wildcard format) and reject `*.` syntax
        XCTAssertNotNil(threatList.match(urlHost: "listed.example.test", remoteHostname: nil, enabled: true))
        XCTAssertEqual(threatList.match(urlHost: "sub.listed.example.test", remoteHostname: nil, enabled: true)?.rule, "listed.example.test")
        XCTAssertNil(threatList.match(urlHost: "notlisted.example.test", remoteHostname: nil, enabled: true))
        XCTAssertThrowsError(try NetworkThreatPolicy(
            text: "*.listed.example.test\n",
            source: "Synthetic threat list",
            revision: "1",
            publishedAt: "2026-12-01T00:00:00Z"
        ))

        // User wildcard rule matches independently without altering threat list behavior
        XCTAssertNil(threatList.match(urlHost: "sub.custom.example.test", remoteHostname: nil, enabled: true))
        XCTAssertEqual(userRules.match(urlHost: "sub.custom.example.test", remoteHostname: nil)?.rule, "*.custom.example.test")
    }

    func testPunycodeAndNormalizationAgreeAcrossEditorAndFilter() throws {
        let rule = try NetworkHostRule.parse("  *.XN--BCHER-KVA.EXAMPLE.  ")
        XCTAssertEqual(rule, .wildcard("xn--bcher-kva.example"))
        XCTAssertEqual(rule.pattern, "*.xn--bcher-kva.example")
        XCTAssertEqual(rule.summaryLabel, "Subdomains only")

        let exact = try NetworkHostRule.parse("  API.Example.Test. ")
        XCTAssertEqual(exact, .exact("api.example.test"))
        XCTAssertEqual(exact.summaryLabel, "Exact host")

        let policy = try NetworkUserRulePolicy(rules: [rule, exact])
        XCTAssertEqual(policy.match(urlHost: "sub.xn--bcher-kva.example", remoteHostname: nil)?.rule, "*.xn--bcher-kva.example")
        XCTAssertNil(policy.match(urlHost: "xn--bcher-kva.example", remoteHostname: nil))
    }

    func testMalformedPatternsAreRejectedWithActionableMessages() {
        let cases: [(String, NetworkHostRuleError)] = [
            ("", .empty),
            ("   ", .empty),
            ("https://example.test", .urlOrWhitespace),
            ("*.example.test/path", .urlOrWhitespace),
            ("sub.example.test?a=1", .urlOrWhitespace),
            ("example.test extra", .urlOrWhitespace),
            ("example.test:443", .portOrBrackets),
            ("[::1]", .portOrBrackets),
            ("bücher.example", .nonASCII),
            ("*.bücher.example", .nonASCII),
            ("*", .missingWildcardDomain),
            ("*.", .missingWildcardDomain),
            ("*example.test", .invalidWildcardPlacement),
            ("**.example.test", .invalidWildcardPlacement),
            ("*.*.example.test", .invalidWildcardPlacement),
            ("a.*.example.test", .invalidWildcardPlacement),
            ("api*.example.test", .invalidWildcardPlacement),
            ("example.*", .invalidWildcardPlacement),
            ("*.com", .wildcardTooBroad),
            ("*.test", .wildcardTooBroad),
            ("192.0.2.1", .ipAddressUnsupported),
            ("*.192.0.2.1", .ipAddressUnsupported),
            (".example.test", .emptyOrLeadingDot),
            ("example..test", .emptyOrLeadingDot),
            ("example.test..", .emptyOrLeadingDot),
            ("*..example.test", .emptyOrLeadingDot),
            ("*.example.test..", .emptyOrLeadingDot),
            ("localhost", .singleLabelHost),
            ("com", .singleLabelHost),
            ("-bad.example.test", .invalidHostname),
            ("bad-.example.test", .invalidHostname),
            ("bad_host.example.test", .invalidHostname),
            ("*.-bad.example.test", .invalidHostname),
            (String(repeating: "a", count: 64) + ".example.test", .invalidHostname),
        ]
        for (input, expected) in cases {
            XCTAssertThrowsError(try NetworkHostRule.parse(input), "Expected rejection for '\(input)'") { error in
                guard let ruleError = error as? NetworkHostRuleError else {
                    return XCTFail("Unexpected error type for '\(input)': \(error)")
                }
                XCTAssertEqual(ruleError, expected, "Input: '\(input)'")
                XCTAssertFalse((ruleError.errorDescription ?? "").isEmpty, "Missing message for \(expected)")
            }
        }
    }

    func testRuleStoreRoundTripPreservesRulesAndRejectsSymlinksAndUnsafePermissions() throws {
        let dir = try directory()
        let store = NetworkUserRuleStore(directory: dir)
        XCTAssertEqual(try store.load().patterns, [])

        var policy = try NetworkUserRulePolicy()
        let (p1, r1, added1) = try policy.adding("EXAMPLE.TEST.")
        XCTAssertTrue(added1)
        XCTAssertEqual(r1.pattern, "example.test")
        let (p2, _, addedDup) = try p1.adding("example.test")
        XCTAssertFalse(addedDup)
        let (p3, r3, added3) = try p2.adding("*.example.test")
        XCTAssertTrue(added3)
        XCTAssertEqual(r3.pattern, "*.example.test")
        policy = p3

        try store.save(policy)
        let attrs = try FileManager.default.attributesOfItem(atPath: store.url.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)

        let loaded = try store.load()
        XCTAssertEqual(loaded.patterns, ["*.example.test", "example.test"])

        let (p4, _, removed) = try loaded.removing("*.EXAMPLE.TEST")
        XCTAssertTrue(removed)
        try store.save(p4)
        XCTAssertEqual(try store.load().patterns, ["example.test"])

        // Group/world-readable rule file is rejected
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: store.url.path)
        XCTAssertThrowsError(try store.load())

        // Symlink rule file is rejected without touching target
        let symDir = try directory()
        let victim = symDir.appendingPathComponent("victim")
        try Data("untouched".utf8).write(to: victim)
        try FileManager.default.createSymbolicLink(
            at: symDir.appendingPathComponent(NetworkUserRuleStore.filename),
            withDestinationURL: victim
        )
        let symStore = NetworkUserRuleStore(directory: symDir)
        XCTAssertThrowsError(try symStore.load())
        XCTAssertThrowsError(try symStore.save(p4))
        XCTAssertEqual(try String(contentsOf: victim), "untouched")
    }

    func testRuleStoreSaveReplacesUnsafeFileAtomicallyWithPrivateModeAndNoLeftovers() throws {
        let dir = try directory()
        let store = NetworkUserRuleStore(directory: dir)
        // A pre-existing world-readable rule file is replaced by a private one, not chmod-ed in place.
        try Data("example.test\n".utf8).write(to: store.url)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: store.url.path)
        XCTAssertThrowsError(try store.load())

        let previous = umask(0o022)
        defer { umask(previous) }
        try store.save(try NetworkUserRulePolicy(text: "*.example.test\n"))
        let attrs = try FileManager.default.attributesOfItem(atPath: store.url.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        XCTAssertEqual(try store.load().patterns, ["*.example.test"])

        try store.save(try NetworkUserRulePolicy())
        XCTAssertEqual(try store.load().patterns, [])
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: dir.path), [NetworkUserRuleStore.filename])
    }

    func testUserRuleEventDecisionFeedReasonAndSignedControlCommands() throws {
        let policy = try NetworkUserRulePolicy(text: "*.example.test\n")
        let match = try XCTUnwrap(policy.match(urlHost: "sub.example.test", remoteHostname: nil))
        let event = NetworkActivityEvent(
            remoteAddress: "192.0.2.1", remotePort: "443", localAddress: nil, localPort: nil,
            hostname: "sub.example.test", hostnameSource: "flow_url", url: nil, transport: "tcp",
            socketFamily: 2, socketType: 1, socketProtocol: 6, flowType: "socket", threat: match
        )
        XCTAssertEqual(event.decision, "blocked_user_rule")
        let decoded = try JSONDecoder().decode(NetworkActivityEvent.self, from: JSONEncoder().encode(event))
        XCTAssertEqual(decoded.decision, "blocked_user_rule")
        XCTAssertEqual(decoded.threat?.rule, "*.example.test")

        let feedEvent = try XCTUnwrap(FeedEvent(network: decoded))
        XCTAssertTrue(feedEvent.reason.contains("*.example.test"))
        XCTAssertFalse(feedEvent.reason.contains("known malware and phishing"))

        XCTAssertTrue(NetworkControlCommand.requiresSignedController("network-rule-add *.example.test"))
        XCTAssertTrue(NetworkControlCommand.requiresSignedController("network-rule-remove *.example.test"))
    }
}
