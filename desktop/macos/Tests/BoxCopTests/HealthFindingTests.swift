import XCTest
import BoxCopCore
@testable import BoxCop

final class HealthFindingTests: XCTestCase {
    private func advisory(_ state: String = "unresolved", id: String = "browser-review",
                          revision: String? = nil, fixed: String = "Verify with vendor") -> [String: String] {
        var row = ["id": id, "state": state, "source": "https://example.test/report", "verification": "primary_reviewed",
                   "prerequisites": "Uses a built-in browser.", "remediation": "Check the vendor's guidance.",
                   "affected_range": "Unknown", "fixed_versions": fixed]
        if let revision { row["review_scope"] = "installation"; row["reviewed_at"] = revision }
        if state == "fix_reported" { row["reported_fix_date"] = "2026-10-01"; row["build_date"] = "2026-12-18" }
        return row
    }

    private func report(_ advisories: [[String: String]], version: String = "1.0", path: String = "/Applications/Editor.app") throws -> SoftwareInventoryReport {
        let record: [String: Any] = ["id": "obs", "name": "editor-browser", "version": version, "kind": "app_bundle",
                                     "path": path, "advisories": advisories]
        let item: [String: Any] = ["id": "item", "name": "editor-browser", "versions": version, "location": path,
                                   "adapter": "review", "detail": "Verify the build.", "observation_ids": ["obs"]]
        let json: [String: Any] = ["schema": "boxcop.software-inventory.v2", "generated_at": "2026-12-21", "reviewed_at": "2026-12-21",
                                   "incomplete": false, "issues": [], "coverage": "Apps", "elapsed_ms": 1,
                                   "records": [record], "remediation_items": [item]]
        return try XCTUnwrap(SoftwareInventory.decode(JSONSerialization.data(withJSONObject: json)))
    }

    @MainActor func testReportedFixIsAvailableForReferenceWithoutAnAlertOrAction() throws {
        let model = try Fixtures.model(.protected)
        model.inventory = try report([advisory("fix_reported")])
        XCTAssertEqual(model.inventory?.reportedFixes.first?.advisories.first?.buildDate, "2026-12-18")
        XCTAssertEqual(model.inventory?.reportedFixes.first?.advisories.first?.reportedFixDate, "2026-10-01")
        XCTAssertTrue(model.activeFindings.isEmpty)
        XCTAssertTrue(model.activeFixItems.isEmpty)
        XCTAssertTrue(model.findingItems.isEmpty)
        XCTAssertFalse(model.needsYou.contains { $0.id == "findings" })
        XCTAssertTrue(model.ignoredFindings.isEmpty)

        model.inventory = try report([advisory("fix_reported"), advisory("affected_version", id: "other", fixed: "2.0")])
        XCTAssertEqual(model.inventory?.reportedFixes.first?.advisories.map(\.id), ["browser-review"])
        XCTAssertEqual(model.activeFindings.first?.advisories.map(\.id), ["other"])
        XCTAssertEqual(model.activeFixItems.map(\.id), ["item"])
        XCTAssertEqual(model.events.first { $0.status == .finding }?.title, "editor-browser 1.0 has a known security issue")
        let steps = try XCTUnwrap(model.agentInstructions(for: model.activeFixItems))
        XCTAssertFalse(steps.contains("For embedded-browser findings"))
        XCTAssertFalse(steps.contains("fix_reported"))
        XCTAssertTrue(steps.contains("other"))
    }

    @MainActor func testInstallationReviewSurvivesUpdateAndRelaunchUntilEvidenceChanges() throws {
        let suite = "HealthTests." + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let model = AppModel(defaults: defaults, preview: true)
        let review = advisory(revision: "2026-12-21")
        model.inventory = try report([review])
        let original = try XCTUnwrap(model.activeFindings.first)
        let finding = original.identity(for: original.advisories[0])
        XCTAssertNotNil(finding.reviewRevision)
        model.ignoreFinding(finding)
        XCTAssertTrue(model.activeFixItems.isEmpty)

        let reopened = AppModel(defaults: defaults, preview: true)
        reopened.inventory = try report([review], version: "1.1")
        XCTAssertTrue(reopened.activeFindings.isEmpty)
        let updated = try XCTUnwrap(reopened.inventory?.records.first)
        XCTAssertEqual(original.historyKey(for: original.advisories[0]), updated.historyKey(for: updated.advisories[0]))
        reopened.inventory = try report([review], path: "/other/Editor.app")
        XCTAssertEqual(reopened.activeFindings.count, 1)
        for field in ["source", "affected_range", "prerequisites", "remediation"] {
            var revised = review
            revised[field] = "Revised guidance"
            reopened.inventory = try report([revised])
            let visible = try XCTUnwrap(reopened.activeFindings.first)
            XCTAssertNotEqual(original.historyKey(for: original.advisories[0]), visible.historyKey(for: visible.advisories[0]))
        }
        for change in [advisory(revision: "2026-12-22"), advisory(revision: "2026-12-21", fixed: "1.2"),
                       advisory("affected_version", revision: "2026-12-21"), advisory("update_available", revision: "2026-12-21"),
                       advisory(id: "another", revision: "2026-12-21"), advisory(), advisory("unknown")] {
            reopened.inventory = try report([change])
            let visible = try XCTUnwrap(reopened.activeFindings.first)
            XCTAssertNotEqual(original.historyKey(for: original.advisories[0]), visible.historyKey(for: visible.advisories[0]))
        }
        reopened.inventory = try report([review], version: "1.1")
        reopened.restoreFinding(finding)
        XCTAssertEqual(reopened.activeFixItems.map(\.id), ["item"])
        XCTAssertTrue(IgnoredSoftwareFindings.load(from: defaults).isEmpty)
    }

    @MainActor func testOnlyFullyInactiveActionsDisappearAndLossOfBuildEvidenceReopensReview() throws {
        let model = try Fixtures.model(.protected)
        var inventory = try report([advisory("fix_reported")])
        func action(_ id: String, _ observations: [String]) -> SoftwareFixItem {
            SoftwareFixItem(id: id, name: "editor-browser", versions: "1.0", location: "/Applications/Editor.app",
                            adapter: "review", detail: "Check the build.", observationIds: observations)
        }
        inventory.remediationItems = [action("reported", ["obs"]), action("mixed", ["obs", "other"]),
                                      action("unmatched", ["other"]), action("unlinked", [])]
        model.inventory = inventory
        XCTAssertEqual(model.activeFixItems.map(\.id), ["mixed", "unmatched", "unlinked"])
        model.inventory = try report([advisory()])
        XCTAssertTrue(try XCTUnwrap(model.inventory).reportedFixes.isEmpty)
        XCTAssertEqual(model.activeFindings.count, 1)
        XCTAssertEqual(model.activeFixItems.map(\.id), ["item"])
    }

    @MainActor func testDismissingRevisedGuidanceKeepsOneRestoreChoicePerInstallation() throws {
        let model = try Fixtures.model(.protected)
        func dismiss(_ date: String, _ path: String) throws -> SoftwareFindingIdentity {
            model.inventory = try report([advisory(revision: date)], path: path)
            let item = try XCTUnwrap(model.activeFindings.first)
            let finding = item.identity(for: item.advisories[0])
            model.ignoreFinding(finding)
            return finding
        }
        let other = try dismiss("2026-12-21", "/other/Editor.app")
        _ = try dismiss("2026-12-21", "/Applications/Editor.app")
        let current = try dismiss("2026-12-22", "/Applications/Editor.app")
        XCTAssertEqual(model.ignoredFindings, [current, other])
        model.restoreFinding(current)
        XCTAssertEqual(model.activeFindings.count, 1)
        XCTAssertEqual(model.ignoredFindings, [other])
    }

    @MainActor func testEventsKeepTheOriginalTimeAcrossRoutineUpdatesAndResurfaceNewGuidance() throws {
        let model = try Fixtures.model(.protected)
        let first = Date(timeIntervalSince1970: 1_800_000_000)
        let review = advisory(revision: "2026-12-21")
        func check(_ rows: [[String: String]], _ version: String, _ offset: TimeInterval) throws -> Date {
            let inventory = try report(rows, version: version)
            model.inventory = inventory
            model.recordFindingTimes(in: inventory, at: first.addingTimeInterval(offset))
            return try XCTUnwrap(model.findingItems.first).checkedAt
        }
        XCTAssertEqual(try check([review], "1.0", 0), first)
        XCTAssertEqual(try check([review], "1.1", 300), first)
        let revised = advisory(revision: "2026-12-22")
        XCTAssertEqual(try check([revised], "1.1", 600), first.addingTimeInterval(600))
        let affected = advisory("affected_version", id: "cve", fixed: "2.0")
        XCTAssertEqual(try check([revised, affected], "1.1", 900), first.addingTimeInterval(900))
        XCTAssertEqual(try check([revised, affected], "1.2", 1200), first.addingTimeInterval(1200))
        XCTAssertEqual(try check([revised], "1.2", 1500), first.addingTimeInterval(600))
    }

    @MainActor func testExistingEventTimeSurvivesMigrationAndRelaunch() throws {
        let suite = "HealthTests." + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let first = Date(timeIntervalSince1970: 1_800_000_000)
        defaults.set(["obs|1.0": first.timeIntervalSince1970], forKey: "boxcop.inventory.firstSeen")
        let review = advisory(revision: "2026-12-21")
        let model = AppModel(defaults: defaults, preview: true)
        let inventory = try report([review])
        model.inventory = inventory
        XCTAssertEqual(model.findingItems.first?.checkedAt, first)
        model.recordFindingTimes(in: inventory, at: first.addingTimeInterval(300))
        XCTAssertNil(model.findingFirstSeen["obs|1.0"])
        let reopened = AppModel(defaults: defaults, preview: true)
        reopened.inventory = try report([review], version: "1.1")
        XCTAssertEqual(reopened.findingItems.first?.checkedAt, first)
    }

    @MainActor func testUpgradingConsumesTheLegacyNotificationOnceAndPreservesUnseenFindings() throws {
        let suite = "HealthTests." + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let key = "boxcop.inventory.notified"
        let legacy = "obs|1.0|browser-review|unresolved"
        defaults.set([legacy, "unscanned"], forKey: key)
        let model = AppModel(defaults: defaults, preview: true)
        let review = advisory(revision: "2026-12-21")
        model.inventory = try report([review])
        XCTAssertFalse(model.recordFindingNotifications(incomplete: true))
        let saved = try XCTUnwrap(defaults.stringArray(forKey: key))
        XCTAssertTrue(saved.contains("unscanned"))
        XCTAssertFalse(saved.contains(legacy))
        model.inventory = try report([review], version: "1.1")
        XCTAssertFalse(model.recordFindingNotifications(incomplete: false))
        XCTAssertEqual(defaults.stringArray(forKey: key)?.count, 1)
        model.inventory = try report([advisory(revision: "2026-12-22")])
        XCTAssertTrue(model.recordFindingNotifications(incomplete: false))
        XCTAssertFalse(model.recordFindingNotifications(incomplete: false))
        model.inventory = try report([advisory("affected_version", revision: "2026-12-22")])
        XCTAssertTrue(model.recordFindingNotifications(incomplete: false))
    }

    @MainActor func testAgentStepsKeepEachActiveVersionWithItsOwnEvidence() throws {
        let model = try Fixtures.model(.protected)
        func record(_ id: String, _ version: String, _ rows: [[String: String]]) -> [String: Any] {
            ["id": id, "name": "editor-browser", "version": version, "kind": "app_bundle",
             "path": "/Apps/\(id).app", "advisories": rows]
        }
        var earlier = advisory()
        earlier["reported_fix_date"] = "2026-10-01"
        earlier["build_date"] = "2026-09-30"
        let records = [record("ignored", "1.0", [advisory()]), record("active", "1.1", [earlier]),
                       record("reported", "1.2", [advisory("fix_reported")]), record("other", "1.3", [advisory()])]
        let item: [String: Any] = ["id": "item", "name": "editor-browser", "versions": "1.0, 1.1, 1.2", "location": "/Apps",
                                   "adapter": "review", "detail": "Verify the build.", "observation_ids": ["ignored", "active", "reported"]]
        let json: [String: Any] = ["schema": "boxcop.software-inventory.v2", "generated_at": "2026-12-21", "reviewed_at": "2026-12-21",
                                   "incomplete": false, "issues": [], "coverage": "Apps", "elapsed_ms": 1,
                                   "records": records, "remediation_items": [item]]
        model.inventory = try XCTUnwrap(SoftwareInventory.decode(JSONSerialization.data(withJSONObject: json)))
        let ignored = try XCTUnwrap(model.activeFindings.first)
        model.ignoreFinding(ignored.identity(for: ignored.advisories[0]))
        let text = try XCTUnwrap(model.agentInstructions(for: model.activeFixItems))
        let data = try XCTUnwrap(text.components(separatedBy: "BoxCop scan evidence (JSON):\n").last?.data(using: .utf8))
        let evidence = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let installs = try XCTUnwrap(evidence["installations"] as? [[String: Any]])
        XCTAssertEqual(installs.count, 1)
        XCTAssertEqual(installs.first?["versions"] as? String, "1.1")
        XCTAssertEqual(installs.first?["path"] as? String, "/Apps/active.app")
        let rows = try XCTUnwrap(installs.first?["advisories"] as? [[String: String]])
        XCTAssertEqual(rows.first?["reportedFixDate"], "2026-10-01")
        XCTAssertEqual(rows.first?["buildDate"], "2026-09-30")
    }

    @MainActor func testLegacyAndVersionSpecificChoicesStayNarrow() throws {
        let model = try Fixtures.model(.protected)
        let legacy = #"[{"name":"editor-browser","path":"/Applications/Editor.app","version":"1.0","kind":"app_bundle","advisoryID":"browser-review","state":"unresolved","fixedVersions":"Verify with vendor"}]"#
        model.ignoredFindings = try JSONDecoder().decode(Set<SoftwareFindingIdentity>.self, from: Data(legacy.utf8))
        for row in [advisory(), advisory(revision: "2026-12-21")] {
            model.inventory = try report([row])
            XCTAssertTrue(model.activeFindings.isEmpty)
            model.inventory = try report([row], version: "1.1")
            XCTAssertEqual(model.activeFindings.count, 1)
        }
        for row in [advisory(), advisory(revision: ""), advisory("affected_version", revision: "2026-12-21"),
                    advisory("update_available", revision: "2026-12-21")] {
            let first = try report([row]).records[0]
            let next = try report([row], version: "1.1").records[0]
            XCTAssertNotEqual(first.identity(for: first.advisories[0]), next.identity(for: next.advisories[0]))
            XCTAssertNotEqual(first.historyKey(for: first.advisories[0]), next.historyKey(for: next.advisories[0]))
        }
    }

    @MainActor func testIgnoreTargetsOneActiveAdvisoryAndRespectsBusyState() throws {
        let model = try Fixtures.model(.protected)
        model.inventory = try report([advisory(), advisory("affected_version", id: "other", fixed: "1.1")])
        let item = try XCTUnwrap(model.activeFindings.first)
        let confirmed = item.identity(for: item.advisories[1])
        XCTAssertEqual(model.findingItems.first?.assessment, .affected)
        model.inventoryBusy = true
        model.ignoreFinding(confirmed)
        model.inventoryBusy = false
        model.fixBusy = true
        model.ignoreFinding(confirmed)
        model.fixBusy = false
        XCTAssertTrue(model.ignoredFindings.isEmpty)
        model.ignoreFinding(confirmed)
        XCTAssertEqual(model.activeFindings.first?.advisories.map(\.id), ["browser-review"])
        XCTAssertEqual(model.activeFixItems.map(\.id), ["item"])
        let event = try XCTUnwrap(model.events.first { $0.status == .finding })
        XCTAssertEqual(event.title, "editor-browser 1.0 needs a security review")
        XCTAssertFalse(event.subject.contains("fixed in"))
        model.inventory = try report([advisory()], version: "1.1")
        model.ignoreFinding(item.identity(for: item.advisories[0]))
        XCTAssertEqual(model.ignoredFindings, [confirmed], "A stale button cannot dismiss a different build.")
    }
}
