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
        XCTAssertEqual(finding.reviewRevision, "2026-12-21")
        model.ignoreFinding(finding)
        XCTAssertTrue(model.activeFixItems.isEmpty)

        let reopened = AppModel(defaults: defaults, preview: true)
        reopened.inventory = try report([review], version: "1.1")
        XCTAssertTrue(reopened.activeFindings.isEmpty)
        let updated = try XCTUnwrap(reopened.inventory?.records.first)
        XCTAssertEqual(original.notificationKey(for: original.advisories[0]), updated.notificationKey(for: updated.advisories[0]))
        reopened.inventory = try report([review], path: "/other/Editor.app")
        XCTAssertEqual(reopened.activeFindings.count, 1)
        for change in [advisory(revision: "2026-12-22"), advisory(revision: "2026-12-21", fixed: "1.2"),
                       advisory("affected_version", revision: "2026-12-21"), advisory("update_available", revision: "2026-12-21"),
                       advisory(id: "another", revision: "2026-12-21"), advisory(), advisory("unknown")] {
            reopened.inventory = try report([change])
            let visible = try XCTUnwrap(reopened.activeFindings.first)
            XCTAssertNotEqual(original.notificationKey(for: original.advisories[0]), visible.notificationKey(for: visible.advisories[0]))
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
            XCTAssertNotEqual(first.notificationKey(for: first.advisories[0]), next.notificationKey(for: next.advisories[0]))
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
