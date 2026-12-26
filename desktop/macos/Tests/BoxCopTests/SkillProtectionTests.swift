import XCTest
import BoxCopCore
@testable import BoxCop

final class SkillProtectionTests: XCTestCase {
    private func finding(_ id: String, confirmed: Bool = false) -> SkillFinding {
        SkillFinding(id: id, path: "/example/.agents/skills/\(id)", rule: "fixture",
                     reason: "Review this inert fixture.", confirmed: confirmed, observedAt: 1_000)
    }

    private func report(_ findings: [SkillFinding], _ quarantine: [HeldSkill], incomplete: Bool = false) -> SkillReport {
        SkillReport(schema: "boxcop.skill-protection.v1", checkedAt: 2_000, checked: 4, incomplete: incomplete,
                    incompletePaths: [], hashOnly: 0, feedRevision: 1, feedPublishedAt: 1_800, stale: false, findings: findings, quarantined: quarantine)
    }

    @MainActor func testOnlyNewConfirmedMatchesNotifyAndReceiptsSurviveRestart() throws {
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let skills = SkillProtection(defaults: defaults)
        var moved = 0, installed = 0
        skills.onConfirmed = { moved += $0; installed += $1 }
        let review = finding("review")
        let known = finding("confirmed", confirmed: true)
        let manual = HeldSkill(id: "manual", item: review)
        let automatic = HeldSkill(id: "automatic", item: known)
        skills.apply(report([review], []))
        XCTAssertEqual(skills.events.first?.actions.first, .openHealth)
        XCTAssertEqual(skills.events.first?.layer, .skillProtection)
        skills.apply(report([], [manual]))
        XCTAssertEqual(moved + installed, 0)
        skills.apply(report([], [manual, automatic]))
        skills.apply(report([], [], incomplete: true))
        skills.apply(report([], [manual, automatic]))
        XCTAssertEqual(moved, 1)
        XCTAssertEqual(installed, 0)
        let relaunched = SkillProtection(defaults: defaults)
        relaunched.onConfirmed = skills.onConfirmed
        relaunched.apply(report([known], [automatic]))
        XCTAssertEqual(moved, 1)
        XCTAssertEqual(installed, 1)
        XCTAssertEqual(Set(relaunched.events.map(\.id)).count, 2)
    }

    @MainActor func testReviewedSkillsReturnOnChangeAndNeverSuppressConfirmedMalware() throws {
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let first = SkillProtection(defaults: defaults)
        let item = finding("original")
        first.apply(report([item], []))
        first.markReviewed(item, reviewed: true)
        XCTAssertTrue(first.findings.isEmpty)
        let reopened = SkillProtection(defaults: defaults)
        reopened.apply(report([item, finding("changed")], []))
        XCTAssertEqual(reopened.reviewed, [item])
        XCTAssertEqual(reopened.findings, [finding("changed")])
        let confirmed = finding("original", confirmed: true)
        reopened.apply(report([confirmed], []))
        reopened.markReviewed(confirmed, reviewed: true)
        XCTAssertEqual(reopened.findings, [confirmed])
        XCTAssertTrue(reopened.reviewed.isEmpty)
        reopened.apply(report([item], []))
        reopened.markReviewed(item, reviewed: false)
        XCTAssertEqual(reopened.findings, [item])
    }

    @MainActor func testBulkReviewLeavesConfirmedAndUnverifiableFindingsVisible() throws {
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let skills = SkillProtection(defaults: defaults)
        var partial = finding("partial")
        partial.unlisted = true
        let known = finding("known", confirmed: true)
        let items = [finding("one"), partial, known, finding("two")]
        skills.apply(report(items, []))
        skills.markAllReviewed()
        XCTAssertEqual(skills.reviewed, [finding("one"), finding("two")])
        XCTAssertEqual(skills.findings, [partial, known])
        XCTAssertTrue(skills.needsAttention)
        let reopened = SkillProtection(defaults: defaults)
        reopened.apply(report(items, []))
        XCTAssertEqual(reopened.findings, [partial, known])
    }

    @MainActor func testPauseWaitsForCancelledMoveBeforeReloadingRecoveryRecords() async throws {
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(suite)
        let directory = home.appendingPathComponent("data")
        try FileManager.default.createDirectory(at: directory.appendingPathComponent("skill-protection/quarantine"), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: home) }
        var suspended: CheckedContinuation<Data?, Never>?
        var reads = 0
        let skills = SkillProtection(defaults: defaults, home: home.path, directory: directory) { args in
            switch args[1] {
            case "protect": return await withCheckedContinuation { suspended = $0 }
            case "held":
                reads += 1
                return Data(#"{"incomplete":false,"quarantined":[{"id":"receipt","item":{"id":"skill","path":"/fixture","rule":"fixture","reason":"fixture","confirmed":true,"unlisted":false,"observed_at":123}}]}"#.utf8)
            default: return nil
            }
        }
        skills.start()
        for _ in 0..<100 where suspended == nil { try await Task.sleep(for: .milliseconds(10)) }
        let protecting = try XCTUnwrap(suspended)
        skills.stop()
        await Task.yield()
        XCTAssertTrue(skills.busy)
        XCTAssertEqual(reads, 0)
        protecting.resume(returning: nil)
        for _ in 0..<100 where skills.busy { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(reads, 1)
        XCTAssertEqual(skills.held.map(\.id), ["receipt"])
        XCTAssertNil(skills.report)
        XCTAssertNil(skills.actionError)
        XCTAssertFalse(skills.failed)
    }

    @MainActor func testRestoreRequiresAnExplicitWarningForNewlyConfirmedFilesAndChecksTheResult() async throws {
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let entry = HeldSkill(id: "receipt", item: finding("manual"))
        let answers = [#"{"restored":false,"reason":"confirmed"}"#, #"{"restored":false,"reason":"changed"}"#,
                       "{}", #"{"restored":true}"#]
        var calls = [[String]]()
        let skills = SkillProtection(defaults: defaults) { args in
            calls.append(args)
            return Data(answers[calls.count - 1].utf8)
        }
        skills.apply(report([], [entry]))
        for index in answers.indices {
            skills.restore(entry)
            for _ in 0..<100 where skills.busy { try await Task.sleep(for: .milliseconds(10)) }
            XCTAssertEqual(calls.last?.contains("--allow-confirmed"), index > 0)
            if index < 3 {
                XCTAssertTrue(skills.warnsOnRestore(entry))
                XCTAssertEqual(skills.held, [entry])
                XCTAssertNotNil(skills.actionError)
                if index == 1 { XCTAssertTrue(skills.actionError?.contains("Show in Finder") == true) }
            }
        }
        XCTAssertTrue(skills.held.isEmpty)
        XCTAssertNil(skills.actionError)
    }

    @MainActor func testDisabledAndPausedAreQuietAndOnlyScheduledRefreshUsesTheNetwork() async throws {
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(suite)
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: home) }
        let project = home.appendingPathComponent("project").path
        let response = Data(#"{"schema":"boxcop.skill-protection.v1","checked_at":100,"checked":1,"incomplete":false,"needs_attention":false,"incomplete_paths":[],"unmatched_locks":[],"hash_only":0,"deferred":0,"omitted_findings":12,"feed_revision":1,"feed_published_at":0,"stale":true,"findings":[],"quarantined":[]}"#.utf8)
        var calls = [[String]]()
        let skills = SkillProtection(defaults: defaults, home: home.path, directory: home.appendingPathComponent("data")) { args in
            calls.append(args)
            return args[1] == "refresh" ? nil : response
        }
        skills.setProjects([home.path, project, "/", project, "relative", "/bad\nproject", "/../project",
                            "/invalid\u{202e}", "/long/" + String(repeating: "é", count: 512)])
        XCTAssertTrue(skills.skippedProjects)
        XCTAssertEqual(skills.projects, [project])
        skills.check()
        skills.updateFeed()
        XCTAssertTrue(calls.isEmpty)
        skills.start()
        for _ in 0..<100 where skills.busy || !skills.updateFailed { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(skills.report?.checked, 1)
        XCTAssertEqual(skills.report?.omittedFindings, 12)
        XCTAssertFalse(skills.needsAttention)
        XCTAssertTrue(skills.updateFailed)
        XCTAssertFalse(skills.failed)
        XCTAssertEqual(calls.filter { $0[1] == "refresh" }.count, 1)
        XCTAssertTrue(calls.filter { $0[1] == "refresh" }.allSatisfy { !$0.contains(project) })
        XCTAssertTrue(calls.contains { $0[1] == "protect" && $0.contains(project) })
        XCTAssertTrue(calls.filter { $0[1] == "protect" }.allSatisfy { $0.suffix(2) == ["--project", project] && $0.count == 6 })
        skills.check()
        skills.check()
        for _ in 0..<100 where skills.busy { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(calls.filter { $0[1] == "refresh" }.count, 1)
        let count = calls.count
        skills.stop()
        skills.updateFeed()
        skills.check()
        await Task.yield()
        XCTAssertNil(skills.report)
        XCTAssertEqual(calls.count, count)
        XCTAssertNil(defaults.object(forKey: SkillProtection.checkedKey))
    }

    @MainActor func testScopeAndCoverageStatus() throws {
        let paths = SkillWatcher.paths(home: "/example", projects: ["/work"])
        XCTAssertEqual(paths.count, 10)
        XCTAssertTrue(paths.contains("/example/.agents/.skill-lock.json"))
        XCTAssertTrue(paths.contains("/work/skills-lock.json"))
        XCTAssertFalse(paths.contains("/example"))
        let model = try Fixtures.model(.protected)
        XCTAssertEqual(model.layer(.skillProtection).state, .on)
        model.skills.apply(report([finding("example")], [], incomplete: true))
        XCTAssertEqual(model.layer(.skillProtection).state, .on)
        XCTAssertFalse(model.needsYou.contains { $0.id.hasPrefix("skill") })
        XCTAssertTrue(model.events.contains { $0.layer == .skillProtection })
        var failedMove = report([finding("failed", confirmed: true)], [], incomplete: true)
        failedMove.needsAttention = true
        model.skills.apply(failedMove)
        XCTAssertEqual(model.layer(.skillProtection).state, .needsSetup)
        XCTAssertTrue(model.needsYou.contains { $0.id == "skill-coverage" && $0.text.contains("still installed") })
        model.paused = true
        XCTAssertEqual(model.layer(.skillProtection).state, .off)
        XCTAssertEqual(LayerRules.skillProtection(engineAvailable: false, wanted: true, checked: true, needsAttention: false).state, .unavailable)
        XCTAssertEqual(LayerRules.skillProtection(engineAvailable: true, wanted: true, checked: false, needsAttention: false).state, .needsSetup)
    }

    @MainActor func testContinuousWritesCoalesceButTheFinalChangeIsChecked() async {
        let trailing = expectation(description: "one trailing check")
        var checks = 0
        let handler = SkillWatcher.Handler(interval: 0.1) {
            checks += 1
            if checks > 1 { trailing.fulfill() }
        }
        handler.receive()
        XCTAssertEqual(checks, 1)
        for _ in 0..<100 { handler.receive() }
        XCTAssertEqual(checks, 1)
        await fulfillment(of: [trailing], timeout: 3)
        withExtendedLifetime(handler) { XCTAssertEqual(checks, 2) }
    }

    @MainActor func testFileEventsReachNestedHelpersInWatchedFolders() async throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).resolvingSymlinksInPath()
        let helper = tmp.appendingPathComponent(".agents/skills/sample/node_modules/example/index.js")
        try FileManager.default.createDirectory(at: helper.deletingLastPathComponent(), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let changed = expectation(description: "file changed under node_modules")
        changed.assertForOverFulfill = false
        let watcher = try XCTUnwrap(SkillWatcher(paths: SkillWatcher.paths(home: tmp.path, projects: [])) {
            changed.fulfill()
        })
        try Data("// inert".utf8).write(to: helper)
        await fulfillment(of: [changed], timeout: 8)
        withExtendedLifetime(watcher) {}
    }

    @MainActor func testNewSkillRootAppearingAfterStartupTriggersCheck() async throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).resolvingSymlinksInPath()
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let changed = expectation(description: "first installation in a new folder")
        changed.assertForOverFulfill = false
        let marker = tmp.appendingPathComponent(".cursor/skills/new/SKILL.md")
        let watcher = try XCTUnwrap(SkillWatcher(paths: SkillWatcher.paths(home: tmp.path, projects: [])) {
            if FileManager.default.fileExists(atPath: marker.path) { changed.fulfill() }
        })
        try FileManager.default.createDirectory(at: marker.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("inert".utf8).write(to: marker)
        await fulfillment(of: [changed], timeout: 8)
        withExtendedLifetime(watcher) {}
    }
}
