import XCTest
@testable import BoxCopCore

final class CredentialProcessTrackerTests: XCTestCase {
    func testAgentSignatureMustBeValidAndMatchBothTeamAndIdentifier() {
        XCTAssertTrue(CredentialAgentIdentity.recognized(team: "2DC432GLL2", identifier: "codex", flags: 1))
        XCTAssertFalse(CredentialAgentIdentity.recognized(team: "OTHER12345", identifier: "codex", flags: 1))
        XCTAssertFalse(CredentialAgentIdentity.recognized(team: "2DC432GLL2", identifier: "other", flags: 1))
        XCTAssertFalse(CredentialAgentIdentity.recognized(team: "2DC432GLL2", identifier: "codex", flags: 0))
        XCTAssertFalse(CredentialAgentIdentity.recognized(team: "2DC432GLL2", identifier: "codex", flags: 3))
    }
    func testScopeRequiresTrustedIdentityOrTrackedAncestry() {
        var tracker = CredentialProcessTracker()
        let agent = Data([1]), child = Data([2]), grandchild = Data([3])
        XCTAssertEqual(tracker.scope(token: child, parent: agent, responsible: nil, trustedAgent: false), .unknown)
        XCTAssertEqual(tracker.scope(token: agent, parent: nil, responsible: nil, trustedAgent: true), .agent)
        tracker.fork(parent: agent, child: child)
        tracker.exit(token: agent)
        XCTAssertEqual(tracker.scope(token: child, parent: nil, responsible: nil, trustedAgent: false), .agent)
        XCTAssertEqual(tracker.scope(token: grandchild, parent: child, responsible: nil, trustedAgent: false), .agent)
        tracker.exit(token: child)
        XCTAssertEqual(tracker.scope(token: Data([2, 1]), parent: nil, responsible: nil, trustedAgent: false), .unknown)
        XCTAssertEqual(tracker.scope(token: child, parent: nil, responsible: nil, trustedAgent: false), .unknown)
    }
    func testResponsibleProcessAndCapacityDegradation() {
        var tracker = CredentialProcessTracker(capacity: 1)
        let agent = Data([1])
        _ = tracker.scope(token: agent, parent: nil, responsible: nil, trustedAgent: true)
        XCTAssertEqual(tracker.scope(token: Data([2]), parent: nil, responsible: agent, trustedAgent: false), .agent)
        XCTAssertTrue(tracker.degraded)
        var fresh = CredentialProcessTracker()
        fresh.lostEvents()
        XCTAssertTrue(fresh.degraded)
    }
    func testBlockEventSummaryNamesTheOperationAndDecodesOlderReports() throws {
        XCTAssertEqual(CredentialBlockEvent(process: "/usr/bin/git", credential: "Git credentials").summary,
                       "Blocked git from reading Git credentials.")
        XCTAssertEqual(CredentialBlockEvent(process: "/bin/cp", credential: "Folder containing credentials", operation: .clone).summary,
                       "Blocked cp from cloning Folder containing credentials.")
        let legacy = #"{"id":"6F9619FF-8B86-D011-B42D-00C04FC964FF","date":0,"process":"/bin/cat","credential":"AWS credentials"}"#
        let decoded = try JSONDecoder().decode(CredentialBlockEvent.self, from: Data(legacy.utf8))
        XCTAssertNil(decoded.operation)
        XCTAssertEqual(decoded.summary, "Blocked cat from reading AWS credentials.")
    }
}
