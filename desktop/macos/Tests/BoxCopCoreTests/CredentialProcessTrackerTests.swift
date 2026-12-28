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
    func testExceptionsExpireAndDoNotCrossProcessesOrFiles() {
        var exceptions = CredentialExceptions()
        let id = UUID(), now: TimeInterval = 1000
        let access = CredentialExceptions.Access(process: Data([1]), device: 1, inode: 2)
        XCTAssertFalse(exceptions.approve(id, now: now))
        exceptions.record(id, access: access)
        XCTAssertTrue(exceptions.approve(id, now: now))
        XCTAssertFalse(exceptions.approve(id, now: now))
        XCTAssertTrue(exceptions.allows(access, now: now + 299))
        XCTAssertFalse(exceptions.allows(access, now: now + 300))
        XCTAssertFalse(exceptions.allows(.init(process: Data([2]), device: 1, inode: 2), now: now))
        XCTAssertFalse(exceptions.allows(.init(process: Data([1]), device: 1, inode: 3), now: now))
        XCTAssertFalse(exceptions.allows(.init(process: Data([1]), device: 2, inode: 2), now: now))
    }

    func testExecRetiresReplacedTokenSoRepeatedForkExecExitNeverExhaustsCapacity() {
        var tracker = CredentialProcessTracker(capacity: 3)
        let agent = Data([1])
        XCTAssertEqual(tracker.scope(token: agent, parent: nil, responsible: nil, trustedAgent: true), .agent)
        for i in 1...50 {
            let forkToken = Data([2, UInt8(i & 0xff), 0])
            let execToken = Data([2, UInt8(i & 0xff), 1])
            tracker.fork(parent: agent, child: forkToken)
            XCTAssertEqual(tracker.exec(oldToken: forkToken, newToken: execToken, parent: agent, responsible: agent, trustedAgent: false), .agent)
            XCTAssertFalse(tracker.contains(forkToken))
            XCTAssertTrue(tracker.contains(execToken))
            tracker.exit(token: execToken)
        }
        XCTAssertFalse(tracker.degraded)
        XCTAssertEqual(tracker.trackedCount, 1)
    }

    func testOnlyTheOldestBlockIsForgottenWhenTheStoreIsFull() {
        var exceptions = CredentialExceptions()
        let ids = (0..<51).map { _ in UUID() }
        for (index, id) in ids.enumerated() {
            exceptions.record(id, access: .init(process: Data([1]), device: 1, inode: UInt64(100 + index)))
        }
        XCTAssertFalse(exceptions.approve(ids[0], now: 1000), "The oldest block was evicted")
        XCTAssertTrue(exceptions.approve(ids[49], now: 1000), "A recent block stays approvable after the 51st")
        XCTAssertTrue(exceptions.approve(ids[50], now: 1000))
    }
}
