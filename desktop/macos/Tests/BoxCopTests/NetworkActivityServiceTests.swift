import XCTest
import notify
@testable import BoxCopCore
@testable import BoxCopNetworkFilter

final class NetworkActivityServiceTests: XCTestCase {
    @MainActor func testAutomaticRetriesBackOffAndOnlyLaunchCanChooseOwner() throws {
        var scheduled: [(DispatchTime, DispatchTime, DispatchWorkItem)] = []
        var attempts = 0
        let startup = ActivityServiceStartup(notification: "local.boxcop.test." + UUID().uuidString,
                                              schedule: { scheduled.append((.now(), $0, $1)) }) { firstAttempt -> Int in
            XCTAssertEqual(firstAttempt, attempts == 0)
            attempts += 1
            if attempts <= 8 { throw CocoaError(.fileLocking) }
            return attempts
        }
        startup.start()
        startup.start()
        for delay in [1, 2, 4, 8, 16, 32, 60, 60] {
            XCTAssertEqual(scheduled.count, 1)
            let (scheduledAt, deadline, work) = try XCTUnwrap(scheduled.first)
            scheduled.removeFirst()
            XCTAssertLessThanOrEqual(deadline, scheduledAt + .seconds(delay))
            XCTAssertGreaterThan(deadline, scheduledAt + .seconds(delay - 1))
            work.perform()
        }
        XCTAssertTrue(scheduled.isEmpty)
        XCTAssertEqual(startup.current, 9)
    }

    @MainActor func testWakeBringsForwardPendingRetryAndLeavesLiveServiceAlone() async throws {
        let notification = "local.boxcop.test." + UUID().uuidString
        var scheduled: [DispatchWorkItem] = []
        let accelerated = expectation(description: "wake advances the retry")
        var attempts = 0
        let startup = ActivityServiceStartup(notification: notification, schedule: { _, work in
            scheduled.append(work)
            if scheduled.count == 3 { accelerated.fulfill() }
        }) { firstAttempt -> Int in
            attempts += 1
            XCTAssertEqual(firstAttempt, attempts == 1)
            if attempts < 3 { throw CocoaError(.fileLocking) }
            return attempts
        }
        startup.start()
        try XCTUnwrap(scheduled.first).perform()
        XCTAssertNil(startup.current)
        for _ in 0..<3 { XCTAssertEqual(notify_post(notification), UInt32(NOTIFY_STATUS_OK)) }
        await fulfillment(of: [accelerated], timeout: 5)
        XCTAssertEqual(scheduled.count, 3)
        XCTAssertTrue(try XCTUnwrap(scheduled.dropFirst().first).isCancelled)
        try XCTUnwrap(scheduled.last).perform()
        XCTAssertEqual(startup.current, 3)
        startup.start()
        XCTAssertEqual(attempts, 3)
    }

    private func event() -> NetworkActivityEvent {
        .init(remoteAddress: "192.0.2.1", remotePort: "443", localAddress: nil, localPort: nil,
              hostname: nil, hostnameSource: "unavailable", url: nil, transport: "tcp",
              socketFamily: 2, socketType: 1, socketProtocol: 6, flowType: "socket")
    }

    private func privateDirectory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        try NetworkActivityService.validateDirectory(directory)
        return directory
    }

    func testKeychainRecoveryResumesWritesAndReportsTheGap() throws {
        let directory = try privateDirectory()
        let key = Data(repeating: 7, count: 32)
        let original = event(), missed = event(), resumed = event()
        let cipher = JournalEncryption(purpose: "network") { _ in key }
        try NetworkActivityJournal(directory: directory, encryption: cipher).append(original)
        var lookups = 0
        let reader = JournalEncryption(purpose: "network") { create in
            XCTAssertFalse(create)
            lookups += 1
            if lookups == 1 { throw JournalEncryption.Failure.keychain(-25308) }
            return key
        }
        let history = NetworkJournalSession(directory: directory, encryption: reader)
        let now = DispatchTime.now()
        XCTAssertTrue(history.restore(now: now).isEmpty)
        XCTAssertNotNil(history.warning)
        history.append(missed, now: now + .seconds(59))
        XCTAssertEqual(lookups, 1)
        history.append(resumed, now: now + .seconds(60))
        XCTAssertEqual(lookups, 2)
        XCTAssertNil(history.warning)
        let events = try JSONDecoder().decode([NetworkActivityEvent].self, from: Data(history.export().utf8))
        XCTAssertEqual(events.map(\.id), [original.id, resumed.id])
        let page = history.workflow(after: nil, dropped: 0, startedAt: Date())
        XCTAssertEqual(try JSONDecoder().decode(NetworkWorkflowPage.self, from: Data(page.utf8)).writeFailures, 1)
    }

    func testUnreadableJournalRefusesWritesAndReportsUnavailableHistory() throws {
        let directory = try privateDirectory()
        let cipher = JournalEncryption(purpose: "network") { _ in Data(repeating: 7, count: 32) }
        let file = directory.appendingPathComponent("connections.jsonl")
        var invalid = try cipher.seal(Data("invalid JSON".utf8))
        invalid.append(10)
        try JournalEncryption.replacePrivate(file, data: invalid)
        let history = NetworkJournalSession(directory: directory, encryption: cipher)
        XCTAssertTrue(history.restore().isEmpty)
        XCTAssertNotNil(history.warning)
        XCTAssertEqual(history.retentionBytes, 0)
        history.append(event(), now: .now() + .seconds(120))
        XCTAssertEqual(history.failures, 1)
        XCTAssertEqual(history.export(), "Could not read connection history.")
        XCTAssertEqual(history.workflow(after: nil, dropped: 0, startedAt: Date()), "Network workflow history unavailable")
        XCTAssertEqual(try Data(contentsOf: file), invalid)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: directory.path)
        XCTAssertThrowsError(try NetworkActivityService.validateDirectory(directory))
    }
}
