import XCTest
import notify
@testable import BoxCopCore
@testable import BoxCopNetworkFilter

final class NetworkActivityServiceTests: XCTestCase {
    @MainActor func testWakeRetriesFailedStartupAndLeavesLiveServiceAlone() async {
        let notification = "local.boxcop.test." + UUID().uuidString
        var tries = 0
        let retried = expectation(description: "automatic retry")
        let ready = expectation(description: "service started after wakeup")
        let startup = ActivityServiceStartup(notification: notification) { () throws -> Int in
            tries += 1
            if tries == 2 { retried.fulfill() }
            if tries < 3 { throw CocoaError(.fileLocking) }
            ready.fulfill()
            return tries
        }
        startup.start()
        startup.start()
        XCTAssertEqual(tries, 1)
        XCTAssertNil(startup.current)
        await fulfillment(of: [retried], timeout: 5)
        XCTAssertEqual(notify_post(notification), UInt32(NOTIFY_STATUS_OK))
        await fulfillment(of: [ready], timeout: 5)
        XCTAssertEqual(startup.current, 3)
        startup.start()
        XCTAssertEqual(tries, 3)
    }

    func testUnreadableJournalCannotDisableControlOrAllowWritesToDamagedHistory() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        try NetworkActivityService.validateDirectory(directory)
        let cipher = JournalEncryption(purpose: "network") { _ in Data(repeating: 7, count: 32) }
        let file = directory.appendingPathComponent("connections.jsonl")
        var invalid = try cipher.seal(Data("invalid JSON".utf8))
        invalid.append(10)
        try JournalEncryption.replacePrivate(file, data: invalid)
        let (journal, events) = NetworkActivityService.restoreHistory(in: directory, encryption: cipher)
        XCTAssertNil(journal)
        XCTAssertTrue(events.isEmpty)
        XCTAssertEqual(try Data(contentsOf: file), invalid)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: directory.path)
        XCTAssertThrowsError(try NetworkActivityService.validateDirectory(directory))
    }
}
