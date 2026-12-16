import XCTest
@testable import BoxCopCore

final class NetworkActivityTests: XCTestCase {
    private func event(_ host: String = "192.0.2.1") -> NetworkActivityEvent {
        .init(remoteAddress: host, remotePort: "443", localAddress: nil, localPort: nil,
              hostname: nil, hostnameSource: "unavailable", url: nil, transport: "tcp",
              socketFamily: 2, socketType: 1, socketProtocol: 6, flowType: "socket")
    }
    private func blockedEvent(_ host: String = "blocked.example", at timestamp: Date = Date(), address: String = "192.0.2.9") -> NetworkActivityEvent {
        let threat = NetworkThreatMatch(hostname: host, source: "Threat list", revision: "r1", reason: "listed")
        return .init(timestamp: timestamp, remoteAddress: address, remotePort: "443", localAddress: nil, localPort: nil,
                     hostname: host, hostnameSource: "flow_remote_hostname", url: nil, transport: "tcp",
                     socketFamily: 2, socketType: 1, socketProtocol: 6, flowType: "socket", threat: threat)
    }
    private func directory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }
    func testHostnameProvenanceAndUnknownIdentitySurviveExport() throws {
        XCTAssertEqual(NetworkActivityEvent.destination(urlHost: "example.org", remoteHostname: "other.org").source, "flow_url")
        XCTAssertEqual(NetworkActivityEvent.destination(urlHost: nil, remoteHostname: "example.org").name, "example.org")
        XCTAssertNil(NetworkActivityEvent.destination(urlHost: nil, remoteHostname: nil).name)
        let decoded = try JSONDecoder().decode(NetworkActivityEvent.self, from: JSONEncoder().encode(event()))
        XCTAssertNil(decoded.process.pid)
        XCTAssertNil(decoded.hostname)
        XCTAssertEqual(decoded.remoteAddress, "192.0.2.1")
        XCTAssertEqual(decoded.decision, "observed_allowed")
    }
    func testJournalPersistsAcrossRestartAndRotatesWithinBound() throws {
        let dir = try directory(), limit = 2048
        let journal = try NetworkActivityJournal(directory: dir, limit: limit, encryption: try journalTestCipher())
        var last: NetworkActivityEvent!
        for _ in 0..<25 { last = event(); try journal.append(last) }
        let restored = try NetworkActivityJournal(directory: dir, limit: limit, encryption: try journalTestCipher()).events()
        XCTAssertEqual(restored.last?.id, last.id)
        XCTAssertGreaterThan(restored.count, 1)
        XCTAssertLessThan(restored.count, 25)
        for file in try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
            let values = try FileManager.default.attributesOfItem(atPath: file.path)
            XCTAssertLessThanOrEqual((values[.size] as! NSNumber).intValue, limit)
            XCTAssertEqual((values[.posixPermissions] as! NSNumber).intValue, 0o600)
        }
    }
    func testLegacyHistoryMigratesBeforeAppendAndRejectsWrongKey() throws {
        let dir = try directory(), first = event("private.example")
        let file = dir.appendingPathComponent("connections.jsonl")
        var legacy = try JSONEncoder().encode(first); legacy.append(10)
        try legacy.write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        let journal = try NetworkActivityJournal(directory: dir, encryption: journalTestCipher())
        XCTAssertEqual(try journal.events().map(\.id), [first.id])
        let encrypted = try Data(contentsOf: file)
        XCTAssertFalse(String(decoding: encrypted, as: UTF8.self).contains("private.example"))
        XCTAssertThrowsError(try NetworkActivityJournal(directory: dir, encryption: journalTestCipher(byte: 8)))
        XCTAssertEqual(try Data(contentsOf: file), encrypted)
        try journal.append(event())
        XCTAssertEqual(try journal.events().count, 2)
    }
    func testJournalRejectsSymlinksAndPublicDirectory() throws {
        let dir = try directory(), victim = dir.appendingPathComponent("victim")
        try Data("unchanged".utf8).write(to: victim)
        try FileManager.default.createSymbolicLink(at: dir.appendingPathComponent("connections.jsonl"), withDestinationURL: victim)
        XCTAssertThrowsError(try NetworkActivityJournal(directory: dir, encryption: try journalTestCipher()))
        XCTAssertEqual(try String(contentsOf: victim), "unchanged")
        let publicDir = try directory()
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: publicDir.path)
        XCTAssertThrowsError(try NetworkActivityJournal(directory: publicDir, encryption: try journalTestCipher()))
    }
    func testInterruptedWriteDoesNotMakeHistoryUnavailable() throws {
        let dir = try directory(), file = dir.appendingPathComponent("connections.jsonl")
        let first = event(), second = event()
        try NetworkActivityJournal(directory: dir, encryption: journalTestCipher()).append(first)
        // A crash or a full disk leaves part of a record with no newline.
        let handle = try FileHandle(forWritingTo: file)
        try handle.seekToEnd(); try handle.write(contentsOf: JournalEncryption.prefix + Data("dG9ybg".utf8)); try handle.close()
        let restarted = try NetworkActivityJournal(directory: dir, encryption: journalTestCipher())
        XCTAssertEqual(try restarted.events().map(\.id), [first.id])
        // The next record must not be joined to the torn one.
        try restarted.append(second)
        XCTAssertEqual(try restarted.events().map(\.id), [first.id, second.id])
        XCTAssertEqual(try NetworkActivityJournal(directory: dir, encryption: journalTestCipher()).events().map(\.id), [first.id, second.id])
    }
    func testOnlyTheSignedAppMayChangeAProtection() {
        for command in ["credential-protection-on", "credential-protection-off", "network-threat-blocking-on", "network-threat-blocking-off",
                        "credential-allow 00000000-0000-0000-0000-000000000000"] {
            XCTAssertTrue(NetworkControlCommand.requiresSignedController(command), command)
        }
        for command in ["credential-protection-status", "network-activity", "network-activity-export", "network-workflow start"] {
            XCTAssertFalse(NetworkControlCommand.requiresSignedController(command), command)
        }
    }
    func testJournalRejectsOversizedEventWithoutLosingHistory() throws {
        let dir = try directory(), journal = try NetworkActivityJournal(directory: dir, limit: 2048, encryption: try journalTestCipher())
        let first = event(); try journal.append(first)
        XCTAssertThrowsError(try journal.append(event(String(repeating: "x", count: 3000))))
        XCTAssertEqual(try journal.events().map(\.id), [first.id])
    }
    func testBlockedStorePersistsIgnoresAllowedAndSurvivesRawJournalRotation() throws {
        let dir = try directory()
        let readOnlyCipher = JournalEncryption(purpose: "network", keyProvider: { create in
            XCTAssertFalse(create); throw JournalEncryption.Failure.unavailable
        })
        let emptyStore = try NetworkBlockedEventStore(directory: dir, encryption: readOnlyCipher)
        XCTAssertNil(try emptyStore.load())
        XCTAssertFalse(try emptyStore.append(event()))
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent(NetworkBlockedEventStore.filename).path))

        let cipher = try journalTestCipher(purpose: "network")
        let store = try NetworkBlockedEventStore(directory: dir, encryption: cipher)
        let journal = try NetworkActivityJournal(directory: dir, limit: 2048, encryption: try journalTestCipher(purpose: "network"))
        let first = blockedEvent("blocked-secret.example")
        XCTAssertTrue(try store.append(first))
        XCTAssertFalse(try store.append(first))
        try journal.append(first)
        for _ in 0..<25 { try journal.append(event()) }
        XCTAssertFalse(try journal.events().contains { $0.id == first.id })

        let file = dir.appendingPathComponent(NetworkBlockedEventStore.filename)
        let attrs = try FileManager.default.attributesOfItem(atPath: file.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        XCTAssertFalse(try String(contentsOf: file).contains("blocked-secret.example"))

        // Appending on a fresh instance without calling load() first must keep existing history.
        let second = blockedEvent("second.example")
        let reopened = try NetworkBlockedEventStore(directory: dir, encryption: try journalTestCipher(purpose: "network"))
        XCTAssertTrue(try reopened.append(second))
        let restored = try XCTUnwrap(NetworkBlockedEventStore(directory: dir, encryption: try journalTestCipher(purpose: "network")).load())
        XCTAssertEqual(restored.map(\.id), [first.id, second.id])

        // Removing the file between appends recreates it with the retained entries intact.
        try FileManager.default.removeItem(at: file)
        let third = blockedEvent("third.example")
        XCTAssertTrue(try reopened.append(third))
        let recreated = try XCTUnwrap(NetworkBlockedEventStore(directory: dir, encryption: try journalTestCipher(purpose: "network")).load())
        XCTAssertEqual(recreated.map(\.id), [first.id, second.id, third.id])
    }
    func testBlockedStoreBoundsByCountBytesAndCompacts() throws {
        let dir = try directory()
        let store = try NetworkBlockedEventStore(directory: dir, capacity: 5, encryption: try journalTestCipher(purpose: "network"))
        var ids: [UUID] = []
        for i in 0..<18 {
            let item = blockedEvent("host-\(i).example")
            ids.append(item.id)
            XCTAssertTrue(try store.append(item))
        }
        let reloaded = try XCTUnwrap(NetworkBlockedEventStore(directory: dir, capacity: 5, encryption: try journalTestCipher(purpose: "network")).load())
        XCTAssertEqual(reloaded.map(\.id), Array(ids.suffix(5)))
        let file = dir.appendingPathComponent(NetworkBlockedEventStore.filename)
        let lineCount = try Data(contentsOf: file).split(separator: 10).count
        XCTAssertLessThanOrEqual(lineCount, 10)
        XCTAssertEqual((try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber)?.intValue, 0o600)

        let byteDir = try directory()
        let bounded = try NetworkBlockedEventStore(directory: byteDir, capacity: 50, maxBytes: 2048, encryption: try journalTestCipher(purpose: "network"))
        var lastID = UUID()
        for i in 0..<10 {
            let item = blockedEvent("byte-\(i).example")
            lastID = item.id
            try bounded.append(item)
        }
        let byteFile = byteDir.appendingPathComponent(NetworkBlockedEventStore.filename)
        XCTAssertLessThanOrEqual((try FileManager.default.attributesOfItem(atPath: byteFile.path)[.size] as! NSNumber).intValue, 4096)
        let retained = try XCTUnwrap(NetworkBlockedEventStore(directory: byteDir, capacity: 50, maxBytes: 2048, encryption: try journalTestCipher(purpose: "network")).load())
        XCTAssertEqual(bounded.retainedIDs, Set(retained.map(\.id)))
        XCTAssertEqual(retained.last?.id, lastID)
        XCTAssertLessThan(retained.count, 10)
        XCTAssertThrowsError(try bounded.append(blockedEvent("big.example", address: String(repeating: "x", count: 3000))))
        let afterOversized = try XCTUnwrap(NetworkBlockedEventStore(directory: byteDir, capacity: 50, maxBytes: 2048, encryption: try journalTestCipher(purpose: "network")).load())
        XCTAssertEqual(afterOversized.map(\.id), retained.map(\.id))
    }
    func testBlockedStoreHandlesTornTailAndRejectsUnsafeOrCorruptFiles() throws {
        let dir = try directory(), file = dir.appendingPathComponent(NetworkBlockedEventStore.filename)
        let first = blockedEvent("first.example"), second = blockedEvent("second.example")
        try NetworkBlockedEventStore(directory: dir, encryption: journalTestCipher(purpose: "network")).append(first)
        let handle = try FileHandle(forWritingTo: file)
        try handle.seekToEnd(); try handle.write(contentsOf: JournalEncryption.prefix + Data("dG9ybg".utf8)); try handle.close()
        let restarted = try NetworkBlockedEventStore(directory: dir, encryption: journalTestCipher(purpose: "network"))
        XCTAssertEqual(try XCTUnwrap(restarted.load()).map(\.id), [first.id])
        try restarted.append(second)
        XCTAssertEqual(try Data(contentsOf: file).last, 10)
        XCTAssertEqual(try XCTUnwrap(NetworkBlockedEventStore(directory: dir, encryption: journalTestCipher(purpose: "network")).load()).map(\.id), [first.id, second.id])

        // Wrong key, wrong purpose, and plaintext records must all fail closed.
        XCTAssertThrowsError(try NetworkBlockedEventStore(directory: dir, encryption: journalTestCipher(purpose: "network", byte: 9)).load())
        XCTAssertThrowsError(try NetworkBlockedEventStore(directory: dir, encryption: journalTestCipher(purpose: "other")).load())
        var plaintext = try JSONEncoder().encode(first); plaintext.append(10)
        try plaintext.write(to: file)
        XCTAssertThrowsError(try NetworkBlockedEventStore(directory: dir, encryption: journalTestCipher(purpose: "network")).load())

        // Group-readable file and hardlinks are rejected.
        try FileManager.default.removeItem(at: file)
        try NetworkBlockedEventStore(directory: dir, encryption: journalTestCipher(purpose: "network")).append(first)
        try FileManager.default.setAttributes([.posixPermissions: 0o640], ofItemAtPath: file.path)
        XCTAssertThrowsError(try NetworkBlockedEventStore(directory: dir, encryption: journalTestCipher(purpose: "network")).load())
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        let alias = dir.appendingPathComponent("alias.jsonl")
        try FileManager.default.linkItem(at: file, to: alias)
        XCTAssertThrowsError(try NetworkBlockedEventStore(directory: dir, encryption: journalTestCipher(purpose: "network")).load())

        // Symlinks and world/group-accessible directories are rejected without touching targets.
        let linkDir = try directory(), victim = linkDir.appendingPathComponent("victim")
        try Data("unchanged".utf8).write(to: victim)
        try FileManager.default.createSymbolicLink(at: linkDir.appendingPathComponent(NetworkBlockedEventStore.filename), withDestinationURL: victim)
        let linkStore = try NetworkBlockedEventStore(directory: linkDir, encryption: journalTestCipher(purpose: "network"))
        XCTAssertThrowsError(try linkStore.load())
        XCTAssertThrowsError(try linkStore.append(first))
        XCTAssertEqual(try String(contentsOf: victim), "unchanged")
        let publicDir = try directory()
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: publicDir.path)
        XCTAssertThrowsError(try NetworkBlockedEventStore(directory: publicDir, encryption: journalTestCipher(purpose: "network")))
    }
    func testBlockedStoreMergeAndJournalExport() throws {
        let base = Date(timeIntervalSince1970: 1_800_000_000)
        let b1 = blockedEvent("one.example", at: base.addingTimeInterval(1))
        let b2 = blockedEvent("two.example", at: base.addingTimeInterval(2))
        let b3 = blockedEvent("three.example", at: base.addingTimeInterval(3))
        let b4 = blockedEvent("four.example", at: base.addingTimeInterval(4))
        XCTAssertEqual(NetworkBlockedEventStore.merge(stored: [], recovered: [event()]).events.count, 0)
        XCTAssertFalse(NetworkBlockedEventStore.merge(stored: [], recovered: [event()]).changed)
        let unchanged = NetworkBlockedEventStore.merge(stored: [b1, b2], recovered: [b2])
        XCTAssertEqual(unchanged.events.map(\.id), [b1.id, b2.id])
        XCTAssertFalse(unchanged.changed)
        let recovered = NetworkBlockedEventStore.merge(stored: [b1, b3], recovered: [b2, event()])
        XCTAssertEqual(recovered.events.map(\.id), [b1.id, b2.id, b3.id])
        XCTAssertTrue(recovered.changed)
        let expired = NetworkBlockedEventStore.merge(stored: [b2, b3, b4], recovered: [b1], capacity: 3)
        XCTAssertEqual(expired.events.map(\.id), [b2.id, b3.id, b4.id])
        XCTAssertFalse(expired.changed)

        // Legacy snapshots without `blockedEvents` still decode and expose blocked flows in `events`.
        let legacyJSON = #"{"mode":"observe_all","events":[\#(String(decoding: try JSONEncoder().encode(b1), as: UTF8.self)),\#(String(decoding: try JSONEncoder().encode(event()), as: UTF8.self))],"observed":2,"dropped":0,"writeFailures":0,"startedAt":0,"retentionBytes":1024}"#
        let legacy = try JSONDecoder().decode(NetworkActivitySnapshot.self, from: Data(legacyJSON.utf8))
        XCTAssertNil(legacy.blockedEvents)
        XCTAssertEqual(legacy.allBlockedEvents.map(\.id), [b1.id])

        // Snapshots with `blockedEvents` deduplicate overlaps and ignore allowed entries.
        let snapshot = NetworkActivitySnapshot(events: [event(), b2], observed: 200, dropped: 0, writeFailures: 0,
                                               lastFlow: base, startedAt: base, retentionBytes: 1024, blocked: 2,
                                               blockedEvents: [b2, b1, event()])
        XCTAssertEqual(snapshot.allBlockedEvents.map(\.id), [b2.id, b1.id])

        // `JournalExport` with purpose `network` exports `blocked-connections.jsonl` alongside `connections.jsonl`.
        let root = try directory(), src = root.appendingPathComponent("src"), out = root.appendingPathComponent("out")
        try FileManager.default.createDirectory(at: src, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try NetworkActivityJournal(directory: src, encryption: journalTestCipher(purpose: "network")).append(event())
        try NetworkBlockedEventStore(directory: src, encryption: journalTestCipher(purpose: "network")).append(blockedEvent("export-me.example"))
        try JournalExport.run(purpose: "network", source: src, destination: out, encryption: try journalTestCipher(purpose: "network"))
        let exported = try String(contentsOf: out.appendingPathComponent(NetworkBlockedEventStore.filename))
        XCTAssertTrue(exported.contains("export-me.example"))
    }
    func testBlockedStoreSaveExcludesOversizedFromRetainedIDs() throws {
        let dir = try directory()
        let store = try NetworkBlockedEventStore(directory: dir, capacity: 10, maxBytes: 2048, encryption: try journalTestCipher(purpose: "network"))
        let small = blockedEvent("small.example")
        let oversized = blockedEvent("oversized.example", address: String(repeating: "x", count: 3000))
        try store.save([small, oversized])
        XCTAssertEqual(store.retainedIDs, Set([small.id]))
        let reloaded = try XCTUnwrap(NetworkBlockedEventStore(directory: dir, capacity: 10, maxBytes: 2048, encryption: try journalTestCipher(purpose: "network")).load())
        XCTAssertEqual(reloaded.map(\.id), [small.id])
        XCTAssertThrowsError(try store.append(oversized))
    }
    func testBlockedStoreInvalidatesCacheAfterPostRenameFailure() throws {
        let dir = try directory(), file = dir.appendingPathComponent(NetworkBlockedEventStore.filename)
        var replaceCalls = 0
        var failAfterRenameOnCall: Int?
        let store = try NetworkBlockedEventStore(directory: dir, capacity: 3, encryption: try journalTestCipher(purpose: "network")) { url, data in
            replaceCalls += 1
            try JournalEncryption.replacePrivate(url, data: data)
            if replaceCalls == failAfterRenameOnCall {
                throw CocoaError(.fileWriteUnknown)
            }
        }
        let events = (0..<8).map { blockedEvent("post-rename-\($0).example") }
        // Call 1 creates the file (`events[0]`), then 5 incremental appends reach `capacity * 2 == 6` lines.
        for item in events.prefix(6) { try store.append(item) }
        XCTAssertEqual(replaceCalls, 1)
        // Appending `events[6]` compacts to `[4, 5, 6]`, renames it into place, then simulates parent-fsync failure.
        failAfterRenameOnCall = 2
        XCTAssertThrowsError(try store.append(events[6]))
        XCTAssertTrue(store.retainedIDs.isEmpty)
        XCTAssertEqual(try Data(contentsOf: file).split(separator: 10).count, 3)

        // The next append must reload `[4, 5, 6]` from disk instead of reusing stale pre-compaction cache state.
        failAfterRenameOnCall = nil
        try store.append(events[7])
        XCTAssertEqual(replaceCalls, 2)
        XCTAssertEqual(try Data(contentsOf: file).split(separator: 10).count, 4)
        let reloaded = try XCTUnwrap(NetworkBlockedEventStore(directory: dir, capacity: 3, encryption: try journalTestCipher(purpose: "network")).load())
        XCTAssertEqual(reloaded.map(\.id), [events[5].id, events[6].id, events[7].id])
        XCTAssertEqual(store.retainedIDs, Set(reloaded.map(\.id)))
    }
    func testBlockedHistoryRetainsUnsavedEventsAcrossBackfillAndAppendFailures() throws {
        // 1. Startup backfill save fails (before writing), then a later block flushes the full list.
        let dir1 = try directory()
        let base = Date(timeIntervalSince1970: 1_800_000_000)
        let b1 = blockedEvent("b1.example", at: base.addingTimeInterval(1))
        let b2 = blockedEvent("b2.example", at: base.addingTimeInterval(2))
        let b3 = blockedEvent("b3.example", at: base.addingTimeInterval(3))
        var shouldFailReplace = true
        let history1 = NetworkBlockedEventHistory(recovered: [b1, b2]) {
            try NetworkBlockedEventStore(directory: dir1, encryption: try journalTestCipher(purpose: "network")) { url, data in
                if shouldFailReplace { throw CocoaError(.fileWriteUnknown) }
                try JournalEncryption.replacePrivate(url, data: data)
            }
        }
        XCTAssertEqual(history1.events.map(\.id), [b1.id, b2.id])
        XCTAssertEqual(history1.error, NetworkBlockedEventHistory.saveErrorMessage)
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir1.appendingPathComponent(NetworkBlockedEventStore.filename).path))

        shouldFailReplace = false
        history1.record(b3)
        XCTAssertEqual(history1.events.map(\.id), [b1.id, b2.id, b3.id])
        XCTAssertNil(history1.error)
        let restored1 = try XCTUnwrap(NetworkBlockedEventStore(directory: dir1, encryption: try journalTestCipher(purpose: "network")).load())
        XCTAssertEqual(restored1.map(\.id), [b1.id, b2.id, b3.id])

        // 2. Transient append failure keeps the unsaved row in memory and flushes it on the next block.
        let dir2 = try directory(), file2 = dir2.appendingPathComponent(NetworkBlockedEventStore.filename)
        let history2 = NetworkBlockedEventHistory(directory: dir2, recovered: [], encryption: try journalTestCipher(purpose: "network"))
        history2.record(b1)
        XCTAssertNil(history2.error)
        try FileManager.default.setAttributes([.posixPermissions: 0o640], ofItemAtPath: file2.path)
        history2.record(b2)
        XCTAssertEqual(history2.events.map(\.id), [b1.id, b2.id])
        XCTAssertEqual(history2.error, NetworkBlockedEventHistory.saveErrorMessage)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file2.path)
        history2.record(b3)
        XCTAssertEqual(history2.events.map(\.id), [b1.id, b2.id, b3.id])
        XCTAssertNil(history2.error)
        let restored2 = try XCTUnwrap(NetworkBlockedEventStore(directory: dir2, encryption: try journalTestCipher(purpose: "network")).load())
        XCTAssertEqual(restored2.map(\.id), [b1.id, b2.id, b3.id])

        // 3. Unreadable file on startup stays untouched while session history keeps working in memory.
        let dir3 = try directory(), file3 = dir3.appendingPathComponent(NetworkBlockedEventStore.filename)
        let corrupt = Data("not-encrypted\n".utf8)
        try corrupt.write(to: file3)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file3.path)
        let history3 = NetworkBlockedEventHistory(directory: dir3, recovered: [b1], encryption: try journalTestCipher(purpose: "network"))
        XCTAssertEqual(history3.events.map(\.id), [b1.id])
        XCTAssertEqual(history3.error, NetworkBlockedEventHistory.loadErrorMessage)
        history3.record(b2)
        XCTAssertEqual(history3.events.map(\.id), [b1.id, b2.id])
        XCTAssertEqual(history3.error, NetworkBlockedEventHistory.loadErrorMessage)
        XCTAssertEqual(try Data(contentsOf: file3), corrupt)
    }
}
