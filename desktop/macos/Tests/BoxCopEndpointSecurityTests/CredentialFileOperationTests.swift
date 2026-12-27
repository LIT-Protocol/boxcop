import XCTest
import Darwin
import EndpointSecurity
import BoxCopCore
@testable import BoxCopEndpointSecurity

final class CredentialFileOperationTests: XCTestCase {
    private func withESFile<T>(
        path: String,
        truncated: Bool = false,
        info: stat = stat(),
        _ body: (UnsafeMutablePointer<es_file_t>) throws -> T
    ) rethrows -> T {
        let utf8 = Array(path.utf8CString)
        return try utf8.withUnsafeBufferPointer { buffer in
            var file = es_file_t(
                path: es_string_token_t(length: max(0, utf8.count - 1), data: buffer.baseAddress),
                path_truncated: truncated,
                stat: info
            )
            return try body(&file)
        }
    }

    private func withESString<T>(_ value: String, _ body: (es_string_token_t) throws -> T) rethrows -> T {
        let utf8 = Array(value.utf8CString)
        return try utf8.withUnsafeBufferPointer { buffer in
            try body(es_string_token_t(length: max(0, utf8.count - 1), data: buffer.baseAddress))
        }
    }

    private func statOf(_ url: URL) throws -> stat {
        var info = stat()
        XCTAssertEqual(stat(url.path, &info), 0, "stat failed for \(url.path): errno=\(errno)")
        return info
    }

    /// Allocates an `es_message_t` with valid non-null `process` (and its `executable`)
    /// and `thread` backing storage for the duration of `body`, avoiding SDK-specific
    /// `es_process_t` memberwise initializers so macOS 15 and newer SDKs both compile.
    private func withESMessage<T>(
        _ type: es_event_type_t,
        _ configureAndRun: (inout es_message_t) throws -> T
    ) rethrows -> T {
        return try withESFile(path: "/usr/bin/true") { execFile in
            let procRaw = UnsafeMutableRawPointer.allocate(
                byteCount: MemoryLayout<es_process_t>.size,
                alignment: MemoryLayout<es_process_t>.alignment
            )
            defer { procRaw.deallocate() }
            procRaw.initializeMemory(as: UInt8.self, repeating: 0, count: MemoryLayout<es_process_t>.size)
            let processPtr = procRaw.bindMemory(to: es_process_t.self, capacity: 1)
            processPtr.pointee.ppid = 1
            processPtr.pointee.executable = execFile

            let threadRaw = UnsafeMutableRawPointer.allocate(
                byteCount: MemoryLayout<es_thread_t>.size,
                alignment: MemoryLayout<es_thread_t>.alignment
            )
            defer { threadRaw.deallocate() }
            threadRaw.initializeMemory(as: UInt8.self, repeating: 0, count: MemoryLayout<es_thread_t>.size)
            let threadPtr = threadRaw.bindMemory(to: es_thread_t.self, capacity: 1)
            threadPtr.pointee.thread_id = 1

            let raw = UnsafeMutableRawPointer.allocate(
                byteCount: MemoryLayout<es_message_t>.size,
                alignment: MemoryLayout<es_message_t>.alignment
            )
            defer { raw.deallocate() }
            raw.initializeMemory(as: UInt8.self, repeating: 0, count: MemoryLayout<es_message_t>.size)
            let msgPtr = raw.bindMemory(to: es_message_t.self, capacity: 1)
            msgPtr.pointee.version = 7
            msgPtr.pointee.process = processPtr
            msgPtr.pointee.thread = threadPtr
            msgPtr.pointee.action_type = ES_ACTION_TYPE_AUTH
            msgPtr.pointee.event_type = type
            return try configureAndRun(&msgPtr.pointee)
        }
    }

    func testSubscribedEventsAndResponseModes() {
        let events = CredentialSecurityClient.subscribedEvents
        let required: [es_event_type_t] = [
            ES_EVENT_TYPE_AUTH_OPEN,
            ES_EVENT_TYPE_AUTH_CLONE,
            ES_EVENT_TYPE_AUTH_RENAME,
            ES_EVENT_TYPE_AUTH_LINK,
            ES_EVENT_TYPE_AUTH_COPYFILE,
            ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
            ES_EVENT_TYPE_AUTH_EXEC,
            ES_EVENT_TYPE_NOTIFY_EXEC,
            ES_EVENT_TYPE_NOTIFY_FORK,
            ES_EVENT_TYPE_NOTIFY_EXIT,
        ]
        for event in required {
            XCTAssertTrue(events.contains(event), "Missing subscribed event \(event.rawValue)")
        }
        XCTAssertEqual(Set(events.map(\.rawValue)).count, events.count, "Duplicate subscribed events")
        XCTAssertFalse(CredentialSecurityClient.authFileEvents.contains(ES_EVENT_TYPE_AUTH_EXEC))
        XCTAssertFalse(CredentialSecurityClient.authFileEvents.contains(ES_EVENT_TYPE_NOTIFY_EXEC))
        XCTAssertFalse(CredentialSecurityClient.authFileEvents.contains(ES_EVENT_TYPE_NOTIFY_FORK))
        XCTAssertFalse(CredentialSecurityClient.authFileEvents.contains(ES_EVENT_TYPE_NOTIFY_EXIT))
        XCTAssertTrue(CredentialSecurityClient.usesFlagsResponse(ES_EVENT_TYPE_AUTH_OPEN))
        for authResultEvent in [
            ES_EVENT_TYPE_AUTH_CLONE,
            ES_EVENT_TYPE_AUTH_RENAME,
            ES_EVENT_TYPE_AUTH_LINK,
            ES_EVENT_TYPE_AUTH_COPYFILE,
            ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
            ES_EVENT_TYPE_AUTH_EXEC,
        ] {
            XCTAssertFalse(CredentialSecurityClient.usesFlagsResponse(authResultEvent))
        }
    }

    func testClientLifecycleWaitsForInFlightCallbackBeforeDestroy() {
        let unsubscribed = expectation(description: "unsubscribed")
        let destroyed = expectation(description: "destroyed")
        let lock = NSLock()
        var callbackFinished = false
        var destroySawCallbackFinished = false
        var destroyCount = 0

        let lifecycle = ClientLifecycle(
            unsubscribe: { _ in unsubscribed.fulfill() },
            destroy: { _ in
                lock.withLock {
                    destroyCount += 1
                    destroySawCallbackFinished = callbackFinished
                }
                destroyed.fulfill()
            }
        )
        lifecycle.attach(OpaquePointer(bitPattern: 0x1000)!)
        XCTAssertTrue(lifecycle.beginCallback())

        let stopQueue = DispatchQueue(label: "boxcop.test.stop")
        let stopDone = expectation(description: "stop returned")
        stopQueue.async {
            lifecycle.stop()
            stopDone.fulfill()
        }

        wait(for: [unsubscribed], timeout: 2)
        // Destroy must still be blocked while callback is in flight.
        XCTAssertEqual(lock.withLock { destroyCount }, 0)

        lock.withLock { callbackFinished = true }
        lifecycle.endCallback()

        wait(for: [destroyed, stopDone], timeout: 2)
        XCTAssertTrue(destroySawCallbackFinished)
        XCTAssertEqual(lock.withLock { destroyCount }, 1)
        // New callbacks after stop are rejected without calling es_* APIs, and repeat stop is a no-op.
        XCTAssertFalse(lifecycle.beginCallback())
        XCTAssertFalse(lifecycle.withClient { _ in XCTFail("withClient must not run after stop") })
        lifecycle.stop()
        XCTAssertEqual(lock.withLock { destroyCount }, 1)
    }

    func testClientLifecycleWithClientAndAsyncStopWaitForInFlightWork() {
        let destroyed = expectation(description: "async destroyed")
        let lock = NSLock()
        var workFinished = false
        var destroySawWorkFinished = false

        let lifecycle = ClientLifecycle(
            unsubscribe: { _ in },
            destroy: { _ in
                lock.withLock { destroySawWorkFinished = workFinished }
                destroyed.fulfill()
            }
        )
        let handle = OpaquePointer(bitPattern: 0x1008)!
        lifecycle.attach(handle)

        let entered = expectation(description: "withClient entered")
        let release = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            let ran = lifecycle.withClient { passed in
                XCTAssertEqual(passed, handle)
                entered.fulfill()
                release.wait()
                lock.withLock { workFinished = true }
            }
            XCTAssertTrue(ran)
        }
        wait(for: [entered], timeout: 2)
        lifecycle.stopAsyncIfNeeded()
        XCTAssertFalse(lifecycle.beginCallback())
        XCTAssertFalse(lifecycle.withClient { _ in XCTFail("withClient must not run once stopping") })
        release.signal()
        wait(for: [destroyed], timeout: 2)
        XCTAssertTrue(lock.withLock { destroySawWorkFinished })
    }

    func testSyntheticFixturesAcrossCloneRenameLinkCopyfileAndExchangedata() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("boxcop-es-ops-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root.appendingPathComponent(".aws"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: root.appendingPathComponent(".ssh"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: root.appendingPathComponent("work"), withIntermediateDirectories: true)

        let cred = root.appendingPathComponent(".aws/credentials")
        let key = root.appendingPathComponent(".ssh/id_ed25519")
        let pub = root.appendingPathComponent(".ssh/id_ed25519.pub")
        let ordinary = root.appendingPathComponent("work/ordinary.txt")
        let ordinary2 = root.appendingPathComponent("work/ordinary2.txt")
        let hardLink = root.appendingPathComponent("work/cred-link")
        let dirSymlink = root.appendingPathComponent("work/aws-link")
        for file in [cred, key, pub, ordinary, ordinary2] {
            try Data("synthetic fixture".utf8).write(to: file)
        }
        try FileManager.default.linkItem(at: cred, to: hardLink)
        try FileManager.default.createSymbolicLink(at: dirSymlink, withDestinationURL: root.appendingPathComponent(".aws"))

        let resolvedPtr = try XCTUnwrap(realpath(root.path, nil))
        let resolvedHome = String(cString: resolvedPtr)
        free(resolvedPtr)
        let homes = Array(Set([root.path, resolvedHome]))
        let policy = CredentialProtectionPolicy(homeDirectories: homes)
        let snapshot = CredentialFileIndex.loadSnapshot(homes: homes)
        let credStat = try statOf(cred)
        let keyStat = try statOf(key)
        let pubStat = try statOf(pub)
        let ordStat = try statOf(ordinary)
        let ord2Stat = try statOf(ordinary2)
        let hardStat = try statOf(hardLink)
        let awsDirStat = try statOf(root.appendingPathComponent(".aws"))
        let awsAliasStat = try statOf(dirSymlink)
        let agentToken = Data("agent-token-1".utf8)
        let otherToken = Data("agent-token-2".utf8)
        var exceptions = CredentialExceptions()

        // AUTH_OPEN still allows reading/listing ~/.aws even though it is in directoryIndex.
        XCTAssertNotNil(snapshot.directories[CredentialFileID(awsDirStat)])
        try withESFile(path: root.appendingPathComponent(".aws").path, info: awsDirStat) { dirPtr in
            try withESMessage(ES_EVENT_TYPE_AUTH_OPEN) { msg in
                msg.event.open.file = dirPtr
                let req = try XCTUnwrap(CredentialSecurityClient.fileAuthRequest(for: msg))
                XCTAssertEqual(CredentialSecurityClient.evaluate(request: req, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions), .allow)
            }
        }

        // AUTH_OPEN on a regular credential file is denied with allowable = true,
        // and approving it grants only AUTH_OPEN for that process/file (never clone/rename/link/etc.).
        try withESFile(path: cred.path, info: credStat) { credPtr in
            try withESMessage(ES_EVENT_TYPE_AUTH_OPEN) { msg in
                msg.event.open.file = credPtr
                let req = try XCTUnwrap(CredentialSecurityClient.fileAuthRequest(for: msg))
                XCTAssertEqual(CredentialSecurityClient.evaluate(request: req, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions),
                               .deny(category: "AWS credentials", fileID: CredentialFileID(credStat), allowable: true))

                let eventID = UUID()
                exceptions.record(eventID, access: CredentialExceptions.Access(process: agentToken, device: credStat.st_dev, inode: credStat.st_ino, operation: "open"))
                XCTAssertTrue(exceptions.approve(eventID))
                XCTAssertEqual(CredentialSecurityClient.evaluate(request: req, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions), .allow)
                XCTAssertEqual(CredentialSecurityClient.evaluate(request: req, policy: policy, scope: .agent, processToken: otherToken, index: snapshot, exceptions: exceptions),
                               .deny(category: "AWS credentials", fileID: CredentialFileID(credStat), allowable: true))
            }
        }

        // AUTH_CLONE: protected file (still denied despite open exception!), directory, aliases, installer scope, ordinary, unscoped.
        try withESFile(path: root.appendingPathComponent("work").path) { workDir in
            try withESString("out") { outName in
                func evalClone(path: String, info: stat, scope: CredentialProtectionPolicy.Scope = .agent) throws -> CredentialFileAuthOutcome {
                    try withESFile(path: path, info: info) { src in
                        try withESMessage(ES_EVENT_TYPE_AUTH_CLONE) { msg in
                            msg.event.clone.source = src
                            msg.event.clone.target_dir = workDir
                            msg.event.clone.target_name = outName
                            let req = try XCTUnwrap(CredentialSecurityClient.fileAuthRequest(for: msg))
                            XCTAssertEqual(req.operation, "clone")
                            return CredentialSecurityClient.evaluate(request: req, policy: policy, scope: scope, processToken: agentToken, index: snapshot, exceptions: exceptions)
                        }
                    }
                }
                XCTAssertEqual(try evalClone(path: cred.path, info: credStat), .deny(category: "AWS credentials", fileID: CredentialFileID(credStat), allowable: false))
                XCTAssertEqual(try evalClone(path: hardLink.path, info: hardStat), .deny(category: "AWS credentials", fileID: CredentialFileID(hardStat), allowable: false))
                XCTAssertEqual(try evalClone(path: hardLink.path, info: hardStat, scope: .installer), .deny(category: "AWS credentials", fileID: CredentialFileID(hardStat), allowable: false))
                XCTAssertEqual(try evalClone(path: root.appendingPathComponent(".aws").path, info: awsDirStat), .deny(category: "AWS credential folder", fileID: CredentialFileID(awsDirStat), allowable: false))
                XCTAssertEqual(try evalClone(path: dirSymlink.path, info: awsAliasStat), .deny(category: "AWS credential folder", fileID: CredentialFileID(awsAliasStat), allowable: false))
                XCTAssertEqual(try evalClone(path: pub.path, info: pubStat), .allow)
                XCTAssertEqual(try evalClone(path: ordinary.path, info: ordStat), .allow)
                XCTAssertEqual(try evalClone(path: cred.path, info: credStat, scope: .unknown), .allow)
                XCTAssertEqual(try evalClone(path: cred.path, info: credStat, scope: .other), .allow)
            }
        }

        // AUTH_RENAME: source protected, existing destination protected (RENAME_SWAP vector), new path, and unknown destination_type.
        try withESFile(path: root.appendingPathComponent("work").path) { workDir in
            try withESString("moved") { movedName in
                try withESFile(path: cred.path, info: credStat) { src in
                    try withESMessage(ES_EVENT_TYPE_AUTH_RENAME) { msg in
                        msg.event.rename.source = src
                        msg.event.rename.destination_type = ES_DESTINATION_TYPE_NEW_PATH
                        msg.event.rename.destination.new_path.dir = workDir
                        msg.event.rename.destination.new_path.filename = movedName
                        let req = try XCTUnwrap(CredentialSecurityClient.fileAuthRequest(for: msg))
                        XCTAssertEqual(CredentialSecurityClient.evaluate(request: req, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions),
                                       .deny(category: "AWS credentials", fileID: CredentialFileID(credStat), allowable: false))
                    }
                }
                try withESFile(path: ordinary.path, info: ordStat) { src in
                    try withESFile(path: key.path, info: keyStat) { dst in
                        try withESMessage(ES_EVENT_TYPE_AUTH_RENAME) { msg in
                            msg.event.rename.source = src
                            msg.event.rename.destination_type = ES_DESTINATION_TYPE_EXISTING_FILE
                            msg.event.rename.destination.existing_file = dst
                            let req = try XCTUnwrap(CredentialSecurityClient.fileAuthRequest(for: msg))
                            XCTAssertEqual(CredentialSecurityClient.evaluate(request: req, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions),
                                           .deny(category: "SSH private key", fileID: CredentialFileID(keyStat), allowable: false))
                        }
                    }
                }
                try withESFile(path: ordinary.path, info: ordStat) { src in
                    try withESMessage(ES_EVENT_TYPE_AUTH_RENAME) { msg in
                        msg.event.rename.source = src
                        msg.event.rename.destination_type = ES_DESTINATION_TYPE_NEW_PATH
                        msg.event.rename.destination.new_path.dir = workDir
                        msg.event.rename.destination.new_path.filename = movedName
                        let req = try XCTUnwrap(CredentialSecurityClient.fileAuthRequest(for: msg))
                        XCTAssertEqual(CredentialSecurityClient.evaluate(request: req, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions), .allow)

                        try withESFile(path: ordinary2.path, info: ord2Stat) { dst in
                            msg.event.rename.destination_type = ES_DESTINATION_TYPE_EXISTING_FILE
                            msg.event.rename.destination.existing_file = dst
                            let req2 = try XCTUnwrap(CredentialSecurityClient.fileAuthRequest(for: msg))
                            XCTAssertEqual(CredentialSecurityClient.evaluate(request: req2, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions), .allow)
                        }

                        msg.event.rename.destination_type = es_destination_type_t(rawValue: 99)
                        let reqUnknown = try XCTUnwrap(CredentialSecurityClient.fileAuthRequest(for: msg))
                        XCTAssertEqual(CredentialSecurityClient.evaluate(request: reqUnknown, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions),
                                       .unresolved(path: "<unknown-rename-destination>"))
                    }
                }
            }
        }

        // AUTH_LINK: protected source denied (not allowable), ordinary allowed.
        try withESFile(path: root.appendingPathComponent("work").path) { workDir in
            try withESString("new-link") { linkName in
                try withESFile(path: cred.path, info: credStat) { src in
                    try withESMessage(ES_EVENT_TYPE_AUTH_LINK) { msg in
                        msg.event.link.source = src
                        msg.event.link.target_dir = workDir
                        msg.event.link.target_filename = linkName
                        let req = try XCTUnwrap(CredentialSecurityClient.fileAuthRequest(for: msg))
                        XCTAssertEqual(req.operation, "link")
                        XCTAssertEqual(CredentialSecurityClient.evaluate(request: req, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions),
                                       .deny(category: "AWS credentials", fileID: CredentialFileID(credStat), allowable: false))
                    }
                }
                try withESFile(path: ordinary.path, info: ordStat) { src in
                    try withESMessage(ES_EVENT_TYPE_AUTH_LINK) { msg in
                        msg.event.link.source = src
                        msg.event.link.target_dir = workDir
                        msg.event.link.target_filename = linkName
                        let req = try XCTUnwrap(CredentialSecurityClient.fileAuthRequest(for: msg))
                        XCTAssertEqual(CredentialSecurityClient.evaluate(request: req, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions), .allow)
                    }
                }
            }
        }

        // AUTH_COPYFILE: protected source denied (not allowable); ordinary source overwriting target_file is outside read policy.
        try withESFile(path: root.appendingPathComponent("work").path) { workDir in
            try withESString("copied") { copiedName in
                try withESFile(path: cred.path, info: credStat) { src in
                    try withESMessage(ES_EVENT_TYPE_AUTH_COPYFILE) { msg in
                        msg.event.copyfile.source = src
                        msg.event.copyfile.target_file = nil
                        msg.event.copyfile.target_dir = workDir
                        msg.event.copyfile.target_name = copiedName
                        let req = try XCTUnwrap(CredentialSecurityClient.fileAuthRequest(for: msg))
                        XCTAssertEqual(req.operation, "copyfile")
                        XCTAssertEqual(CredentialSecurityClient.evaluate(request: req, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions),
                                       .deny(category: "AWS credentials", fileID: CredentialFileID(credStat), allowable: false))
                    }
                }
                try withESFile(path: ordinary.path, info: ordStat) { src in
                    try withESFile(path: cred.path, info: credStat) { dst in
                        try withESMessage(ES_EVENT_TYPE_AUTH_COPYFILE) { msg in
                            msg.event.copyfile.source = src
                            msg.event.copyfile.target_file = dst
                            msg.event.copyfile.target_dir = workDir
                            msg.event.copyfile.target_name = copiedName
                            let req = try XCTUnwrap(CredentialSecurityClient.fileAuthRequest(for: msg))
                            XCTAssertEqual(CredentialSecurityClient.evaluate(request: req, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions), .allow)
                        }
                    }
                }
            }
        }

        // AUTH_EXCHANGEDATA: symmetric on file1 and file2; even an open exception on cred does not allow exchanging it.
        try withESFile(path: cred.path, info: credStat) { credPtr in
            try withESFile(path: key.path, info: keyStat) { keyPtr in
                try withESFile(path: ordinary.path, info: ordStat) { ordPtr in
                    try withESMessage(ES_EVENT_TYPE_AUTH_EXCHANGEDATA) { msg in
                        msg.event.exchangedata.file1 = ordPtr
                        msg.event.exchangedata.file2 = credPtr
                        let req = try XCTUnwrap(CredentialSecurityClient.fileAuthRequest(for: msg))
                        XCTAssertEqual(req.operation, "exchangedata")
                        XCTAssertEqual(CredentialSecurityClient.evaluate(request: req, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions),
                                       .deny(category: "AWS credentials", fileID: CredentialFileID(credStat), allowable: false))

                        msg.event.exchangedata.file1 = keyPtr
                        msg.event.exchangedata.file2 = ordPtr
                        let revReq = try XCTUnwrap(CredentialSecurityClient.fileAuthRequest(for: msg))
                        XCTAssertEqual(CredentialSecurityClient.evaluate(request: revReq, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions),
                                       .deny(category: "SSH private key", fileID: CredentialFileID(keyStat), allowable: false))

                        msg.event.exchangedata.file1 = ordPtr
                        msg.event.exchangedata.file2 = ordPtr
                        let ordReq = try XCTUnwrap(CredentialSecurityClient.fileAuthRequest(for: msg))
                        XCTAssertEqual(CredentialSecurityClient.evaluate(request: ordReq, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions), .allow)
                    }
                }
            }
        }

        // Truncated paths: deny wins when inode matches index or a sibling candidate is protected; otherwise unresolved.
        let truncatedUnindexed = CredentialFileAuthRequest(
            operation: "clone",
            includeAncestors: true,
            candidates: [CredentialFileCandidate(path: ordinary.path, truncated: true, fileID: CredentialFileID(ordStat))],
            hasUnknownDestination: false
        )
        XCTAssertEqual(CredentialSecurityClient.evaluate(request: truncatedUnindexed, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions),
                       .unresolved(path: ordinary.path))

        let truncatedIndexed = CredentialFileAuthRequest(
            operation: "clone",
            includeAncestors: true,
            candidates: [CredentialFileCandidate(path: "/truncated/alias", truncated: true, fileID: CredentialFileID(keyStat))],
            hasUnknownDestination: false
        )
        XCTAssertEqual(CredentialSecurityClient.evaluate(request: truncatedIndexed, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions),
                       .deny(category: "SSH private key", fileID: CredentialFileID(keyStat), allowable: false))

        let truncatedPlusProtected = CredentialFileAuthRequest(
            operation: "exchangedata",
            includeAncestors: true,
            candidates: [
                CredentialFileCandidate(path: ordinary.path, truncated: true, fileID: CredentialFileID(ordStat)),
                CredentialFileCandidate(path: key.path, truncated: false, fileID: CredentialFileID(keyStat)),
            ],
            hasUnknownDestination: false
        )
        XCTAssertEqual(CredentialSecurityClient.evaluate(request: truncatedPlusProtected, policy: policy, scope: .agent, processToken: agentToken, index: snapshot, exceptions: exceptions),
                       .deny(category: "SSH private key", fileID: CredentialFileID(keyStat), allowable: false))
    }
}
