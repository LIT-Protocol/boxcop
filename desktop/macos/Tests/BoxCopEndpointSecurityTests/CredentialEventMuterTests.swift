import XCTest
import Darwin
import EndpointSecurity
import BoxCopCore
@testable import BoxCopEndpointSecurity

final class CredentialEventMuterTests: XCTestCase {
    private let fakeClient = OpaquePointer(bitPattern: 0x2000)!

    private func makeAuditToken(pid: pid_t, version: Int32 = 1, euid: UInt32 = 501) -> audit_token_t {
        audit_token_t(val: (
            501,
            euid,
            20,
            501,
            20,
            UInt32(bitPattern: pid),
            100001,
            UInt32(bitPattern: version)
        ))
    }

    private func makeOps(
        selfToken: audit_token_t? = nil,
        defaultAuthExecMutes: CredentialEventMuter.DefaultAuthExecMutes? = .init(),
        firmlinks: [String]? = [],
        muteSelf: @escaping (OpaquePointer, audit_token_t) -> es_return_t = { _, _ in ES_RETURN_SUCCESS },
        muteTarget: @escaping (OpaquePointer, String) -> es_return_t = { _, _ in ES_RETURN_SUCCESS },
        unmuteTarget: @escaping (OpaquePointer, String) -> es_return_t = { _, _ in ES_RETURN_SUCCESS },
        muteProcess: @escaping (OpaquePointer, audit_token_t, [es_event_type_t]) -> es_return_t = { _, _, _ in ES_RETURN_SUCCESS },
        unmuteProcess: @escaping (OpaquePointer, audit_token_t, [es_event_type_t]) -> es_return_t = { _, _, _ in ES_RETURN_SUCCESS },
        isAlive: @escaping (pid_t, Int32) -> Bool = { _, _ in true }
    ) -> CredentialEventMuter.Operations {
        CredentialEventMuter.Operations(
            selfAuditToken: { selfToken },
            muteSelfProcess: muteSelf,
            defaultMutedAuthExecPaths: { _ in defaultAuthExecMutes },
            readFirmlinks: { firmlinks },
            muteTargetOpenPrefix: muteTarget,
            unmuteTargetOpenPrefix: unmuteTarget,
            muteProcessFileEvents: muteProcess,
            unmuteProcessFileEvents: unmuteProcess,
            isProcessIncarnationAlive: isAlive
        )
    }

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

    private func withESProcess<T>(
        executable: String = "/usr/bin/true",
        executableTruncated: Bool = false,
        auditToken: audit_token_t,
        parentToken: audit_token_t = audit_token_t(),
        responsibleToken: audit_token_t = audit_token_t(),
        teamID: String = "",
        signingID: String = "",
        codesigningFlags: UInt32 = 0,
        _ body: (UnsafeMutablePointer<es_process_t>) throws -> T
    ) rethrows -> T {
        let teamUTF8 = Array(teamID.utf8CString)
        let signingUTF8 = Array(signingID.utf8CString)
        return try withESFile(path: executable, truncated: executableTruncated) { execFile in
            try teamUTF8.withUnsafeBufferPointer { teamBuf in
                try signingUTF8.withUnsafeBufferPointer { signingBuf in
                    let raw = UnsafeMutableRawPointer.allocate(
                        byteCount: MemoryLayout<es_process_t>.size,
                        alignment: MemoryLayout<es_process_t>.alignment
                    )
                    defer { raw.deallocate() }
                    raw.initializeMemory(as: UInt8.self, repeating: 0, count: MemoryLayout<es_process_t>.size)
                    let ptr = raw.bindMemory(to: es_process_t.self, capacity: 1)
                    ptr.pointee.audit_token = auditToken
                    ptr.pointee.parent_audit_token = parentToken
                    ptr.pointee.responsible_audit_token = responsibleToken
                    ptr.pointee.ppid = CredentialEventMuter.pid(of: parentToken)
                    ptr.pointee.executable = execFile
                    ptr.pointee.codesigning_flags = codesigningFlags
                    ptr.pointee.team_id = es_string_token_t(
                        length: teamID.isEmpty ? 0 : teamUTF8.count - 1,
                        data: teamID.isEmpty ? nil : teamBuf.baseAddress
                    )
                    ptr.pointee.signing_id = es_string_token_t(
                        length: signingID.isEmpty ? 0 : signingUTF8.count - 1,
                        data: signingID.isEmpty ? nil : signingBuf.baseAddress
                    )
                    return try body(ptr)
                }
            }
        }
    }

    private func withESMessage<T>(
        type: es_event_type_t,
        action: es_action_type_t = ES_ACTION_TYPE_AUTH,
        process: UnsafeMutablePointer<es_process_t>,
        seq: UInt64,
        version: UInt32 = 7,
        _ configureAndRun: (UnsafeMutablePointer<es_message_t>) throws -> T
    ) rethrows -> T {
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
        msgPtr.pointee.version = version
        msgPtr.pointee.global_seq_num = seq
        msgPtr.pointee.process = process
        msgPtr.pointee.thread = threadPtr
        msgPtr.pointee.action_type = action
        msgPtr.pointee.event_type = type
        return try configureAndRun(msgPtr)
    }

    func testCurrentProcessAuditTokenAndIncarnationLivenessUseLibbsm() throws {
        let token = try XCTUnwrap(CredentialEventMuter.currentProcessAuditToken())
        let pid = CredentialEventMuter.pid(of: token)
        let version = CredentialEventMuter.pidVersion(of: token)
        XCTAssertEqual(pid, getpid())
        XCTAssertTrue(CredentialEventMuter.isProcessIncarnationAlive(pid: pid, pidVersion: version))
        // Different pidversion distinguishes a reused PID from the original incarnation.
        XCTAssertFalse(CredentialEventMuter.isProcessIncarnationAlive(pid: pid, pidVersion: version &+ 1))
    }

    func testStartupAndRefreshTargetMutesExcludeFirmlinksAndEnumeratedCredentials() {
        var selfMuted: [pid_t] = []
        var targetMuted: [String] = []
        var targetUnmuted: [String] = []
        let selfToken = makeAuditToken(pid: 4242)
        let firmlinks = CredentialEventMuter.parseFirmlinks("""
        # synthetic firmlinks
        /System/Library/Caches\tSystem/Library/Caches
        /System/Library/Speech\tSystem/Library/Speech
        /usr/share/snmp\tusr/share/snmp
        /System/Library/Extensions\tSystem/Library/Extensions
        """)
        let ops = makeOps(
            selfToken: selfToken,
            firmlinks: firmlinks,
            muteSelf: { _, token in
                selfMuted.append(CredentialEventMuter.pid(of: token))
                return ES_RETURN_SUCCESS
            },
            muteTarget: { _, prefix in
                targetMuted.append(prefix)
                return ES_RETURN_SUCCESS
            },
            unmuteTarget: { _, prefix in
                targetUnmuted.append(prefix)
                return ES_RETURN_SUCCESS
            }
        )
        var muter = CredentialEventMuter(operations: ops)
        muter.configureStartupMutes(
            client: fakeClient,
            homeDirectories: ["/Users/alice", "/System/Volumes/Data/Users/alice", "/var/root", "/private/var/root"]
        )

        XCTAssertEqual(selfMuted, [4242])
        XCTAssertTrue(muter.isDynamicProcessMutingEnabled)
        // Firmlinked /System/Library/Extensions was automatically excluded; firmlinked Caches/Speech/snmp are never covered.
        XCTAssertFalse(targetMuted.contains("/System/Library/Extensions/"))
        for sensitive in [
            "/Users/alice/.aws/credentials",
            "/System/Volumes/Data/Users/alice/.ssh/id_ed25519",
            "/System/Library/Caches/foo",
            "/System/Library/Speech/foo",
            "/usr/share/snmp/foo",
            "/usr/local/share/key",
            "/private/tmp/hard-link",
            "/private/var/folders/x/cred",
        ] {
            XCTAssertFalse(targetMuted.contains { sensitive.hasPrefix($0) }, "Prefix must not cover \(sensitive)")
        }

        // Unreadable firmlinks file falls back conservatively to /dev/ only.
        XCTAssertEqual(
            CredentialEventMuter.safeTargetOpenMutePrefixes(homeDirectories: ["/Users/alice"], firmlinks: nil),
            ["/dev/"]
        )

        // Refresh reconciliation unmutes an active target prefix when a new resolved credential overlaps it (case-insensitively).
        XCTAssertTrue(muter.activeTargetPrefixes.contains("/usr/lib/"))
        XCTAssertTrue(muter.reconcileTargetOpenMutes(
            client: fakeClient,
            homeDirectories: ["/Users/alice"],
            additionalProtectedPaths: ["/USR/LIB/custom-key"]
        ))
        XCTAssertEqual(targetUnmuted, ["/usr/lib/"])
        XCTAssertFalse(muter.activeTargetPrefixes.contains("/usr/lib/"))
    }

    func testDefaultMutedAuthExecPathsAreNeverDynamicallyMutedAndQueryFailureDisablesDynamicMuting() {
        var mutedPIDs: [pid_t] = []
        let defaultMutes = CredentialEventMuter.DefaultAuthExecMutes(
            literals: ["/System/Library/CoreServices/watchdogd"],
            prefixes: ["/System/Library/PrivateFrameworks/Watchdog/"]
        )
        var muter = CredentialEventMuter(operations: makeOps(
            defaultAuthExecMutes: defaultMutes,
            muteProcess: { _, token, _ in
                mutedPIDs.append(CredentialEventMuter.pid(of: token))
                return ES_RETURN_SUCCESS
            }
        ))
        muter.configureStartupMutes(client: fakeClient, homeDirectories: ["/Users/alice"])
        XCTAssertTrue(muter.isDynamicProcessMutingEnabled)

        // Literal default-muted AUTH_EXEC binary -> refused.
        withESProcess(executable: "/System/Library/CoreServices/watchdogd", auditToken: makeAuditToken(pid: 100)) { proc in
            XCTAssertFalse(muter.muteUnscopedProcessIfEligible(client: fakeClient, process: proc.pointee, version: 7, lineageOrMuteUncertain: false))
        }
        // Prefix default-muted AUTH_EXEC binary -> refused.
        withESProcess(executable: "/System/Library/PrivateFrameworks/Watchdog/helper", auditToken: makeAuditToken(pid: 101)) { proc in
            XCTAssertFalse(muter.muteUnscopedProcessIfEligible(client: fakeClient, process: proc.pointee, version: 7, lineageOrMuteUncertain: false))
        }
        // Truncated executable path -> refused.
        withESProcess(executable: "/usr/bin/cat", executableTruncated: true, auditToken: makeAuditToken(pid: 102)) { proc in
            XCTAssertFalse(muter.muteUnscopedProcessIfEligible(client: fakeClient, process: proc.pointee, version: 7, lineageOrMuteUncertain: false))
        }
        // Ordinary binary (e.g. mds_stores) -> allowed to mute.
        withESProcess(
            executable: "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mds_stores",
            auditToken: makeAuditToken(pid: 103)
        ) { proc in
            XCTAssertTrue(muter.muteUnscopedProcessIfEligible(client: fakeClient, process: proc.pointee, version: 7, lineageOrMuteUncertain: false))
        }
        XCTAssertEqual(mutedPIDs, [103])

        // If querying es_muted_paths_events fails at startup (nil), dynamic muting stays disabled.
        var failSafeMuter = CredentialEventMuter(operations: makeOps(
            defaultAuthExecMutes: nil,
            muteProcess: { _, _, _ in
                XCTFail("Dynamic muting must stay disabled when default mute set could not be read")
                return ES_RETURN_SUCCESS
            }
        ))
        failSafeMuter.configureStartupMutes(client: fakeClient, homeDirectories: ["/Users/alice"])
        XCTAssertFalse(failSafeMuter.isDynamicProcessMutingEnabled)
        withESProcess(executable: "/usr/bin/true", auditToken: makeAuditToken(pid: 104)) { proc in
            XCTAssertFalse(failSafeMuter.muteUnscopedProcessIfEligible(client: fakeClient, process: proc.pointee, version: 7, lineageOrMuteUncertain: false))
        }
    }

    func testUnscopedFileEventsRespondBeforeMutingOnceAndCleanUpOnExit() {
        var trace: [String] = []
        var mutedEventTypes: [[es_event_type_t]] = []
        let ops = makeOps(
            muteProcess: { _, token, events in
                trace.append("mute:\(CredentialEventMuter.pid(of: token))")
                mutedEventTypes.append(events)
                return ES_RETURN_SUCCESS
            },
            unmuteProcess: { _, token, _ in
                trace.append("unmute:\(CredentialEventMuter.pid(of: token))")
                return ES_RETURN_SUCCESS
            }
        )
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            muter: CredentialEventMuter(dynamicProcessMutingEnabled: true, operations: ops),
            respondFlags: { _, _, flags, cache in
                XCTAssertEqual(flags, UInt32.max)
                XCTAssertFalse(cache)
                trace.append("allow-open")
                return ES_RESPOND_RESULT_SUCCESS
            },
            respondAuth: { _, _, auth, cache in
                XCTAssertEqual(auth, ES_AUTH_RESULT_ALLOW)
                XCTAssertFalse(cache)
                trace.append("allow-auth")
                return ES_RESPOND_RESULT_SUCCESS
            }
        )

        let mdsToken = makeAuditToken(pid: 500, version: 3, euid: 0)
        withESProcess(executable: "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mds_stores", auditToken: mdsToken) { mdsProc in
            withESFile(path: "/Users/alice/project/node_modules/a.js") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: mdsProc, seq: 1) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: mdsProc, seq: 2) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
        }
        XCTAssertEqual(trace, ["allow-open", "mute:500", "allow-open"])
        XCTAssertEqual(mutedEventTypes.count, 1)
        XCTAssertEqual(mutedEventTypes[0].map(\.rawValue), CredentialSecurityClient.authFileEvents.map(\.rawValue))

        // Stale exit (wrong pidversion) must not remove the current entry; matching (pid, pidversion) even after seteuid does.
        withESProcess(auditToken: makeAuditToken(pid: 500, version: 2, euid: 0)) { staleProc in
            withESMessage(type: ES_EVENT_TYPE_NOTIFY_EXIT, action: ES_ACTION_TYPE_NOTIFY, process: staleProc, seq: 3) { msg in
                client.handle(fakeClient, msg)
            }
        }
        XCTAssertEqual(client.mutedProcessCountForTesting, 1)
        withESProcess(auditToken: makeAuditToken(pid: 500, version: 3, euid: 501)) { exitProc in
            withESMessage(type: ES_EVENT_TYPE_NOTIFY_EXIT, action: ES_ACTION_TYPE_NOTIFY, process: exitProc, seq: 4) { msg in
                client.handle(fakeClient, msg)
            }
        }
        XCTAssertEqual(client.mutedProcessCountForTesting, 0)

        withESProcess(auditToken: makeAuditToken(pid: 500, version: 4)) { reusedProc in
            withESFile(path: "/Users/alice/project/file.txt") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_CLONE, process: reusedProc, seq: 5) { msg in
                    msg.pointee.event.clone.source = file
                    client.handle(fakeClient, msg)
                }
            }
        }
        XCTAssertEqual(trace, ["allow-open", "mute:500", "allow-open", "allow-auth", "mute:500"])
        XCTAssertEqual(client.status().state, "active")
    }

    func testScopedAgentWriteOnlyAndReadOpensAreNeverMuted() {
        var muteCalls = 0
        var openFlags: [UInt32] = []
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            muter: CredentialEventMuter(dynamicProcessMutingEnabled: true, operations: makeOps(
                muteProcess: { _, _, _ in muteCalls += 1; return ES_RETURN_SUCCESS }
            )),
            respondFlags: { _, _, flags, cache in
                XCTAssertFalse(cache)
                openFlags.append(flags)
                return ES_RESPOND_RESULT_SUCCESS
            },
            respondAuth: { _, _, _, _ in ES_RESPOND_RESULT_SUCCESS }
        )

        let cursorToken = makeAuditToken(pid: 700, version: 1)
        withESProcess(
            executable: "/Applications/Cursor.app/Contents/MacOS/Cursor",
            auditToken: cursorToken,
            teamID: "VDXQ22DGB9",
            signingID: "com.todesktop.230313mzl4w4u92",
            codesigningFlags: 0x1
        ) { cursorProc in
            withESFile(path: "/Users/alice/.aws/credentials") { credFile in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: cursorProc, seq: 1) { msg in
                    msg.pointee.event.open.fflag = Int32(FWRITE)
                    msg.pointee.event.open.file = credFile
                    client.handle(fakeClient, msg)
                }
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: cursorProc, seq: 2) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = credFile
                    client.handle(fakeClient, msg)
                }
            }
        }
        XCTAssertEqual(muteCalls, 0)
        XCTAssertEqual(openFlags, [UInt32.max, 0])
        XCTAssertEqual(client.status().blocked, 1)
    }

    /// Regression for H1: transient unmute failure on AUTH_EXEC retains the recovery
    /// record and retries on NOTIFY_EXEC; secondary token failure after seteuid is
    /// also retained rather than silently discarded.
    func testTransientAuthExecUnmuteFailureRetainsRecordAndRetriesOnNotifyExec() {
        var failUnmute = true
        var unmuteAttempts = 0
        var authResponses: [es_auth_result_t] = []
        let ops = makeOps(
            unmuteProcess: { _, _, _ in
                unmuteAttempts += 1
                return failUnmute ? ES_RETURN_ERROR : ES_RETURN_SUCCESS
            }
        )
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            muter: CredentialEventMuter(dynamicProcessMutingEnabled: true, operations: ops),
            respondFlags: { _, _, _, _ in ES_RESPOND_RESULT_SUCCESS },
            respondAuth: { _, _, auth, _ in
                authResponses.append(auth)
                return ES_RESPOND_RESULT_SUCCESS
            }
        )

        let callerV1 = makeAuditToken(pid: 900, version: 1)
        let targetV2 = makeAuditToken(pid: 900, version: 2)
        withESProcess(executable: "/bin/zsh", auditToken: callerV1) { caller in
            withESFile(path: "/Users/alice/file.txt") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: caller, seq: 1) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
            withESProcess(
                executable: "/usr/local/bin/codex",
                auditToken: targetV2,
                teamID: "2DC432GLL2",
                signingID: "codex",
                codesigningFlags: 0x1
            ) { target in
                withESMessage(type: ES_EVENT_TYPE_AUTH_EXEC, process: caller, seq: 2) { msg in
                    msg.pointee.event.exec.target = target
                    client.handle(fakeClient, msg)
                }
                // Record MUST still be retained after failed AUTH_EXEC unmute (and not hammered twice in the same callback).
                XCTAssertEqual(unmuteAttempts, 1)
                XCTAssertEqual(authResponses, [ES_AUTH_RESULT_ALLOW])
                XCTAssertEqual(client.status().state, "degraded")
                XCTAssertEqual(client.mutedProcessCountForTesting, 1)
                XCTAssertEqual(client.pendingUnmuteCountForTesting, 1)

                // Once the transient kernel error clears, NOTIFY_EXEC retries and clears the retained record.
                failUnmute = false
                withESMessage(type: ES_EVENT_TYPE_NOTIFY_EXEC, action: ES_ACTION_TYPE_NOTIFY, process: caller, seq: 3) { msg in
                    msg.pointee.event.exec.target = target
                    client.handle(fakeClient, msg)
                }
                XCTAssertGreaterThanOrEqual(unmuteAttempts, 2)
                XCTAssertEqual(client.mutedProcessCountForTesting, 0)
                XCTAssertEqual(client.pendingUnmuteCountForTesting, 0)
            }
        }

        // Secondary token failure after seteuid must NOT be ignored.
        var failPreSeteuid = true
        var muter = CredentialEventMuter(dynamicProcessMutingEnabled: true, operations: makeOps(
            unmuteProcess: { _, token, _ in
                if token.val.1 == 501 && failPreSeteuid { return ES_RETURN_ERROR }
                return ES_RETURN_SUCCESS
            }
        ))
        let zsh501 = makeAuditToken(pid: 905, version: 1, euid: 501)
        let zsh0 = makeAuditToken(pid: 905, version: 1, euid: 0)
        withESProcess(executable: "/bin/zsh", auditToken: zsh501) { p in
            XCTAssertTrue(muter.muteUnscopedProcessIfEligible(client: fakeClient, process: p.pointee, version: 7, lineageOrMuteUncertain: false))
        }
        withESProcess(executable: "/bin/zsh", auditToken: zsh0) { p in
            XCTAssertFalse(muter.unmuteBeforeExec(client: fakeClient, process: p.pointee))
            XCTAssertTrue(muter.isMuted(pid: 905))
            XCTAssertEqual(muter.pendingUnmuteCount, 1)
            // Once transient failure clears, drain succeeds and removes the retained entry.
            failPreSeteuid = false
            let drained = muter.drainPendingWork(client: fakeClient)
            XCTAssertFalse(drained.hadFailure)
            XCTAssertEqual(drained.remainingPendingCount, 0)
            XCTAssertFalse(muter.isMuted(pid: 905))
        }
    }

    /// Regression for H2: (a) child C muted under parent P's pre-exec token is
    /// unmuted when P execs a recognized agent; (b) even if C becomes scoped via an
    /// independent responsible/parent token change on a later event, C itself is
    /// immediately unmuted rather than remaining tracked-and-muted while active.
    func testNewlyScopedProcessAndPreExecParentChildrenAreBothUnmuted() {
        var unmutedPIDs: [pid_t] = []
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            muter: CredentialEventMuter(dynamicProcessMutingEnabled: true, operations: makeOps(
                unmuteProcess: { _, token, _ in
                    unmutedPIDs.append(CredentialEventMuter.pid(of: token))
                    return ES_RETURN_SUCCESS
                }
            )),
            respondFlags: { _, _, _, _ in ES_RESPOND_RESULT_SUCCESS },
            respondAuth: { _, _, _, _ in ES_RESPOND_RESULT_SUCCESS }
        )

        let parentV1 = makeAuditToken(pid: 1000, version: 1)
        let parentV2 = makeAuditToken(pid: 1000, version: 2)
        let childCToken = makeAuditToken(pid: 1001, version: 1)
        let independentDToken = makeAuditToken(pid: 1002, version: 1)
        let unrelatedParent = makeAuditToken(pid: 9999, version: 1)

        // 1. Child C opens ordinary file while P (v1) is unrecognized -> C muted under parentV1.
        withESProcess(executable: "/bin/zsh", auditToken: childCToken, parentToken: parentV1, responsibleToken: parentV1) { cProc in
            withESFile(path: "/Users/alice/readme.md") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: cProc, seq: 1) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
        }
        // 2. Process D opens ordinary file while linked to unrelatedParent -> D muted.
        withESProcess(executable: "/bin/zsh", auditToken: independentDToken, parentToken: unrelatedParent, responsibleToken: unrelatedParent) { dProc in
            withESFile(path: "/Users/alice/readme.md") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: dProc, seq: 2) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
        }
        XCTAssertEqual(client.mutedProcessCountForTesting, 2)

        // 3. P (v1) execs into recognized Claude Code (v2) -> C (indexed under parentV1!) is unmuted immediately.
        withESProcess(executable: "/bin/zsh", auditToken: parentV1) { pOld in
            withESProcess(
                executable: "/usr/local/bin/claude",
                auditToken: parentV2,
                teamID: "Q6L2SF6YDW",
                signingID: "com.anthropic.claude-code",
                codesigningFlags: 0x1
            ) { pNew in
                withESMessage(type: ES_EVENT_TYPE_NOTIFY_EXEC, action: ES_ACTION_TYPE_NOTIFY, process: pOld, seq: 3) { msg in
                    msg.pointee.event.exec.target = pNew
                    client.handle(fakeClient, msg)
                }
            }
        }
        XCTAssertEqual(unmutedPIDs, [1001])
        XCTAssertEqual(client.mutedProcessCountForTesting, 1) // Only D remains muted.

        // 4. D later emits NOTIFY_FORK carrying responsibleToken = parentV2 (newly scoped via responsible linkage).
        // Becoming scoped MUST unmute D itself!
        let dChild = makeAuditToken(pid: 1003, version: 1)
        withESProcess(executable: "/bin/zsh", auditToken: independentDToken, parentToken: unrelatedParent, responsibleToken: parentV2) { dProc in
            withESProcess(executable: "/bin/zsh", auditToken: dChild, parentToken: independentDToken, responsibleToken: parentV2) { childProc in
                withESMessage(type: ES_EVENT_TYPE_NOTIFY_FORK, action: ES_ACTION_TYPE_NOTIFY, process: dProc, seq: 4) { msg in
                    msg.pointee.event.fork.child = childProc
                    client.handle(fakeClient, msg)
                }
            }
        }
        XCTAssertEqual(unmutedPIDs, [1001, 1002])
        XCTAssertEqual(client.mutedProcessCountForTesting, 0)
        XCTAssertEqual(client.status().state, "active")
    }

    /// Regression for H3: (a) AUTH_OPEN response is sent BEFORE descendant fan-out
    /// unmuting; (b) per-callback unmuting is bounded and drains fairly; (c) 4,000
    /// muted siblings under one parent drain in linear time (zero quadratic CoW).
    func testLargeSiblingFanOutRespondsBeforeDrainingBoundedInLinearTime() {
        let siblingCount = 4000
        let batchLimit = 64
        var firstResponseBeforeAnyUnmute = false
        var sawResponse = false
        var unmuteCount = 0
        let ops = makeOps(
            unmuteProcess: { _, _, _ in
                if unmuteCount == 0 {
                    firstResponseBeforeAnyUnmute = sawResponse
                }
                unmuteCount += 1
                return ES_RETURN_SUCCESS
            }
        )
        let muter = CredentialEventMuter(capacity: 8192, maxUnmutesPerCallback: batchLimit, dynamicProcessMutingEnabled: true, operations: ops)
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            trackerCapacity: 8192,
            muter: muter,
            respondFlags: { _, _, _, _ in
                sawResponse = true
                return ES_RESPOND_RESULT_SUCCESS
            },
            respondAuth: { _, _, _, _ in ES_RESPOND_RESULT_SUCCESS }
        )

        let agentToken = makeAuditToken(pid: 50000, version: 1)
        var seq: UInt64 = 1
        withESFile(path: "/Users/alice/readme.md") { file in
            for i in 0..<siblingCount {
                let childToken = makeAuditToken(pid: pid_t(10000 + i), version: 1)
                withESProcess(executable: "/bin/cat", auditToken: childToken, parentToken: agentToken, responsibleToken: agentToken) { proc in
                    withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: proc, seq: seq) { msg in
                        msg.pointee.event.open.fflag = Int32(FREAD)
                        msg.pointee.event.open.file = file
                        client.handle(fakeClient, msg)
                    }
                }
                seq += 1
            }
        }
        XCTAssertEqual(client.mutedProcessCountForTesting, siblingCount)

        // Agent appears on AUTH_OPEN: response MUST fire before descendant unmuting, and unmuting MUST be capped at batchLimit.
        sawResponse = false
        let start = CFAbsoluteTimeGetCurrent()
        withESProcess(
            executable: "/usr/local/bin/claude",
            auditToken: agentToken,
            teamID: "Q6L2SF6YDW",
            signingID: "com.anthropic.claude-code",
            codesigningFlags: 0x1
        ) { agent in
            withESFile(path: "/Users/alice/readme.md") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: agent, seq: seq) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
                seq += 1
            }
        }
        XCTAssertTrue(firstResponseBeforeAnyUnmute, "AUTH response must precede descendant unmute fan-out")
        XCTAssertEqual(unmuteCount, batchLimit)
        XCTAssertEqual(client.pendingUnmuteCountForTesting, siblingCount - batchLimit)
        XCTAssertEqual(client.status().state, "degraded")

        // Drain the rest in bounded batches via subsequent events and verify linear time (< 1.5s even in debug builds).
        withESProcess(auditToken: makeAuditToken(pid: 60000, version: 1)) { noopProc in
            while client.pendingUnmuteCountForTesting > 0 {
                withESMessage(type: ES_EVENT_TYPE_NOTIFY_EXIT, action: ES_ACTION_TYPE_NOTIFY, process: noopProc, seq: seq) { msg in
                    client.handle(fakeClient, msg)
                }
                seq += 1
            }
        }
        let elapsed = CFAbsoluteTimeGetCurrent() - start
        XCTAssertEqual(unmuteCount, siblingCount)
        XCTAssertEqual(client.mutedProcessCountForTesting, 0)
        XCTAssertLessThan(elapsed, 1.5, "4,000 sibling unmutes took \(elapsed)s — expected linear O(n)")
    }

    /// Regression for M1: repeated agent fork -> exec -> exit cycles do not leak
    /// tracker capacity or prematurely degrade dynamic muting.
    func testRepeatedAgentForkExecExitDoesNotLeakTrackerCapacity() {
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            trackerCapacity: 3,
            muter: CredentialEventMuter(dynamicProcessMutingEnabled: true, operations: makeOps()),
            respondFlags: { _, _, _, _ in ES_RESPOND_RESULT_SUCCESS },
            respondAuth: { _, _, _, _ in ES_RESPOND_RESULT_SUCCESS }
        )

        let agentToken = makeAuditToken(pid: 2000, version: 1)
        var seq: UInt64 = 1
        withESProcess(
            executable: "/Applications/Cursor.app/Contents/MacOS/Cursor",
            auditToken: agentToken,
            teamID: "VDXQ22DGB9",
            signingID: "com.todesktop.230313mzl4w4u92",
            codesigningFlags: 0x1
        ) { agent in
            withESFile(path: "/Users/alice/file.txt") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: agent, seq: seq) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
                seq += 1
            }
            for i in 1...10 {
                let childFork = makeAuditToken(pid: pid_t(2000 + i), version: 1)
                let childExec = makeAuditToken(pid: pid_t(2000 + i), version: 2)
                withESProcess(executable: "/bin/sh", auditToken: childFork, parentToken: agentToken, responsibleToken: agentToken) { forked in
                    withESMessage(type: ES_EVENT_TYPE_NOTIFY_FORK, action: ES_ACTION_TYPE_NOTIFY, process: agent, seq: seq) { msg in
                        msg.pointee.event.fork.child = forked
                        client.handle(fakeClient, msg)
                    }
                    seq += 1
                    withESProcess(executable: "/bin/cat", auditToken: childExec, parentToken: agentToken, responsibleToken: agentToken) { execd in
                        withESMessage(type: ES_EVENT_TYPE_AUTH_EXEC, process: forked, seq: seq) { msg in
                            msg.pointee.event.exec.target = execd
                            client.handle(fakeClient, msg)
                        }
                        seq += 1
                        withESMessage(type: ES_EVENT_TYPE_NOTIFY_EXEC, action: ES_ACTION_TYPE_NOTIFY, process: forked, seq: seq) { msg in
                            msg.pointee.event.exec.target = execd
                            client.handle(fakeClient, msg)
                        }
                        seq += 1
                        withESMessage(type: ES_EVENT_TYPE_NOTIFY_EXIT, action: ES_ACTION_TYPE_NOTIFY, process: execd, seq: seq) { msg in
                            client.handle(fakeClient, msg)
                        }
                        seq += 1
                    }
                }
            }
        }
        XCTAssertEqual(client.trackedProcessCountForTesting, 1)
        XCTAssertEqual(client.status().state, "active")
    }

    /// Regression for M4: a scoped unresolved path does NOT disable dynamic muting,
    /// whereas a sequence gap reconciles (unmutes) all existing dynamic mutes
    /// without falsely promoting unrelated non-agent processes into the tracker.
    func testSequenceGapReconcilesExistingMutesWhileUnresolvedPathKeepsDynamicMutingActive() {
        var mutedPIDs: [pid_t] = []
        var unmutedPIDs: Set<pid_t> = []
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            muter: CredentialEventMuter(dynamicProcessMutingEnabled: true, operations: makeOps(
                muteProcess: { _, token, _ in
                    mutedPIDs.append(CredentialEventMuter.pid(of: token))
                    return ES_RETURN_SUCCESS
                },
                unmuteProcess: { _, token, _ in
                    unmutedPIDs.insert(CredentialEventMuter.pid(of: token))
                    return ES_RETURN_SUCCESS
                }
            )),
            respondFlags: { _, _, _, _ in ES_RESPOND_RESULT_SUCCESS },
            respondAuth: { _, _, _, _ in ES_RESPOND_RESULT_SUCCESS }
        )

        // 1. Mute unscoped PID 20.
        withESProcess(auditToken: makeAuditToken(pid: 20)) { p20 in
            withESFile(path: "/Users/alice/a.txt") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: p20, seq: 1) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
        }
        // 2. Scoped agent opens a truncated (unresolved) path -> status becomes degraded,
        //    but lineage/mutes are NOT uncertain so new unscoped PID 21 is still dynamically muted.
        let agentToken = makeAuditToken(pid: 30, version: 1)
        withESProcess(
            executable: "/usr/local/bin/codex",
            auditToken: agentToken,
            teamID: "2DC432GLL2",
            signingID: "codex",
            codesigningFlags: 0x1
        ) { agent in
            withESFile(path: "/Users/alice/truncated", truncated: true) { truncFile in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: agent, seq: 2) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = truncFile
                    client.handle(fakeClient, msg)
                }
            }
        }
        XCTAssertEqual(client.status().unresolved, 1)
        XCTAssertEqual(client.status().state, "degraded")

        withESProcess(auditToken: makeAuditToken(pid: 21)) { p21 in
            withESFile(path: "/Users/alice/a.txt") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: p21, seq: 3) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
        }
        XCTAssertEqual(mutedPIDs, [20, 21])

        // 3. Sequence gap (seq 3 -> 9): existing muted PIDs 20 & 21 MUST be reconciled/unmuted
        //    without being falsely added to tracker, and PID 22 must NOT be dynamically muted.
        withESProcess(auditToken: makeAuditToken(pid: 22)) { p22 in
            withESFile(path: "/Users/alice/a.txt") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: p22, seq: 9) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
        }
        XCTAssertEqual(mutedPIDs, [20, 21])
        XCTAssertEqual(unmutedPIDs, [20, 21])
        XCTAssertEqual(client.mutedProcessCountForTesting, 0)
        // Only the recognized agent (PID 30) is tracked — PIDs 20 & 21 were NOT promoted!
        XCTAssertEqual(client.trackedProcessCountForTesting, 1)
    }

    func testFailedExecDoesNotTrackTargetAndMultiHopExecIntoAgentStillBlocks() {
        var trace: [String] = []
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            muter: CredentialEventMuter(dynamicProcessMutingEnabled: true, operations: makeOps(
                muteProcess: { _, token, _ in
                    trace.append("mute:\(CredentialEventMuter.pid(of: token)):\(CredentialEventMuter.pidVersion(of: token))")
                    return ES_RETURN_SUCCESS
                },
                unmuteProcess: { _, token, _ in
                    trace.append("unmute:\(CredentialEventMuter.pid(of: token)):\(CredentialEventMuter.pidVersion(of: token))")
                    return ES_RETURN_SUCCESS
                }
            )),
            respondFlags: { _, _, flags, _ in
                trace.append(flags == 0 ? "deny-open" : "allow-open")
                return ES_RESPOND_RESULT_SUCCESS
            },
            respondAuth: { _, _, auth, _ in
                trace.append(auth == ES_AUTH_RESULT_DENY ? "deny-auth" : "allow-auth")
                return ES_RESPOND_RESULT_SUCCESS
            }
        )

        let zshV1 = makeAuditToken(pid: 1200, version: 1)
        let failedCodexV2 = makeAuditToken(pid: 1200, version: 2)
        let shV2 = makeAuditToken(pid: 1200, version: 2)
        let codexV3 = makeAuditToken(pid: 1200, version: 3)

        withESProcess(executable: "/bin/zsh", auditToken: zshV1) { zshProc in
            withESFile(path: "/Users/alice/.zshrc") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: zshProc, seq: 1) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
            withESProcess(
                executable: "/usr/local/bin/codex",
                auditToken: failedCodexV2,
                teamID: "2DC432GLL2",
                signingID: "codex",
                codesigningFlags: 0x1
            ) { codexProc in
                withESMessage(type: ES_EVENT_TYPE_AUTH_EXEC, process: zshProc, seq: 2) { msg in
                    msg.pointee.event.exec.target = codexProc
                    client.handle(fakeClient, msg)
                }
            }
            withESFile(path: "/Users/alice/.zshrc") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: zshProc, seq: 3) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
            withESProcess(executable: "/bin/sh", auditToken: shV2) { shProc in
                withESMessage(type: ES_EVENT_TYPE_AUTH_EXEC, process: zshProc, seq: 4) { msg in
                    msg.pointee.event.exec.target = shProc
                    client.handle(fakeClient, msg)
                }
                withESMessage(type: ES_EVENT_TYPE_NOTIFY_EXEC, action: ES_ACTION_TYPE_NOTIFY, process: zshProc, seq: 5) { msg in
                    msg.pointee.event.exec.target = shProc
                    client.handle(fakeClient, msg)
                }
                withESFile(path: "/Users/alice/script.sh") { file in
                    withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: shProc, seq: 6) { msg in
                        msg.pointee.event.open.fflag = Int32(FREAD)
                        msg.pointee.event.open.file = file
                        client.handle(fakeClient, msg)
                    }
                }
                withESProcess(
                    executable: "/usr/local/bin/codex",
                    auditToken: codexV3,
                    teamID: "2DC432GLL2",
                    signingID: "codex",
                    codesigningFlags: 0x1
                ) { codexProc in
                    withESMessage(type: ES_EVENT_TYPE_AUTH_EXEC, process: shProc, seq: 7) { msg in
                        msg.pointee.event.exec.target = codexProc
                        client.handle(fakeClient, msg)
                    }
                    withESMessage(type: ES_EVENT_TYPE_NOTIFY_EXEC, action: ES_ACTION_TYPE_NOTIFY, process: shProc, seq: 8) { msg in
                        msg.pointee.event.exec.target = codexProc
                        client.handle(fakeClient, msg)
                    }
                    withESFile(path: "/Users/alice/.aws/credentials") { cred in
                        withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: codexProc, seq: 9) { msg in
                            msg.pointee.event.open.fflag = Int32(FREAD)
                            msg.pointee.event.open.file = cred
                            client.handle(fakeClient, msg)
                        }
                    }
                }
            }
        }

        XCTAssertEqual(trace, [
            "allow-open", "mute:1200:1",
            "unmute:1200:1", "allow-auth",
            "allow-open", "mute:1200:1",
            "unmute:1200:1", "allow-auth",
            "allow-open", "mute:1200:2",
            "unmute:1200:2", "allow-auth",
            "deny-open",
        ])
        XCTAssertEqual(client.status().blocked, 1)
        XCTAssertEqual(client.status().state, "active")
    }

    func testCapacityBoundNeverEvictsLiveMutesAndResolvedProtectedPathsEnumeratesCustomSSHKeys() throws {
        var mutedPIDs: [pid_t] = []
        var unmutedPIDs: [pid_t] = []
        var muter = CredentialEventMuter(capacity: 2, dynamicProcessMutingEnabled: true, operations: makeOps(
            muteProcess: { _, token, _ in mutedPIDs.append(CredentialEventMuter.pid(of: token)); return ES_RETURN_SUCCESS },
            unmuteProcess: { _, token, _ in unmutedPIDs.append(CredentialEventMuter.pid(of: token)); return ES_RETURN_SUCCESS }
        ))
        for pid: pid_t in [10, 11, 12] {
            withESProcess(auditToken: makeAuditToken(pid: pid)) { proc in
                _ = muter.muteUnscopedProcessIfEligible(client: fakeClient, process: proc.pointee, version: 7, lineageOrMuteUncertain: false)
            }
        }
        XCTAssertEqual(mutedPIDs, [10, 11])
        XCTAssertTrue(muter.isMuted(pid: 10))
        XCTAssertTrue(muter.isMuted(pid: 11))
        XCTAssertFalse(muter.isMuted(pid: 12))
        withESProcess(auditToken: makeAuditToken(pid: 10)) { proc in
            XCTAssertTrue(muter.unmuteBeforeExec(client: fakeClient, process: proc.pointee))
        }
        XCTAssertEqual(unmutedPIDs, [10])
        withESProcess(auditToken: makeAuditToken(pid: 11, version: 9)) { child in
            muter.clearOnFork(child: child.pointee)
        }
        XCTAssertFalse(muter.isMuted(pid: 11))

        // Verify resolvedProtectedPaths enumerates unconventional symlinked SSH keys just like CredentialFileIndex.
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("boxcop-mute-paths-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let sshDir = root.appendingPathComponent(".ssh")
        let externalKey = root.appendingPathComponent("external/custom_work_key")
        try FileManager.default.createDirectory(at: sshDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: externalKey.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("synthetic fixture".utf8).write(to: externalKey)
        try FileManager.default.createSymbolicLink(at: sshDir.appendingPathComponent("custom_work_key"), withDestinationURL: externalKey)

        let resolvedPtr = try XCTUnwrap(realpath(externalKey.path, nil))
        let canonicalKey = String(cString: resolvedPtr)
        free(resolvedPtr)

        let snapshot = CredentialFileIndex.loadSnapshot(homes: [root.path])
        XCTAssertTrue(snapshot.resolvedProtectedPaths.contains(canonicalKey))
    }
}
