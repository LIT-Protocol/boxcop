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

    private func withESFile<T>(
        path: String,
        info: stat = stat(),
        _ body: (UnsafeMutablePointer<es_file_t>) throws -> T
    ) rethrows -> T {
        let utf8 = Array(path.utf8CString)
        return try utf8.withUnsafeBufferPointer { buffer in
            var file = es_file_t(
                path: es_string_token_t(length: max(0, utf8.count - 1), data: buffer.baseAddress),
                path_truncated: false,
                stat: info
            )
            return try body(&file)
        }
    }

    private func withESProcess<T>(
        executable: String = "/usr/bin/true",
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
        return try withESFile(path: executable) { execFile in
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

    func testCurrentProcessAuditTokenMatchesLivePID() throws {
        let token = try XCTUnwrap(CredentialEventMuter.currentProcessAuditToken())
        XCTAssertEqual(CredentialEventMuter.pid(of: token), getpid())
    }

    func testStartupMutesSelfAndSafeSystemTargetPrefixesWithoutCoveringUserData() {
        var selfMuted: [pid_t] = []
        var targetPrefixes: [String] = []
        let selfToken = makeAuditToken(pid: 4242)
        let ops = CredentialEventMuter.Operations(
            selfAuditToken: { selfToken },
            muteSelfProcess: { _, token in
                selfMuted.append(CredentialEventMuter.pid(of: token))
                return ES_RETURN_SUCCESS
            },
            muteTargetOpenPrefix: { _, prefix in
                targetPrefixes.append(prefix)
                return ES_RETURN_SUCCESS
            },
            muteProcessFileEvents: { _, _, _ in ES_RETURN_SUCCESS },
            unmuteProcessFileEvents: { _, _, _ in ES_RETURN_SUCCESS },
            isProcessAlive: { _ in true }
        )
        let muter = CredentialEventMuter(operations: ops)
        muter.configureStartupMutes(
            client: fakeClient,
            homeDirectories: ["/Users/alice", "/System/Volumes/Data/Users/alice", "/var/root", "/private/var/root"]
        )

        XCTAssertEqual(selfMuted, [4242])
        XCTAssertEqual(targetPrefixes, CredentialEventMuter.candidateTargetOpenMutePrefixes)
        // None of the muted target prefixes may cover user homes, /System/Volumes/Data, /usr/local, or /private/tmp.
        for sensitive in [
            "/Users/alice/.aws/credentials",
            "/System/Volumes/Data/Users/alice/.ssh/id_ed25519",
            "/usr/local/share/key",
            "/private/tmp/hard-link",
            "/private/var/folders/x/cred",
        ] {
            XCTAssertFalse(targetPrefixes.contains { sensitive.hasPrefix($0) }, "Prefix must not cover \(sensitive)")
        }

        // Overlapping home or symlinked credential target (including APFS case variants) excludes only that prefix.
        let filtered = CredentialEventMuter.safeTargetOpenMutePrefixes(
            homeDirectories: ["/Users/alice", "/DEV/custom-home"],
            additionalProtectedPaths: ["/system/library/custom-ssh", "/usr"]
        )
        XCTAssertFalse(filtered.contains("/dev/"))
        XCTAssertFalse(filtered.contains("/System/Library/"))
        XCTAssertFalse(filtered.contains("/usr/lib/"))
        XCTAssertFalse(filtered.contains("/usr/share/"))
        XCTAssertTrue(filtered.contains("/System/Cryptexes/"))
        XCTAssertTrue(filtered.contains("/System/DriverKit/"))
    }

    func testUnscopedFileEventsRespondBeforeMutingOnceAndCleanUpOnExit() {
        var trace: [String] = []
        var mutedEventTypes: [[es_event_type_t]] = []
        let ops = CredentialEventMuter.Operations(
            selfAuditToken: { nil },
            muteSelfProcess: { _, _ in ES_RETURN_SUCCESS },
            muteTargetOpenPrefix: { _, _ in ES_RETURN_SUCCESS },
            muteProcessFileEvents: { _, token, events in
                trace.append("mute:\(CredentialEventMuter.pid(of: token))")
                mutedEventTypes.append(events)
                return ES_RETURN_SUCCESS
            },
            unmuteProcessFileEvents: { _, token, _ in
                trace.append("unmute:\(CredentialEventMuter.pid(of: token))")
                return ES_RETURN_SUCCESS
            },
            isProcessAlive: { _ in true }
        )
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            muter: CredentialEventMuter(operations: ops),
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
                // Second queued AUTH_OPEN from the same audit token must not trigger a duplicate mute IPC.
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
        let staleExit = makeAuditToken(pid: 500, version: 2, euid: 0)
        withESProcess(auditToken: staleExit) { staleProc in
            withESMessage(type: ES_EVENT_TYPE_NOTIFY_EXIT, action: ES_ACTION_TYPE_NOTIFY, process: staleProc, seq: 3) { msg in
                client.handle(fakeClient, msg)
            }
        }
        let matchingExitAfterSeteuid = makeAuditToken(pid: 500, version: 3, euid: 501)
        withESProcess(auditToken: matchingExitAfterSeteuid) { exitProc in
            withESMessage(type: ES_EVENT_TYPE_NOTIFY_EXIT, action: ES_ACTION_TYPE_NOTIFY, process: exitProc, seq: 4) { msg in
                client.handle(fakeClient, msg)
            }
        }
        // Reused PID 500 (new pidversion) can now be muted fresh on an unscoped clone event.
        let reusedToken = makeAuditToken(pid: 500, version: 4)
        withESProcess(auditToken: reusedToken) { reusedProc in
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
        let ops = CredentialEventMuter.Operations(
            selfAuditToken: { nil },
            muteSelfProcess: { _, _ in ES_RETURN_SUCCESS },
            muteTargetOpenPrefix: { _, _ in ES_RETURN_SUCCESS },
            muteProcessFileEvents: { _, _, _ in
                muteCalls += 1
                return ES_RETURN_SUCCESS
            },
            unmuteProcessFileEvents: { _, _, _ in ES_RETURN_SUCCESS },
            isProcessAlive: { _ in true }
        )
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            muter: CredentialEventMuter(operations: ops),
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
                // Write-only open on a tracked agent must be allowed WITHOUT muting the agent.
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: cursorProc, seq: 1) { msg in
                    msg.pointee.event.open.fflag = Int32(FWRITE)
                    msg.pointee.event.open.file = credFile
                    client.handle(fakeClient, msg)
                }
                // Subsequent read open on the same agent must still be denied.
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

    func testInPlaceExecFromMutedProcessUnmutesBeforeAllowingExecAndBlocksAgentRead() {
        var trace: [String] = []
        var unmutedEUIDs: [UInt32] = []
        let ops = CredentialEventMuter.Operations(
            selfAuditToken: { nil },
            muteSelfProcess: { _, _ in ES_RETURN_SUCCESS },
            muteTargetOpenPrefix: { _, _ in ES_RETURN_SUCCESS },
            muteProcessFileEvents: { _, token, _ in
                trace.append("mute:\(CredentialEventMuter.pid(of: token))")
                return ES_RETURN_SUCCESS
            },
            unmuteProcessFileEvents: { _, token, _ in
                trace.append("unmute:\(CredentialEventMuter.pid(of: token))")
                unmutedEUIDs.append(token.val.1)
                return ES_RETURN_SUCCESS
            },
            isProcessAlive: { _ in true }
        )
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            muter: CredentialEventMuter(operations: ops),
            respondFlags: { _, _, flags, cache in
                XCTAssertFalse(cache)
                trace.append(flags == 0 ? "deny-open" : "allow-open")
                return ES_RESPOND_RESULT_SUCCESS
            },
            respondAuth: { _, _, auth, cache in
                XCTAssertFalse(cache)
                trace.append(auth == ES_AUTH_RESULT_DENY ? "deny-auth" : "allow-auth")
                return ES_RESPOND_RESULT_SUCCESS
            }
        )

        let zshOriginal = makeAuditToken(pid: 800, version: 1, euid: 501)
        let zshAfterSeteuid = makeAuditToken(pid: 800, version: 1, euid: 0)
        let codexTarget = makeAuditToken(pid: 800, version: 2, euid: 501)

        withESProcess(executable: "/bin/zsh", auditToken: zshOriginal) { zshProc in
            withESFile(path: "/Users/alice/.zshrc") { rcFile in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: zshProc, seq: 1) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = rcFile
                    client.handle(fakeClient, msg)
                }
            }
        }
        // In-place exec from muted PID 800 (after seteuid) into recognized Codex CLI.
        withESProcess(executable: "/bin/zsh", auditToken: zshAfterSeteuid) { zshProc in
            withESProcess(
                executable: "/usr/local/bin/codex",
                auditToken: codexTarget,
                teamID: "2DC432GLL2",
                signingID: "codex",
                codesigningFlags: 0x1
            ) { codexProc in
                withESMessage(type: ES_EVENT_TYPE_AUTH_EXEC, process: zshProc, seq: 2) { msg in
                    msg.pointee.event.exec.target = codexProc
                    client.handle(fakeClient, msg)
                }
                withESMessage(type: ES_EVENT_TYPE_NOTIFY_EXEC, action: ES_ACTION_TYPE_NOTIFY, process: zshProc, seq: 3) { msg in
                    msg.pointee.event.exec.target = codexProc
                    client.handle(fakeClient, msg)
                }
                withESFile(path: "/Users/alice/.aws/credentials") { credFile in
                    withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: codexProc, seq: 4) { msg in
                        msg.pointee.event.open.fflag = Int32(FREAD)
                        msg.pointee.event.open.file = credFile
                        client.handle(fakeClient, msg)
                    }
                }
            }
        }
        // Unmuted process calling AUTH_EXEC must not trigger any unmute IPC.
        let unmutedPID = makeAuditToken(pid: 801, version: 1)
        let unmutedTarget = makeAuditToken(pid: 801, version: 2)
        withESProcess(executable: "/bin/sh", auditToken: unmutedPID) { shProc in
            withESProcess(executable: "/bin/echo", auditToken: unmutedTarget) { echoProc in
                withESMessage(type: ES_EVENT_TYPE_AUTH_EXEC, process: shProc, seq: 5) { msg in
                    msg.pointee.event.exec.target = echoProc
                    client.handle(fakeClient, msg)
                }
            }
        }

        XCTAssertEqual(trace, [
            "allow-open", "mute:800",
            "unmute:800", "unmute:800", "allow-auth",
            "deny-open",
            "allow-auth",
        ])
        XCTAssertEqual(unmutedEUIDs, [0, 501])
        XCTAssertEqual(client.status().state, "active")
        XCTAssertEqual(client.status().blocked, 1)
    }

    func testAuthExecUnmuteFailureMarksDegradedAndStopsFurtherDynamicMuting() {
        var muteCalls = 0
        var authResponses: [es_auth_result_t] = []
        let ops = CredentialEventMuter.Operations(
            selfAuditToken: { nil },
            muteSelfProcess: { _, _ in ES_RETURN_SUCCESS },
            muteTargetOpenPrefix: { _, _ in ES_RETURN_SUCCESS },
            muteProcessFileEvents: { _, _, _ in
                muteCalls += 1
                return ES_RETURN_SUCCESS
            },
            unmuteProcessFileEvents: { _, _, _ in ES_RETURN_ERROR },
            isProcessAlive: { _ in true }
        )
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            muter: CredentialEventMuter(operations: ops),
            respondFlags: { _, _, _, _ in ES_RESPOND_RESULT_SUCCESS },
            respondAuth: { _, _, auth, _ in
                authResponses.append(auth)
                return ES_RESPOND_RESULT_SUCCESS
            }
        )

        let proc1 = makeAuditToken(pid: 900, version: 1)
        let proc1Target = makeAuditToken(pid: 900, version: 2)
        let proc2 = makeAuditToken(pid: 901, version: 1)
        withESProcess(auditToken: proc1) { p1 in
            withESFile(path: "/Users/alice/file.txt") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: p1, seq: 1) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
            withESProcess(auditToken: proc1Target) { t1 in
                withESMessage(type: ES_EVENT_TYPE_AUTH_EXEC, process: p1, seq: 2) { msg in
                    msg.pointee.event.exec.target = t1
                    client.handle(fakeClient, msg)
                }
            }
        }
        // After degradation, new unscoped processes must NOT be dynamically muted.
        withESProcess(auditToken: proc2) { p2 in
            withESFile(path: "/Users/alice/file.txt") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: p2, seq: 3) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
        }

        XCTAssertEqual(authResponses, [ES_AUTH_RESULT_ALLOW])
        XCTAssertEqual(client.status().state, "degraded")
        XCTAssertEqual(muteCalls, 1)
    }

    func testNotifyExecFallbackUnmutesWhenAuthExecWasNotDelivered() {
        var unmutedPIDs: [pid_t] = []
        let ops = CredentialEventMuter.Operations(
            selfAuditToken: { nil },
            muteSelfProcess: { _, _ in ES_RETURN_SUCCESS },
            muteTargetOpenPrefix: { _, _ in ES_RETURN_SUCCESS },
            muteProcessFileEvents: { _, _, _ in ES_RETURN_SUCCESS },
            unmuteProcessFileEvents: { _, token, _ in
                unmutedPIDs.append(CredentialEventMuter.pid(of: token))
                return ES_RETURN_SUCCESS
            },
            isProcessAlive: { _ in true }
        )
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            muter: CredentialEventMuter(operations: ops),
            respondFlags: { _, _, _, _ in ES_RESPOND_RESULT_SUCCESS },
            respondAuth: { _, _, _, _ in ES_RESPOND_RESULT_SUCCESS }
        )

        let callerToken = makeAuditToken(pid: 950, version: 1)
        let targetToken = makeAuditToken(pid: 950, version: 2)
        withESProcess(auditToken: callerToken) { caller in
            withESFile(path: "/Users/alice/file.txt") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: caller, seq: 1) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
            withESProcess(
                executable: "/usr/local/bin/claude",
                auditToken: targetToken,
                teamID: "Q6L2SF6YDW",
                signingID: "com.anthropic.claude-code",
                codesigningFlags: 0x1
            ) { target in
                // Simulate AUTH_EXEC suppressed by default mute set; NOTIFY_EXEC still arrives.
                withESMessage(type: ES_EVENT_TYPE_NOTIFY_EXEC, action: ES_ACTION_TYPE_NOTIFY, process: caller, seq: 2) { msg in
                    msg.pointee.event.exec.target = target
                    client.handle(fakeClient, msg)
                }
            }
        }
        XCTAssertEqual(unmutedPIDs, [950, 950])
        XCTAssertEqual(client.status().state, "active")
    }

    func testPreExistingMutedChildrenAndGrandchildrenAreUnmutedAndBlockedWhenAgentAppears() {
        var unmutedPIDs: Set<pid_t> = []
        var openFlags: [UInt32] = []
        let ops = CredentialEventMuter.Operations(
            selfAuditToken: { nil },
            muteSelfProcess: { _, _ in ES_RETURN_SUCCESS },
            muteTargetOpenPrefix: { _, _ in ES_RETURN_SUCCESS },
            muteProcessFileEvents: { _, _, _ in ES_RETURN_SUCCESS },
            unmuteProcessFileEvents: { _, token, _ in
                unmutedPIDs.insert(CredentialEventMuter.pid(of: token))
                return ES_RETURN_SUCCESS
            },
            isProcessAlive: { _ in true }
        )
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            muter: CredentialEventMuter(operations: ops),
            respondFlags: { _, _, flags, _ in
                openFlags.append(flags)
                return ES_RESPOND_RESULT_SUCCESS
            },
            respondAuth: { _, _, _, _ in ES_RESPOND_RESULT_SUCCESS }
        )

        let agentToken = makeAuditToken(pid: 1000, version: 1)
        let childToken = makeAuditToken(pid: 1001, version: 1)
        let grandchildToken = makeAuditToken(pid: 1002, version: 1)

        // Child and grandchild open ordinary files before the pre-existing agent is seen.
        withESProcess(executable: "/bin/zsh", auditToken: childToken, parentToken: agentToken, responsibleToken: agentToken) { child in
            withESFile(path: "/Users/alice/project/readme.md") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: child, seq: 1) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
        }
        withESProcess(executable: "/bin/cat", auditToken: grandchildToken, parentToken: childToken, responsibleToken: childToken) { grand in
            withESFile(path: "/Users/alice/project/readme.md") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: grand, seq: 2) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
        }
        XCTAssertTrue(unmutedPIDs.isEmpty)

        // Now the pre-existing Claude Code agent emits an event -> both child and grandchild must be unmuted & promoted.
        withESProcess(
            executable: "/usr/local/bin/claude",
            auditToken: agentToken,
            teamID: "Q6L2SF6YDW",
            signingID: "com.anthropic.claude-code",
            codesigningFlags: 0x1
        ) { agent in
            withESFile(path: "/Users/alice/project/readme.md") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: agent, seq: 3) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
        }
        XCTAssertEqual(unmutedPIDs, [1001, 1002])

        // Grandchild reading ~/.aws/credentials is now tracked and denied even without parent/responsible pointing at agent.
        withESProcess(executable: "/bin/cat", auditToken: grandchildToken) { grand in
            withESFile(path: "/Users/alice/.aws/credentials") { cred in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: grand, seq: 4) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = cred
                    client.handle(fakeClient, msg)
                }
            }
        }
        XCTAssertEqual(openFlags, [UInt32.max, UInt32.max, UInt32.max, 0])
        XCTAssertEqual(client.status().blocked, 1)
        XCTAssertEqual(client.status().state, "active")
    }

    func testSequenceGapDisablesDynamicMutesAndCapacityNeverEvictsLiveMutes() {
        var mutedPIDs: [pid_t] = []
        var unmutedPIDs: [pid_t] = []
        let ops = CredentialEventMuter.Operations(
            selfAuditToken: { nil },
            muteSelfProcess: { _, _ in ES_RETURN_SUCCESS },
            muteTargetOpenPrefix: { _, _ in ES_RETURN_SUCCESS },
            muteProcessFileEvents: { _, token, _ in
                mutedPIDs.append(CredentialEventMuter.pid(of: token))
                return ES_RETURN_SUCCESS
            },
            unmuteProcessFileEvents: { _, token, _ in
                unmutedPIDs.append(CredentialEventMuter.pid(of: token))
                return ES_RETURN_SUCCESS
            },
            isProcessAlive: { _ in true }
        )

        // Capacity bound: 2 live muted PIDs max; 3rd is skipped rather than evicting PID 10.
        var muter = CredentialEventMuter(capacity: 2, operations: ops)
        for pid: pid_t in [10, 11, 12] {
            withESProcess(auditToken: makeAuditToken(pid: pid)) { proc in
                _ = muter.muteUnscopedProcessIfEligible(client: fakeClient, process: proc.pointee, version: 7, trackerDegraded: false)
            }
        }
        XCTAssertEqual(mutedPIDs, [10, 11])
        XCTAssertTrue(muter.isMuted(pid: 10))
        XCTAssertTrue(muter.isMuted(pid: 11))
        XCTAssertFalse(muter.isMuted(pid: 12))

        // PID 10 was never evicted, so AUTH_EXEC still unmutes it.
        withESProcess(auditToken: makeAuditToken(pid: 10)) { proc in
            XCTAssertTrue(muter.unmuteBeforeExec(client: fakeClient, process: proc.pointee))
        }
        XCTAssertEqual(unmutedPIDs, [10])
        XCTAssertFalse(muter.isMuted(pid: 10))

        // Fork clears any stale entry for a reused child PID.
        withESProcess(auditToken: makeAuditToken(pid: 11, version: 9)) { child in
            muter.clearOnFork(child: child.pointee)
        }
        XCTAssertFalse(muter.isMuted(pid: 11))

        // Sequence gap in CredentialSecurityClient degrades and prevents subsequent dynamic mutes.
        mutedPIDs.removeAll()
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            muter: CredentialEventMuter(operations: ops),
            respondFlags: { _, _, _, _ in ES_RESPOND_RESULT_SUCCESS },
            respondAuth: { _, _, _, _ in ES_RESPOND_RESULT_SUCCESS }
        )
        withESProcess(auditToken: makeAuditToken(pid: 20)) { p20 in
            withESFile(path: "/Users/alice/a.txt") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: p20, seq: 1) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
        }
        // Jump from seq 1 -> seq 5 triggers lostEvents().
        withESProcess(auditToken: makeAuditToken(pid: 21)) { p21 in
            withESFile(path: "/Users/alice/a.txt") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: p21, seq: 5) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
        }
        XCTAssertEqual(mutedPIDs, [20])
        XCTAssertEqual(client.status().state, "degraded")
    }

    func testFailedExecDoesNotTrackTargetAndMultiHopExecIntoAgentStillBlocks() {
        var trace: [String] = []
        let ops = CredentialEventMuter.Operations(
            selfAuditToken: { nil },
            muteSelfProcess: { _, _ in ES_RETURN_SUCCESS },
            muteTargetOpenPrefix: { _, _ in ES_RETURN_SUCCESS },
            muteProcessFileEvents: { _, token, _ in
                trace.append("mute:\(CredentialEventMuter.pid(of: token)):\(CredentialEventMuter.pidVersion(of: token))")
                return ES_RETURN_SUCCESS
            },
            unmuteProcessFileEvents: { _, token, _ in
                trace.append("unmute:\(CredentialEventMuter.pid(of: token)):\(CredentialEventMuter.pidVersion(of: token))")
                return ES_RETURN_SUCCESS
            },
            isProcessAlive: { _ in true }
        )
        let client = CredentialSecurityClient(
            forTestingHomeDirectories: ["/Users/alice"],
            index: .init(),
            muter: CredentialEventMuter(operations: ops),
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

        // 1. zsh opens a file -> muted.
        withESProcess(executable: "/bin/zsh", auditToken: zshV1) { zshProc in
            withESFile(path: "/Users/alice/.zshrc") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: zshProc, seq: 1) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
            // 2. Failed execve into codex: AUTH_EXEC fires and unmutes, but NOTIFY_EXEC never arrives.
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
            // 3. zsh continues running unscoped; next AUTH_OPEN cleanly re-mutes it.
            withESFile(path: "/Users/alice/.zshrc") { file in
                withESMessage(type: ES_EVENT_TYPE_AUTH_OPEN, process: zshProc, seq: 3) { msg in
                    msg.pointee.event.open.fflag = Int32(FREAD)
                    msg.pointee.event.open.file = file
                    client.handle(fakeClient, msg)
                }
            }
            // 4. Multi-hop in-place exec: zsh -> /bin/sh -> codex.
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

    func testResolvedProtectedPathsResolvesSymlinkedCredentialFolders() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("boxcop-mute-paths-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let realSSH = root.appendingPathComponent("dotfiles/ssh")
        try FileManager.default.createDirectory(at: realSSH, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent(".ssh"), withDestinationURL: realSSH)

        let resolvedPtr = try XCTUnwrap(realpath(realSSH.path, nil))
        let canonicalSSH = String(cString: resolvedPtr)
        free(resolvedPtr)

        let protectedPaths = CredentialFileIndex.resolvedProtectedPaths(homes: [root.path])
        XCTAssertTrue(protectedPaths.contains(canonicalSSH))
    }
}
