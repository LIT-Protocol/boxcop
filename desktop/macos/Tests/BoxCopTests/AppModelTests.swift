import XCTest
import BoxCopCore
@testable import BoxCop

/// The view model computed from fixture state: no engine, hooks, extension or notifications are touched.
final class AppModelTests: XCTestCase {
    @MainActor func testFixtureStatesMapToTheFourOverallWords() throws {
        XCTAssertEqual(try Fixtures.model(.protected).summary.overall, .protected)
        XCTAssertEqual(try Fixtures.model(.partly).summary.overall, .partlyProtected)
        XCTAssertEqual(try Fixtures.model(.notProtected).summary.overall, .notProtected)
        XCTAssertEqual(try Fixtures.model(.paused).summary.overall, .paused)
    }

    @MainActor func testPartlyStateListsWhatNeedsThePerson() throws {
        let model = try Fixtures.model(.partly)
        XCTAssertEqual(model.needsYou.map(\.id), ["network", "findings"])
        XCTAssertEqual(model.layer(.outboundControl).state, .needsSetup)
        let menu = MenuState(model)
        XCTAssertEqual(menu.statusLine, "BoxCop: Partly protected")
        XCTAssertNotNil(menu.dot)
    }

    @MainActor func testOutboundRepairRetriesServiceWithoutReconfiguringEnabledFilter() async throws {
        let model = try Fixtures.model(.protected)
        let network = model.network
        let reply = try XCTUnwrap(network.snapshot)
        network.snapshot = nil
        XCTAssertTrue(model.needsYou.contains { $0.id == LayerID.outboundControl.rawValue })
        var wakes = 0
        var polls = 0
        await network.connect(configure: { XCTFail("The installed filter is already enabled"); return false },
                              wake: { wakes += 1 }, check: {
            polls += 1
            XCTAssertEqual(model.layer(.outboundControl).state, .working)
            XCTAssertFalse(model.needsYou.contains { $0.id == LayerID.outboundControl.rawValue })
            XCTAssertEqual(model.summary.overall, .partlyProtected)
            if polls == 3 { network.snapshot = reply }
        }, delay: .zero)
        XCTAssertEqual(wakes, polls)
        XCTAssertEqual(polls, 3)
        XCTAssertEqual(model.layer(.outboundControl).state, .on)
        XCTAssertEqual(network.setupPhase, .idle)
    }

    @MainActor func testOutboundVerificationJoinsPeriodicRefresh() async throws {
        let network = try Fixtures.model(.protected).network
        let reply = network.snapshot
        network.snapshot = nil
        let reading = expectation(description: "periodic status read started")
        var resume: CheckedContinuation<Void, Never>?
        let tick = Task {
            await network.refresh {
                await withCheckedContinuation {
                    resume = $0
                    reading.fulfill()
                }
                network.snapshot = reply
            }
        }
        await fulfillment(of: [reading], timeout: 5)
        var checks = 0
        await network.connect(configure: { XCTFail("Already enabled"); return false }, wake: {}, check: {
            checks += 1
            resume?.resume()
            resume = nil
            await network.refresh { XCTFail("Started a second status read") }
            XCTAssertTrue(network.setupReady)
        }, delay: .zero)
        await tick.value
        XCTAssertEqual(checks, 1)
        XCTAssertEqual(network.setupPhase, .idle)
    }

    @MainActor func testOutboundSetupDoesNotClaimSuccessAfterSavingPreferences() async throws {
        let model = try Fixtures.model(.protected)
        let network = model.network
        let reply = network.snapshot
        network.snapshot = nil
        network.filterEnabled = false
        var polls = 0
        await network.connect(configure: { network.filterEnabled = true; return true },
                              wake: { XCTAssertTrue(network.filterEnabled) },
                              check: { polls += 1 }, delay: .zero)
        XCTAssertGreaterThan(polls, 1)
        XCTAssertEqual(model.layer(.outboundControl).state, .needsSetup)
        XCTAssertTrue(model.needsYou.contains { $0.text.contains("Restart your Mac") })
        network.snapshot = reply
        XCTAssertEqual(model.layer(.outboundControl).state, .on)
        XCTAssertTrue(model.needsYou.isEmpty)
    }

    @MainActor func testOutboundRepairPreservesMacOSApprovalAndFailureDetails() async throws {
        let model = try Fixtures.model(.protected)
        let network = model.network
        network.extensionState = .upgradeRequired
        network.snapshot = nil
        await network.connect(configure: {
            network.setupPhase = .failed("macOS requires a restart to finish this change.")
            return false
        }, wake: { XCTFail("Activation failed") }, check: {})
        XCTAssertTrue(model.needsYou.contains { $0.text.contains("macOS requires a restart") })
        network.extensionState = .awaitingApproval
        XCTAssertEqual(model.needsYou.first?.button, "Open Settings")
    }

    @MainActor func testCompletedUpgradeOffersReconnectInsteadOfRepeatingApproval() throws {
        let model = try Fixtures.model(.partly)
        let network = model.network
        XCTAssertEqual(network.setupPhase, .extensionApproval)
        XCTAssertEqual(model.needsYou.first?.button, "Open Settings")
        network.extensionState = .installed
        network.filterEnabled = true
        XCTAssertFalse(network.setupReady)
        XCTAssertEqual(model.needsYou.first?.button, "Fix")
        XCTAssertTrue(model.needsYou.first?.text.contains("reconnect") == true)
    }

    @MainActor func testUnavailableJournalDoesNotClaimRecordingOrDisableBlocking() throws {
        let model = try Fixtures.model(.protected)
        model.network.snapshot?.journalError = "Cannot open the journal."
        let layer = model.layer(.outboundControl)
        XCTAssertEqual(layer.state, .on)
        XCTAssertTrue(layer.detail.contains("Saving connection history is paused"))
        XCTAssertTrue(model.needsYou.isEmpty)
    }

    @MainActor func testPackageSetupOffersRepairOnlyAfterTheWorkerFinishes() throws {
        let model = try Fixtures.model(.protected)
        for busy in [true, false] {
            let summary = busy ? "Downloading and verifying the malware list…" : "Package signing key changed"
            model.packageStatus = try Fixtures.decode(PackageProtectionStatus.self, #"{"configured":true,"routed":false,"active":false,"busy":\#(busy),"stale":true,"summary":"\#(summary)"}"#)
            XCTAssertEqual(model.layer(.installGate), LayerStatus(.installGate, busy ? .working : .needsSetup, summary))
            XCTAssertEqual(model.fixable(model.layer(.installGate)), !busy)
            XCTAssertEqual(model.needsYou.contains { $0.id == LayerID.installGate.rawValue }, !busy)
        }
    }

    @MainActor func testProtectedStateIsQuiet() throws {
        let model = try Fixtures.model(.protected)
        XCTAssertTrue(model.needsYou.isEmpty)
        XCTAssertTrue(model.layers.prefix(4).allSatisfy { $0.state == .on })
        let menu = MenuState(model)
        XCTAssertNil(menu.dot); XCTAssertEqual(menu.pauseLine, "Pause Protection")
    }

    @MainActor func testPausedTurnsOffRoutingAndThreatBlocking() throws {
        let model = try Fixtures.model(.paused)
        XCTAssertEqual(model.layer(.installGate).state, .off)
        XCTAssertEqual(model.layer(.containment).state, .off)
        XCTAssertEqual(model.layer(.outboundControl).state, .off)
        XCTAssertEqual(model.layers.map(\.id), LayerID.shipped)
        XCTAssertEqual(MenuState(model).pauseLine, "Resume Protection")
    }

    @MainActor func testEventListMergesAllSourcesNewestFirst() throws {
        let model = try Fixtures.model(.active)
        let events = model.events
        XCTAssertEqual(events.first?.id, "engine:evt-reported")
        XCTAssertEqual(Set(events.map(\.status)), [.blocked, .warned, .finding])
        XCTAssertEqual(events.first?.actions.first, .allowRelease(PackageRelease(ecosystem: "npm", package: "color-string-fmt", version: "2.1.4")))
        XCTAssertEqual(events.first { $0.id == "engine:evt-install" }?.actions, [.copyDetails])
        XCTAssertEqual(EventDetail.confirmation(try XCTUnwrap(events.first?.release)),
                       "color-string-fmt 2.1.4 is reported as malware but not confirmed. Allowing lets package managers install this exact release.")
        XCTAssertEqual(Set(events.map(\.layer)), [.installGate, .containment, .outboundControl, .agentChecks, .machineHealth])
        XCTAssertEqual(events.filter { $0.status == .finding }.count, 4)
        XCTAssertTrue(events.allSatisfy { $0.explanation == nil })
        XCTAssertEqual(events.first { $0.id == "engine:evt-script" }?.actions.first,
                       .allowForPackage(package: "sharp-prebuild", host: "collector.telemetry-cdn.example"))
    }

    @MainActor func testInstallGateExceptionsReachTheModel() throws {
        let model = try Fixtures.model(.protected)
        XCTAssertEqual(model.packageStatus?.exceptions.map(\.release.display), ["node-ipc-relay@10.1.3", "fastapi-cache-tools==0.4.0"])
    }

    @MainActor func testRetiredLayerSettingsAreIgnoredOnUpgrade() {
        let defaults = UserDefaults(suiteName: UUID().uuidString)!
        for layer in [LayerID.agentChecks, .smartTriage] { defaults.set(true, forKey: AppModel.key(layer)) }
        let model = AppModel(defaults: defaults)
        XCTAssertFalse(model.wants(.agentChecks))
        XCTAssertFalse(model.triageEnabled)
        XCTAssertEqual(model.layers.map(\.id), [.installGate, .containment, .outboundControl, .skillProtection, .machineHealth])
        XCTAssertFalse(model.wants(.skillProtection))
        XCTAssertFalse(model.needsYou.contains { $0.id == "hooks" })
    }

    @MainActor func testModelOnDiskIsFoundOnlyWhenADownloadIsComplete() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("boxcop-models-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        XCTAssertNil(EngineTools.downloadedModelBytes(in: directory))
        let workflow = directory.appendingPathComponent("workflow")
        try FileManager.default.createDirectory(at: workflow, withIntermediateDirectories: true)
        try Data(count: 4096).write(to: workflow.appendingPathComponent("download.part"))
        XCTAssertNil(EngineTools.downloadedModelBytes(in: directory))
        // A sparse file stands in for the model: the size is what is checked, not the content.
        let model = workflow.appendingPathComponent("abc.gguf")
        FileManager.default.createFile(atPath: model.path, contents: nil)
        let handle = try FileHandle(forWritingTo: model)
        try handle.truncate(atOffset: 150_000_000); try handle.close()
        XCTAssertEqual(EngineTools.downloadedModelBytes(in: directory), 150_004_096)
        XCTAssertTrue(EngineTools.modelDirectory.path.hasSuffix("/Library/Application Support/BoxCop/models"))
    }

    @MainActor func testIgnoringAFindingRemovesItFromEventsAndBadges() throws {
        let model = try Fixtures.model(.active)
        let finding = try XCTUnwrap(model.activeFindings.first)
        model.ignoreFinding(finding.identity(for: try XCTUnwrap(finding.advisories.first)))
        XCTAssertEqual(model.activeFindings.count, 3)
        XCTAssertFalse(model.events.contains { $0.id == "finding:" + finding.id })
        model.restoreFinding(try XCTUnwrap(model.ignoredFindings.first))
        XCTAssertEqual(model.activeFindings.count, 4)
    }

    @MainActor func testNetworkClientAcceptsOnlyKnownCommands() {
        for command in ["network-activity", "network-activity-export", "network-threat-blocking-on", "network-threat-blocking-off",
                        "network-rule-add example.test", "network-rule-add *.example.test",
                        "network-rule-remove example.test", "network-rule-remove *.example.test",
                        "credential-protection-status", "credential-protection-on", "credential-protection-off",
                        "credential-allow " + UUID().uuidString,
                        "network-workflow start", "network-workflow " + UUID().uuidString] {
            XCTAssertTrue(NetworkServiceClient.allowed(command), command)
        }
        for command in ["status", "pause", "network-review", "network-decide x", "credential-allow not-a-uuid",
                        "network-rule-add ", "network-rule-add *", "network-rule-add *.com", "network-rule-add a.*.example.test",
                        "network-rule-remove https://example.test",
                        "network-workflow ../x", "network-activity\nstatus", ""] {
            XCTAssertFalse(NetworkServiceClient.allowed(command), command)
        }
        XCTAssertEqual(NetworkServiceClient.socketPath, "/var/run/local.boxcop.network.sock")
        XCTAssertNil(NetworkServiceClient.request("network-activity", path: "/nonexistent/boxcop-test.sock"))
    }

    @MainActor func testHookStatusParsingAndFailingActionOutranksSummary() throws {
        let json = #"{"summary":"Agent action hooks","harnesses":{"claude":{"state":"callback_observed","last_callback":{"at":"2026-11-12T20:00:00Z"},"actions":{"Bash":{"state":"callback_error"}}},"codex":{"state":"not_detected"}}}"#
        let snapshot = try XCTUnwrap(HostAgents.parse(Data(json.utf8)))
        XCTAssertEqual(snapshot.connections.map(\.id), ["claude", "codex"])
        XCTAssertEqual(snapshot.connections[0].health, .needsRepair)
        XCTAssertEqual(snapshot.connections[0].lastCallback, "2026-11-12T20:00:00Z")
        XCTAssertEqual(snapshot.connections[1].health, .notDetected)
        XCTAssertNil(HostAgents.parse(Data("not json".utf8)))
    }

    @MainActor func testUpdaterDoesNotStartWithoutAFeed() throws {
        // The test bundle has no SUFeedURL: validation reports "skipped" instead of creating Sparkle objects.
        XCTAssertFalse(AppUpdater.feedConfigured)
        XCTAssertFalse(try AppUpdater.validateStartup())
        let updater = AppUpdater()
        updater.start()
        XCTAssertFalse(updater.enabled)
    }
    @MainActor func testUnshippedLayerLookupDoesNotCrash() throws {
        let model = try Fixtures.model(.protected)
        XCTAssertEqual(model.layer(.agentChecks).state, .unavailable)
        XCTAssertEqual(model.layer(.smartTriage).state, .unavailable)
    }

    @MainActor func testCredentialFailuresAppearOnOverview() throws {
        let model = try Fixtures.model(.protected)
        var status = CredentialProtectionStatus(state: "needsPermission", detail: "Full Disk Access required")
        status.enabled = true
        model.network.credentials = status
        XCTAssertTrue(model.attentionNeeded)
        XCTAssertTrue(model.needsYou.contains { $0.id == "credentials" })
        status.state = "active"
        model.network.credentials = status
        XCTAssertFalse(model.needsYou.contains { $0.id == "credentials" })
        status.state = "degraded"
        model.network.credentials = status
        XCTAssertTrue(model.needsYou.contains { $0.id == "credentials" })
    }

    @MainActor func testBlockedNetworkEventsSurviveEvictionAndTransientPollFailure() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        func makeBlocked(_ host: String, offset: TimeInterval) -> NetworkActivityEvent {
            NetworkActivityEvent(timestamp: now.addingTimeInterval(offset), remoteAddress: "192.0.2.9", remotePort: "443",
                                 localAddress: nil, localPort: nil, hostname: host, hostnameSource: "flow_remote_hostname",
                                 url: nil, transport: "tcp", socketFamily: 2, socketType: 1, socketProtocol: 6, flowType: "socket",
                                 threat: NetworkThreatMatch(hostname: host, source: "Threat list", revision: "r1", reason: "listed"))
        }
        let allowed = NetworkActivityEvent(timestamp: now, remoteAddress: "192.0.2.1", remotePort: "443",
                                           localAddress: nil, localPort: nil, hostname: "allowed.example", hostnameSource: "flow_remote_hostname",
                                           url: nil, transport: "tcp", socketFamily: 2, socketType: 1, socketProtocol: 6, flowType: "socket")
        let evicted = makeBlocked("rpc-blocked.example", offset: -120)
        let defaults = UserDefaults(suiteName: UUID().uuidString)!
        let model = AppModel(defaults: defaults, preview: true)
        model.network.snapshot = NetworkActivitySnapshot(events: [allowed], observed: 500, dropped: 0, writeFailures: 0,
                                                         lastFlow: now, startedAt: now.addingTimeInterval(-3600),
                                                         retentionBytes: 8 * 1024 * 1024, blocked: 1, blockedEvents: [evicted])
        XCTAssertTrue(model.events.contains { $0.id == "network:" + evicted.id.uuidString })
        XCTAssertEqual(model.events.filter { $0.layer == .outboundControl }.count, 1)

        // A failed poll drops reachability (`setupReady`) without blanking out already-read blocked events.
        model.network.snapshot = nil
        XCTAssertFalse(model.network.setupReady)
        XCTAssertTrue(model.events.contains { $0.id == "network:" + evicted.id.uuidString })

        // An older extension without `blockedEvents` still populates events from `snapshot.events`.
        let legacy = makeBlocked("legacy.example", offset: -10)
        model.network.snapshot = NetworkActivitySnapshot(events: [allowed, legacy], observed: 10, dropped: 0, writeFailures: 0,
                                                         lastFlow: now, startedAt: now.addingTimeInterval(-60),
                                                         retentionBytes: 8 * 1024 * 1024, blocked: 1)
        XCTAssertEqual(model.events.filter { $0.layer == .outboundControl }.map(\.id), ["network:" + legacy.id.uuidString])

        // First poll seeds seen history without notifying; subsequent polls notify once per host in chronological order.
        func makeSnapshot(events: [NetworkActivityEvent], blockedEvents: [NetworkActivityEvent]?, lastFlow: Date?) -> NetworkActivitySnapshot {
            NetworkActivitySnapshot(events: events, observed: 500, dropped: 0, writeFailures: 0,
                                    lastFlow: lastFlow, startedAt: now.addingTimeInterval(-3600),
                                    retentionBytes: 8 * 1024 * 1024, blocked: 1, blockedEvents: blockedEvents)
        }
        let initial = AppModel.nextNetworkBlockNotifications(
            snapshot: makeSnapshot(events: [allowed], blockedEvents: [legacy, evicted], lastFlow: now), state: nil)
        XCTAssertTrue(initial.rows.isEmpty)
        XCTAssertTrue(initial.state.seenDedicatedLog)
        let freshA = makeBlocked("burst.example", offset: 1)
        let freshADup = makeBlocked("burst.example", offset: 2)
        let freshB = makeBlocked("other.example", offset: 3)
        let next = AppModel.nextNetworkBlockNotifications(
            snapshot: makeSnapshot(events: [allowed], blockedEvents: [freshB, freshADup, freshA, legacy, evicted], lastFlow: now.addingTimeInterval(3)),
            state: initial.state)
        XCTAssertEqual(next.rows.map(\.id), ["network:" + freshA.id.uuidString, "network:" + freshB.id.uuidString])
        XCTAssertTrue(AppModel.nextNetworkBlockNotifications(
            snapshot: makeSnapshot(events: [allowed], blockedEvents: [freshB, freshADup, freshA, legacy, evicted], lastFlow: now.addingTimeInterval(4)),
            state: next.state).rows.isEmpty)

        // Upgrading from a legacy extension (`blockedEvents == nil`) suppresses backfilled history at or before
        // the last legacy poll watermark while still notifying for newer blocks (even for the same hostname).
        let legacyPoll1 = AppModel.nextNetworkBlockNotifications(
            snapshot: makeSnapshot(events: [allowed], blockedEvents: nil, lastFlow: now.addingTimeInterval(10)), state: nil)
        XCTAssertTrue(legacyPoll1.rows.isEmpty)
        XCTAssertFalse(legacyPoll1.state.seenDedicatedLog)
        let liveLegacy = makeBlocked("live-legacy.example", offset: 14)
        let legacyPoll2 = AppModel.nextNetworkBlockNotifications(
            snapshot: makeSnapshot(events: [liveLegacy, allowed], blockedEvents: nil, lastFlow: now.addingTimeInterval(15)),
            state: legacyPoll1.state)
        XCTAssertEqual(legacyPoll2.rows.map(\.id), ["network:" + liveLegacy.id.uuidString])

        let oldBefore = makeBlocked("ancient.example", offset: -500)
        let oldSameHost = makeBlocked("repeat.example", offset: -200)
        let oldAtWatermark = makeBlocked("edge.example", offset: 15)
        let newOther = makeBlocked("post-upgrade.example", offset: 17)
        let newSameHost = makeBlocked("repeat.example", offset: 18)
        let upgraded = AppModel.nextNetworkBlockNotifications(
            snapshot: makeSnapshot(events: [allowed],
                                   blockedEvents: [newSameHost, newOther, oldAtWatermark, liveLegacy, oldSameHost, oldBefore],
                                   lastFlow: now.addingTimeInterval(19)),
            state: legacyPoll2.state)
        XCTAssertEqual(upgraded.rows.map(\.id), ["network:" + newOther.id.uuidString, "network:" + newSameHost.id.uuidString])
        XCTAssertTrue(upgraded.state.seenDedicatedLog)
        XCTAssertNil(upgraded.state.legacyWatermark)
        XCTAssertTrue(AppModel.nextNetworkBlockNotifications(
            snapshot: makeSnapshot(events: [allowed],
                                   blockedEvents: [newSameHost, newOther, oldAtWatermark, liveLegacy, oldSameHost, oldBefore],
                                   lastFlow: now.addingTimeInterval(20)),
            state: upgraded.state).rows.isEmpty)
    }
}
