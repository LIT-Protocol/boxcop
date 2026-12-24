#if os(macOS)
import AppKit
import SwiftUI
import Combine
import ServiceManagement
import UserNotifications
import BoxCopCore

/// What this build can do at all. A missing prerequisite shows a layer as Unavailable, not Off.
struct Capabilities {
    var engine: Bool
    var networkExtension: Bool
    var networkPlacementIssue: String?
    var triageRuntime: Bool
    var version: String

    @MainActor static var current: Capabilities {
        let bundled = NetworkFilterControl.bundled
        let inApplications = Bundle.main.bundleURL.deletingLastPathComponent().path == "/Applications"
        return Capabilities(engine: EngineTools.available, networkExtension: bundled,
                            networkPlacementIssue: bundled && !inApplications ? "Move BoxCop to Applications, then open it there to set up outbound control." : nil,
                            triageRuntime: false,
                            version: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "development")
    }
}

/// One thing on Overview that is waiting for the person.
struct NeedsYouItem: Identifiable {
    enum Action { case openCredentialProtection, openNetworkSettings, repairHooks, openHealth, restartEngine, fix(LayerID) }
    let id: String
    let icon: String
    let text: String
    let button: String
    let action: Action
}

/// The whole app state: protection layers, one event list, and the few settings around them.
@MainActor final class AppModel: ObservableObject {
    enum Page: String, CaseIterable, Identifiable {
        case overview, events, protections, health, settings
        var id: String { rawValue }
        var title: String { rawValue.prefix(1).uppercased() + rawValue.dropFirst() }
        var icon: String {
            switch self {
            case .overview: return "shield.lefthalf.filled"
            case .events: return "list.bullet.rectangle"
            case .protections: return "square.stack.3d.up"
            case .health: return "stethoscope"
            case .settings: return "gearshape"
            }
        }
    }
    enum EngineState: Equatable { case stopped, starting, running, restarting, failed(String) }

    // Navigation
    @Published var page: Page = .overview
    @Published var onboardingPresented = false
    @Published var selectedEventID: String?
    @Published var eventFilter = EventFilter()
    @Published var testSheet: LayerID?

    // Layers
    @Published var capabilities: Capabilities
    @Published var paused: Bool
    @Published var wanted: Set<LayerID>
    @Published var engineState = EngineState.stopped
    @Published var packageStatus: PackageProtectionStatus?
    @Published var scriptStatus: ScriptProtectionStatus?
    @Published var securityEvents: [SecurityEvent] = []
    @Published var agents: [HostAgents.Connection] = []
    @Published var agentsLoaded = false
    @Published var busyLayers = Set<LayerID>()
    @Published var layerMessages: [LayerID: String] = [:]
    /// The release the install gate's message is about, so the message shows next to that release's events.
    @Published var releaseChanged: PackageRelease?
    let network = NetworkConnectionsModel()
    let skills: SkillProtection

    // Machine health
    @Published var inventory: SoftwareInventoryReport?
    @Published var inventoryBusy = false
    @Published var inventoryCheckedAt: Date?
    @Published var inventoryError: String?
    @Published var ignoredFindings = Set<SoftwareFindingIdentity>()
    @Published var findingFirstSeen: [String: Date] = [:]
    @Published var selectedFixes = Set<String>() { didSet { if oldValue != selectedFixes { fixPlans = [] } } }
    @Published var fixPlans: [SoftwareFixPlan] = []
    @Published var fixResults: [SoftwareFixResult] = []
    @Published var fixStatus = ""
    @Published var fixBusy = false
    @Published var activeFix: SoftwareConsoleSelection?

    // Smart triage
    @Published var judgment: WorkflowJudgmentStatus?
    @Published var triageMessage = ""
    @Published var explanations: [String: String] = [:]
    /// Size of the downloaded model on disk, or nil when there is none.
    @Published var modelBytes: Int64?
    @Published var modelBusy = false
    @Published var modelMessage = ""

    // Settings
    @Published var notificationsEnabled: Bool
    @Published var notificationMessage = ""
    @Published var loginEnabled = false
    @Published var loginMessage = ""
    @Published var removalMessage = ""

    let preview: Bool
    weak var updater: AppUpdater?
    private let defaults: UserDefaults
    private var window: NSWindow?
    private var client: EngineClient?
    private var epoch: UInt64 = 0
    private var recovery = MonitoringRecovery()
    private var timer: Task<Void, Never>?
    private var ticking = false
    private var tickCount = 0
    private var observers = Set<AnyCancellable>()
    private var knownFixes = Set<String>()
    private var announcedEvents: Set<String>?
    private var announcedScriptBlocks: Set<String>?
    private var announcedNetworkBlocks: NetworkBlockNotificationState?
    private let scriptNotice = InterventionNotice()
    private let settingsHelper = SystemSettingsHelper()
    private lazy var reviewer = WorkflowReviewClient()
    private var packageEnable: Task<Void, Never>?

    init(defaults: UserDefaults = .standard, preview: Bool = false, capabilities: Capabilities? = nil) {
        self.defaults = defaults
        skills = SkillProtection(defaults: defaults)
        self.preview = preview
        self.capabilities = capabilities ?? .current
        paused = defaults.bool(forKey: "boxcop.paused")
        wanted = Set(LayerID.shipped.filter { defaults.bool(forKey: Self.key($0)) })
        notificationsEnabled = defaults.object(forKey: "boxcop.notifications") as? Bool ?? true
        ignoredFindings = IgnoredSoftwareFindings.load(from: defaults)
        findingFirstSeen = (defaults.dictionary(forKey: "boxcop.inventory.firstSeen") as? [String: Double] ?? [:]).mapValues(Date.init(timeIntervalSince1970:))
        skills.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send() }.store(in: &observers)
        skills.onConfirmed = { [weak self] held, installed in
            Task { await self?.notifySkills(held: held, installed: installed) }
        }
        // Republish layer 3 changes so views that read the model redraw.
        network.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send() }.store(in: &observers)
    }

    nonisolated static func key(_ layer: LayerID) -> String { "boxcop.layer." + layer.rawValue }
    var setupComplete: Bool { defaults.bool(forKey: "boxcop.setup.complete") }
    func wants(_ layer: LayerID) -> Bool { wanted.contains(layer) }
    private func setWanted(_ layer: LayerID, _ value: Bool) {
        if value { wanted.insert(layer) } else { wanted.remove(layer) }
        defaults.set(value, forKey: Self.key(layer))
    }
    var triageEnabled: Bool { capabilities.triageRuntime && wants(.smartTriage) }

    // MARK: Status

    var layers: [LayerStatus] {
        let running = engineState == .running
        let threat = network.snapshot?.threatProtection
        let extensionState: LayerRules.ExtensionState
        switch network.extensionState {
        case .installed: extensionState = .installed
        case .awaitingApproval: extensionState = .awaitingApproval
        case .upgradeRequired: extensionState = .upgradeRequired
        case .missing: extensionState = .missing
        default: extensionState = network.setupPhase == .extensionApproval ? .awaitingApproval : .unknown
        }
        let outbound = LayerRules.outboundControl(bundled: capabilities.networkExtension, placementIssue: capabilities.networkPlacementIssue,
                                                   wanted: wants(.outboundControl), extensionState: extensionState, filterEnabled: network.filterEnabled,
                                                   reachable: network.setupReady, threatBlocking: threat?.enabled ?? false, threatError: threat?.error, hosts: threat?.domainCount,
                                                   journalAvailable: network.snapshot?.journalError == nil)
        let all = [
            LayerRules.installGate(engineAvailable: capabilities.engine, engineRunning: running, wanted: wants(.installGate),
                                   configured: packageStatus?.configured, routed: packageStatus?.routed ?? false, listening: packageStatus?.active ?? false,
                                   stale: packageStatus?.stale ?? false, feedDate: packageStatus?.generatedAt,
                                   busy: packageStatus?.busy == true, summary: packageStatus?.summary),
            LayerRules.containment(engineAvailable: capabilities.engine, engineRunning: running, wanted: wants(.containment),
                                   routed: scriptStatus?.routed ?? false, listening: scriptStatus?.active ?? false),
            network.setupStatus(outbound),
            LayerRules.skillProtection(engineAvailable: capabilities.engine, wanted: wants(.skillProtection),
                                       checked: skills.report != nil && !skills.failed, incomplete: skills.incomplete,
                                       checking: skills.busy, paused: paused),
            LayerRules.machineHealth(engineAvailable: capabilities.engine, wanted: wants(.machineHealth), hasReport: inventory != nil, findings: activeFindings.count)
        ]
        guard paused else { return all }
        // Pausing unroutes installs and scripts and stops threat blocking.
        return all.map { layer in
            [.installGate, .containment, .outboundControl].contains(layer.id) && layer.state != .unavailable
                ? LayerStatus(layer.id, .off, "Paused. Resume protection to turn this back on.") : layer
        }
    }
    /// Whether a Fix button would do anything. A model download only needs time.
    func fixable(_ layer: LayerStatus) -> Bool {
        layer.state == .needsSetup && (layer.id != .smartTriage || judgment?.setup?.state == "error")
    }
    func layer(_ id: LayerID) -> LayerStatus {
        layers.first { $0.id == id } ?? LayerStatus(id, .unavailable, "This layer is not enabled in this build.")
    }
    var summary: ProtectionSummary { ProtectionSummary(layers: layers, paused: paused) }

    // MARK: Events

    var findingItems: [FindingItem] {
        let checked = inventoryCheckedAt ?? Date()
        return activeFindings.map { item in
            let advisory = item.advisories.min { $0.assessment.rawValue < $1.assessment.rawValue }
            let checked = advisory.flatMap { findingFirstSeen[item.historyKey(for: $0)] }
                ?? findingFirstSeen[item.legacyTimeKey] ?? checked
            return FindingItem(id: item.id, name: item.name, version: item.version, path: item.path, advisories: item.advisories.map(\.id),
                               guidance: advisory?.remediation ?? "", fixedVersions: advisory?.fixedVersions ?? "", checkedAt: checked,
                               assessment: advisory?.assessment ?? .needsCheck)
        }
    }
    var events: [FeedEvent] {
        EventFeed.merge(security: securityEvents, network: network.blockedEvents,
                        findings: wants(.machineHealth) ? findingItems : [], skillEvents: skills.events,
                        explanations: triageEnabled ? explanations : [:])
    }
    var credentialAttentionNeeded: Bool {
        (network.credentials?.enabled ?? network.credentialProtectionWanted) && network.credentials?.state != "active"
    }
    var attentionNeeded: Bool { credentialAttentionNeeded || layers.contains { $0.state == .needsSetup } }

    var needsYou: [NeedsYouItem] {
        var items: [NeedsYouItem] = []
        if credentialAttentionNeeded {
            items.append(.init(id: "credentials", icon: "key", text: network.credentials?.detail ?? "Credential protection is not answering. Check system protection setup.", button: "Review", action: .openCredentialProtection))
        }
        if case let .failed(reason) = engineState {
            items.append(.init(id: "engine", icon: "exclamationmark.triangle.fill", text: "BoxCop's engine stopped. \(reason)", button: "Restart", action: .restartEngine))
        }
        for layer in layers where layer.state == .needsSetup {
            switch layer.id {
            case .outboundControl where network.needsExtensionApproval:
                items.append(.init(id: "network", icon: "network", text: "macOS is waiting for you to approve the network extension.", button: "Open Settings", action: .openNetworkSettings))
            case .agentChecks where agentsLoaded:
                items.append(.init(id: "hooks", icon: "terminal", text: layer.detail.replacingOccurrences(of: " Choose Fix.", with: "").replacingOccurrences(of: " Choose Fix to connect.", with: ""), button: "Repair", action: .repairHooks))
            case .skillProtection:
                items.append(.init(id: "skill-coverage", icon: layer.id.icon, text: layer.detail, button: "Open Health", action: .openHealth))
            case .outboundControl where network.busy:
                continue
            case .outboundControl, .installGate, .containment:
                guard !busyLayers.contains(layer.id), engineState != .starting else { continue }
                items.append(.init(id: layer.id.rawValue, icon: "wrench.and.screwdriver", text: "\(layer.id.name): \(layer.detail)", button: "Fix", action: .fix(layer.id)))
            default: break
            }
        }
        if !skills.findings.isEmpty {
            let count = skills.findings.count
            items.append(.init(id: "skills", icon: LayerID.skillProtection.icon, text: "\(count) installed skill\(count == 1 ? "" : "s") to review.", button: "Open Health", action: .openHealth))
        }
        let findings = activeFindings.count
        if wants(.machineHealth), findings > 0 {
            items.append(.init(id: "findings", icon: "stethoscope", text: "\(findings) software finding\(findings == 1 ? "" : "s") to review.", button: "Open Health", action: .openHealth))
        }
        return items
    }
    func perform(_ action: NeedsYouItem.Action) {
        switch action {
        case .openCredentialProtection: page = .protections
        case .openNetworkSettings: network.provisioning.openApprovalSettings()
        case .repairHooks: changeHooks(.install)
        case .openHealth: page = .health
        case .restartEngine: restartEngine()
        case let .fix(layer): fixLayer(layer)
        }
    }
    func showEvent(_ id: String) {
        eventFilter = EventFilter()
        selectedEventID = id
        page = .events
        showWindow()
    }

    // MARK: Lifecycle

    func activate() {
        guard !preview else { return }
        onboardingPresented = !setupComplete
        refreshLogin()
        inventory = SoftwareInventory.cached()
        // Also clean up users who installed hooks from the CLI before completing onboarding.
        if capabilities.engine, !defaults.bool(forKey: "boxcop.legacyHooksRemoved") {
            Task {
                if await HostAgents.refresh(.remove) != nil {
                    defaults.set(true, forKey: "boxcop.legacyHooksRemoved")
                }
            }
        }
        if setupComplete {
            startEngine()
            if wants(.skillProtection), !paused, capabilities.engine { skills.start() }
            else if capabilities.engine { skills.loadHeld() }
        }
        Task { await network.upgradeInstalledExtension() }
        timer = Task { [weak self] in
            while !Task.isCancelled {
                await self?.tick()
                do { try await Task.sleep(for: .seconds(3)) } catch { return }
            }
        }
        if onboardingPresented { showWindow() }
    }

    /// One timer drives every poll: engine status and events every 3 s, the network extension every 6 s,
    /// software and skill checks every 300 s, and the signed skill list every 900 s.
    private func tick() async {
        guard !ticking else { return }
        ticking = true; defer { ticking = false; tickCount += 1 }
        if engineState == .running { await refreshEngine() }
        if tickCount % 2 == 0 {
            await network.refresh()
            announceNetworkBlocks()
            updateSettingsHelper()
        }
        // A periodic reconciliation covers missed changes, new roots and sleep.
        if tickCount > 0, tickCount % 100 == 0 { skills.check() }
        if tickCount > 0, tickCount % 300 == 0 { skills.updateFeed() }
        if tickCount % 100 == 0, setupComplete, wants(.machineHealth) { await refreshInventory() }
    }

    func stopAndWait() async {
        timer?.cancel()
        skills.stop()
        settingsHelper.stop()
        epoch &+= 1
        let engine = client
        client = nil
        if capabilities.triageRuntime { await reviewer.stopAndWait() }
        await engine?.stop()
    }

    // MARK: Engine

    private func startEngine() {
        guard !preview, capabilities.engine, client == nil else { return }
        epoch &+= 1
        let expected = epoch
        let engine = EngineClient(requestTimeout: 5, onFailure: { [weak self] failure in
            Task { @MainActor [weak self] in
                guard let self, self.epoch == expected else { return }
                self.engineFailed(failure)
            }
        })
        client = engine
        engineState = .starting
        Task { [weak self] in
            do {
                guard let configuration = EngineTools.configuration() else { throw EngineFailure.invalidConfiguration }
                try FileManager.default.createDirectory(at: configuration.dataDirectory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                try await engine.start(configuration: configuration)
                guard let self, self.epoch == expected else { await engine.stop(); return }
                self.engineState = .running
                self.recovery.started(at: ProcessInfo.processInfo.systemUptime)
                await self.refreshEngine()
                await self.reconcile()
            } catch {
                guard let self, self.epoch == expected else { return }
                self.engineFailed((error as? EngineFailure) ?? .launchFailed)
            }
        }
    }
    private func engineFailed(_ failure: EngineFailure) {
        let engine = client
        client = nil
        epoch &+= 1
        let expected = epoch
        packageStatus = nil
        scriptStatus = nil
        NSLog("BoxCop engine failure: %@", failure.rawValue)
        guard let delay = recovery.nextDelay(for: failure, at: ProcessInfo.processInfo.systemUptime) else {
            engineState = .failed(failure.description)
            Task { await engine?.stop() }
            return
        }
        engineState = .restarting
        Task { [weak self] in
            await engine?.stop()
            try? await Task.sleep(for: .seconds(delay))
            guard let self, self.epoch == expected else { return }
            self.startEngine()
        }
    }

    func restartEngine() {
        recovery = MonitoringRecovery()
        let engine = client
        client = nil
        epoch &+= 1
        engineState = .stopped
        Task {
            await engine?.stop()
            startEngine()
        }
    }
    private func request(_ command: EngineCommand) async -> EngineResult? {
        guard let client, engineState == .running else { return nil }
        return try? await client.request(command)
    }
    private func refreshEngine() async {
        if case let .packageProtection(status)? = await request(.packageProtection(.status)) { packageStatus = status }
        if case let .scriptProtection(status)? = await request(.scriptProtection(.status)) {
            scriptStatus = status
            announceScriptBlocks(status.blocked)
        }
        if case let .securityEvents(events)? = await request(.securityEvents(200)) {
            securityEvents = events
            announceSecurityEvents(events)
        }
    }
    /// Turns routing back on for layers the person chose, after an engine start or a resume.
    private func reconcile() async {
        guard !paused, engineState == .running else { return }
        if wants(.installGate), let status = packageStatus, status.configured, !status.routed { enablePackages() }
        if wants(.containment), scriptStatus?.routed == false {
            if case let .scriptProtection(status)? = await request(.scriptProtection(.enable)) { scriptStatus = status }
        }
    }
    /// The engine drops an enable that arrives during its startup check, so wait until it is not busy.
    private func enablePackages() {
        guard packageEnable == nil else { return }
        busyLayers.insert(.installGate)
        packageEnable = Task { [weak self] in
            defer { self?.packageEnable = nil; self?.busyLayers.remove(.installGate) }
            for _ in 0..<60 {
                guard let self, self.wants(.installGate), !self.paused,
                      case let .packageProtection(status)? = await self.request(.packageProtection(.status)) else { return }
                if !status.busy {
                    if case let .packageProtection(enabled)? = await self.request(.packageProtection(.enable)) { self.packageStatus = enabled }
                    return
                }
                try? await Task.sleep(for: .milliseconds(250))
            }
        }
    }

    // MARK: Layer switches

    func setLayer(_ id: LayerID, on: Bool) {
        guard !preview, LayerID.shipped.contains(id) else { return }
        setWanted(id, on)
        layerMessages[id] = nil
        if on { requestNotificationsOnce() }
        switch id {
        case .installGate:
            if on {
                if engineState == .running { enablePackages() } else { startEngine() }
            } else {
                packageEnable?.cancel()
                Task { if case let .packageProtection(status)? = await request(.packageProtection(.disable)) { packageStatus = status } }
            }
        case .containment:
            if engineState != .running, on { startEngine(); return }
            Task { if case let .scriptProtection(status)? = await request(.scriptProtection(on ? .enable : .disable)) { scriptStatus = status } }
        case .outboundControl:
            if on { network.enable() } else { network.disable() }
        case .agentChecks:
            changeHooks(on ? .install : .remove)
        case .skillProtection:
            if on, !paused, capabilities.engine { skills.start() } else { skills.stop(); skills.loadHeld() }
        case .machineHealth:
            if on { Task { await refreshInventory() } }
        case .smartTriage:
            modelMessage = ""
            if !on { stopTriage(); refreshModel() }
        }
    }
    func fixLayer(_ id: LayerID) {
        guard LayerID.shipped.contains(id), !preview else { return }
        switch id {
        case .installGate:
            setWanted(.installGate, true)
            if engineState == .running { enablePackages() } else { restartEngine() }
        case .containment:
            if engineState == .running { Task { await reconcile() } } else { restartEngine() }
        case .outboundControl:
            setWanted(.outboundControl, true)
            if network.needsExtensionApproval { network.provisioning.openApprovalSettings() }
            else if network.setupReady { network.setThreatBlocking(true) }
            else { network.enable() }
        case .agentChecks: setWanted(.agentChecks, true); changeHooks(.install)
        case .skillProtection: skills.check()
        case .machineHealth: Task { await refreshInventory() }
        case .smartTriage: stopTriage()
        }
    }

    func pause() {
        guard !paused else { return }
        paused = true; defaults.set(true, forKey: "boxcop.paused")
        skills.stop()
        packageEnable?.cancel()
        if capabilities.triageRuntime { stopTriage() }
        Task {
            if case let .packageProtection(status)? = await request(.packageProtection(.disable)) { packageStatus = status }
            if case let .scriptProtection(status)? = await request(.scriptProtection(.disable)) { scriptStatus = status }
            if network.credentials?.enabled == true {
                if await NetworkServiceClient.send("credential-protection-off") != nil {
                    defaults.set(true, forKey: "boxcop.paused.credentials")
                }
                await network.refresh()
            }
            if network.snapshot?.threatProtection?.enabled == true {
                defaults.set(true, forKey: "boxcop.paused.threatBlocking")
                _ = await NetworkServiceClient.send("network-threat-blocking-off")
                await network.refresh()
            }
        }
    }
    func resume() {
        guard paused else { return }
        paused = false; defaults.set(false, forKey: "boxcop.paused")
        if wants(.skillProtection), capabilities.engine, !preview { skills.start() }
        Task {
            if engineState == .running { await reconcile() } else { startEngine() }
            if defaults.bool(forKey: "boxcop.paused.credentials") {
                if await NetworkServiceClient.send("credential-protection-on") != nil {
                    defaults.set(false, forKey: "boxcop.paused.credentials")
                }
                await network.refresh()
            }
            if defaults.bool(forKey: "boxcop.paused.threatBlocking") {
                defaults.set(false, forKey: "boxcop.paused.threatBlocking")
                _ = await NetworkServiceClient.send("network-threat-blocking-on")
                await network.refresh()
            }
        }
    }

    func approveCommand(_ id: String) async -> String {
        guard case let .commandApproved(approved)? = await request(.approveCommand(id)) else {
            return "Could not reach the engine to approve this retry."
        }
        if case let .securityEvents(events)? = await request(.securityEvents(200)) { securityEvents = events }
        return approved ? "Approved. Retry in the agent within five minutes." : "This event is no longer available for approval."
    }

    // MARK: Install gate

    /// Lets package managers install one exact release that is reported as malware but not confirmed.
    func allowRelease(_ release: PackageRelease) {
        changeRelease(.allow, release, done: "\(release.display) is allowed. Run the install again.")
    }
    func revokeRelease(_ exception: PackageException) {
        changeRelease(.revoke, exception.release, done: "\(exception.release.display) is blocked again.")
    }
    private func changeRelease(_ action: PackageProtectionAction, _ release: PackageRelease, done: String) {
        guard !preview else { return }
        Task {
            guard case let .packageProtection(status)? = await request(.packageProtection(action, release: release)) else {
                releaseChanged = release
                layerMessages[.installGate] = "The change could not be saved because the engine is not running."
                return
            }
            packageStatus = status
            releaseChanged = release
            layerMessages[.installGate] = status.exceptionError ?? done
            // The event's Allow button follows the engine's `allowable`, so read the events again now.
            if case let .securityEvents(events)? = await request(.securityEvents(200)) { securityEvents = events }
        }
    }

    func setNpmMinReleaseAge(hours: Int) {
        guard !preview else { return }
        Task {
            guard case let .packageProtection(status)? = await request(.packageProtection(.setReleaseAge, npmMinReleaseAgeHours: hours)) else {
                layerMessages[.installGate] = "The change could not be saved because the engine is not running."
                return
            }
            packageStatus = status
            if let err = status.exceptionError {
                layerMessages[.installGate] = err
            } else {
                layerMessages[.installGate] = hours == 0
                    ? "Minimum release age for npm turned off."
                    : "npm releases newer than \(hours) hours will be blocked."
            }
        }
    }

    // MARK: Containment

    func allowScriptDestination(package: String, host: String) {
        Task {
            if case let .scriptProtection(status)? = await request(.scriptProtection(.allow, package: package, host: host)) {
                scriptStatus = status
                layerMessages[.containment] = "\(package) may now reach \(host). Run the install again."
            } else { layerMessages[.containment] = "The exception could not be saved because the engine is not running." }
        }
    }
    func revokeScriptDestination(_ exception: ScriptDestinationException) {
        Task {
            if case let .scriptProtection(status)? = await request(.scriptProtection(.revoke, package: exception.package, host: exception.host)) { scriptStatus = status }
        }
    }
    private func announceScriptBlocks(_ blocked: [BlockedScriptConnection]) {
        // The first read after launch is history, not news.
        guard let seen = announcedScriptBlocks else { announcedScriptBlocks = Set(blocked.map(\.id)); return }
        guard let item = blocked.first(where: { !seen.contains($0.id) }) else { return }
        announcedScriptBlocks = seen.union(blocked.map(\.id))
        let allow: (() -> Void)? = item.package.map { package in
            { [weak self] in self?.scriptNotice.dismiss(); self?.allowScriptDestination(package: package, host: item.host) }
        }
        scriptNotice.show(title: "Install script blocked from the network",
                          message: item.message + (allow == nil ? "" : " Allowing applies to this package and host only. Run the install again afterwards."),
                          actionTitle: "Allow for this package", allow: allow,
                          details: { [weak self] in self?.page = .events; self?.eventFilter = EventFilter(kind: .blocked, layer: .containment); self?.showWindow() })
    }

    // MARK: Agent hooks

    func changeHooks(_ mode: HostAgents.Mode) {
        guard !preview, !busyLayers.contains(.agentChecks) else { return }
        busyLayers.insert(.agentChecks)
        Task {
            let snapshot = await HostAgents.refresh(mode)
            busyLayers.remove(.agentChecks)
            if let snapshot { agents = snapshot.connections; agentsLoaded = true; layerMessages[.agentChecks] = nil }
            else { layerMessages[.agentChecks] = "The hooks could not be changed because the engine did not answer." }
        }
    }
    // MARK: Machine health

    var activeFindings: [SoftwareObservation] {
        (inventory?.findings ?? []).compactMap { observation in
            var active = observation
            active.advisories = observation.advisories.filter { $0.needsReview && !observation.isIgnored($0, by: ignoredFindings) }
            return active.advisories.isEmpty ? nil : active
        }
    }
    var activeFixItems: [SoftwareFixItem] {
        let activeIDs = Set(activeFindings.map(\.id))
        let knownIDs = (inventory?.records ?? []).filter { $0.advisories.contains { $0.needsReview || $0.fixReported } }.map(\.id)
        let inactiveIDs = Set(knownIDs).subtracting(activeIDs)
        // Keep unmatched actions. Only ignored and informational findings can hide a linked action.
        return (inventory?.remediationItems ?? []).filter { $0.observationIds.isEmpty || !$0.observationIds.allSatisfy(inactiveIDs.contains) }
    }
    func agentInstructions(for items: [SoftwareFixItem]) -> String? {
        guard let report = inventory else { return nil }
        // A single repair can cover multiple versions. Keep each active advisory
        // with its own version and path, excluding ignored copies from the handoff.
        let ids = Set(items.flatMap(\.observationIds))
        let installations = activeFindings.filter { ids.contains($0.id) }.map { item in
            SoftwareAgentInstructions.Installation(name: item.name, versions: item.version, path: item.path,
                advisories: item.advisories.map {
                    SoftwareAgentInstructions.Advisory(id: $0.id, state: $0.state, affectedRange: $0.affectedRange,
                        fixedVersions: $0.fixedVersions, source: $0.source, prerequisites: $0.prerequisites,
                        remediation: $0.remediation, reportedFixDate: $0.reportedFixDate, buildDate: $0.buildDate)
                })
        }
        return SoftwareAgentInstructions.make(installations: installations, scannedAt: report.generatedAt,
                                              incomplete: report.incomplete, coverage: report.coverage)
    }
    func ignoreFinding(_ finding: SoftwareFindingIdentity) {
        guard !inventoryBusy, !fixBusy, activeFindings.contains(where: { observation in
            observation.advisories.contains { observation.identity(for: $0) == finding }
        }) else { return }
        // A revised review replaces the prior choice for the same installation.
        // Otherwise two identical Restore buttons could appear, one with no effect.
        if finding.reviewRevision != nil {
            ignoredFindings = ignoredFindings.filter {
                $0.reviewRevision == nil || $0.advisoryID != finding.advisoryID ||
                $0.name != finding.name || $0.path != finding.path || $0.kind != finding.kind
            }
        }
        ignoredFindings.insert(finding)
        saveIgnoredFindings()
    }
    func restoreFinding(_ identity: SoftwareFindingIdentity) {
        guard !inventoryBusy, !fixBusy else { return }
        ignoredFindings.remove(identity)
        saveIgnoredFindings()
    }
    private func saveIgnoredFindings() {
        IgnoredSoftwareFindings.save(ignoredFindings, to: defaults)
        selectedFixes.formIntersection(Set(activeFixItems.filter(\.automatic).map(\.id)))
        fixPlans = []
    }
    func refreshInventory() async {
        guard !preview, capabilities.engine, !inventoryBusy, !fixBusy else { return }
        inventoryBusy = true
        defer { inventoryBusy = false }
        guard let report = await SoftwareInventory.refresh() else {
            inventoryError = "The software check did not finish. Results below are from the previous check."
            return
        }
        inventoryError = nil
        inventory = report
        if fixPlans.isEmpty { fixStatus = "" }
        fixResults = report.remediationResults ?? fixResults
        let available = Set(activeFixItems.filter(\.automatic).map(\.id))
        selectedFixes.formIntersection(available)
        selectedFixes.formUnion(available.subtracting(knownFixes))
        knownFixes = available
        recordFindingTimes(in: report, at: Date())
        await notifyFindings(report)
    }
    func recordFindingTimes(in report: SoftwareInventoryReport, at checked: Date) {
        inventoryCheckedAt = checked
        // Use the same advisory identity as notifications. A routine app update
        // should not move an unchanged installation review to the top of Events.
        var times = [String: Date]()
        for item in report.findings {
            for advisory in item.advisories where advisory.needsReview {
                let key = item.historyKey(for: advisory)
                times[key] = findingFirstSeen[key] ?? findingFirstSeen[item.legacyTimeKey] ?? checked
            }
        }
        findingFirstSeen = times
        defaults.set(findingFirstSeen.mapValues(\.timeIntervalSince1970), forKey: "boxcop.inventory.firstSeen")
    }
    func cancelFixPlan() { fixPlans = []; fixStatus = "" }
    func prepareFixes() async {
        guard !fixBusy, !inventoryBusy, !selectedFixes.isEmpty else { return }
        fixBusy = true
        fixPlans = []
        let selected = selectedFixes.sorted()
        var plans: [SoftwareFixPlan] = []
        // One request per selection keeps progress visible and bounds each request.
        for (index, id) in selected.enumerated() {
            fixStatus = "Preparing update \(index + 1) of \(selected.count)."
            if let response = await SoftwareRemediation.request("prepare", payload: ["ids": [id]]), response.error == nil {
                plans.append(contentsOf: response.plans)
                fixResults = response.results
            }
        }
        let status = plans.count == selected.count ? "Review the plan, then apply it."
            : "Some selections could not be prepared or changed since the check. Check again and retry those."
        fixBusy = false
        // Refresh classifications without clearing the reviewed plan.
        await refreshInventory()
        fixPlans = plans; fixStatus = status
    }
    func applyFixes() async {
        guard !fixBusy, !inventoryBusy else { return }
        let plans = fixPlans.filter(\.ready)
        guard !plans.isEmpty else { return }
        fixBusy = true
        fixPlans = []
        for (index, plan) in plans.enumerated() {
            activeFix = SoftwareConsoleSelection(id: plan.id, name: plan.name)
            fixResults.removeAll { $0.id == plan.id }
            fixResults.insert(SoftwareFixResult(id: plan.id, status: "in_progress", detail: "Applying the approved plan. Open the live console for progress.", name: plan.name), at: 0)
            fixStatus = "Applying \(plan.name) (\(index + 1) of \(plans.count)). Source builds can take a while."
            let response = await SoftwareRemediation.request("apply", payload: ["id": plan.id, "fingerprint": plan.fingerprint])
            let result = response?.results.first ?? SoftwareFixResult(id: plan.id, status: "unverified",
                detail: response?.error ?? "No response from the update. Check again before retrying; changes may have been made.")
            fixResults.removeAll { $0.id == result.id }
            fixResults.insert(result, at: 0)
        }
        fixBusy = false
        await refreshInventory()
        activeFix = nil
        fixStatus = fixResults.contains { result in result.status == "restart_needed" && plans.contains { $0.id == result.id } }
            ? "Updates finished. Restart the apps or services you updated to use the new versions."
            : "Updates finished. Anything still open is listed above."
    }

    // MARK: Smart triage

    /// Stops the one process that runs the model and forgets what it said.
    private func stopTriage() {
        reviewer.stop(); judgment = nil; triageMessage = ""; explanations = [:]
    }
    func refreshModel() {
        guard !preview else { return }
        Task {
            let bytes = await Task.detached(priority: .utility) { EngineTools.downloadedModelBytes() }.value
            if modelBytes != bytes { modelBytes = bytes }
        }
    }
    /// Offered only while smart triage is off. The engine refuses while a runtime still holds the model.
    func removeModel() {
        guard !preview, !triageEnabled, !modelBusy, capabilities.engine else { return }
        modelBusy = true; modelMessage = "Removing the model."
        Task {
            let removal = await reviewer.removeModel()
            modelBusy = false
            switch removal {
            case let removal? where removal.removed:
                modelMessage = "Removed the downloaded model and freed \(ByteCountFormatter.string(fromByteCount: removal.freedBytes, countStyle: .file))."
                modelBytes = nil
            case .some: modelMessage = "The model is still in use by another copy of BoxCop, so nothing was removed. Quit the other copy and try again."
            case nil: modelMessage = "The model could not be removed because the engine did not answer. Try again."
            }
            refreshModel()
        }
    }

    // MARK: Notifications

    private func requestNotificationsOnce() {
        guard notificationsEnabled, !defaults.bool(forKey: "boxcop.notifications.asked") else { return }
        defaults.set(true, forKey: "boxcop.notifications.asked")
        setNotifications(true)
    }
    func setNotifications(_ enabled: Bool) {
        notificationsEnabled = enabled
        defaults.set(enabled, forKey: "boxcop.notifications")
        notificationMessage = ""
        guard enabled, !preview else { return }
        Task {
            let center = UNUserNotificationCenter.current()
            center.setNotificationCategories([UNNotificationCategory(identifier: "boxcop.event",
                actions: [UNNotificationAction(identifier: "boxcop.view", title: "View details", options: [.foreground])], intentIdentifiers: [])])
            let granted = (try? await center.requestAuthorization(options: [.alert, .sound])) ?? false
            if !granted { notificationMessage = "macOS is not allowing BoxCop notifications. Turn them on in System Settings, under Notifications." }
        }
    }
    /// One notification per block: what, why in a few words, and a way to the event.
    private func notify(_ event: FeedEvent) {
        guard notificationsEnabled, !preview else { return }
        Task {
            let center = UNUserNotificationCenter.current()
            let settings = await center.notificationSettings()
            guard settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional else { return }
            let content = UNMutableNotificationContent()
            content.title = event.title
            let why = event.reason.split(separator: ".").first.map(String.init) ?? event.reason
            content.body = [event.subject, why].filter { !$0.isEmpty }.joined(separator: "\n")
            content.sound = .default
            content.categoryIdentifier = "boxcop.event"
            content.threadIdentifier = "boxcop-" + event.layer.rawValue
            content.userInfo = ["event": event.id]
            try? await center.add(UNNotificationRequest(identifier: "boxcop-event-" + event.id, content: content, trigger: nil))
        }
    }
    private func announceSecurityEvents(_ events: [SecurityEvent]) {
        guard let seen = announcedEvents else { announcedEvents = Set(events.map(\.id)); return }
        for event in events.reversed() where !seen.contains(event.id) && event.outcome == .blocked {
            notify(FeedEvent(event))
        }
        announcedEvents = seen.union(events.map(\.id))
    }
    struct NetworkBlockNotificationState: Equatable, Sendable {
        var seen: Set<String>
        var seenDedicatedLog: Bool
        var legacyWatermark: Date?
    }
    nonisolated static func nextNetworkBlockNotifications(
        snapshot: NetworkActivitySnapshot,
        state: NetworkBlockNotificationState?
    ) -> (rows: [FeedEvent], state: NetworkBlockNotificationState) {
        let blocked = snapshot.allBlockedEvents
        let hasDedicatedLog = snapshot.blockedEvents != nil
        let snapshotWatermark = ([snapshot.lastFlow] + snapshot.events.map { Optional($0.timestamp) }).compactMap { $0 }.max() ?? snapshot.startedAt
        let allIDs = Set(blocked.map(\.id.uuidString))
        guard var next = state else {
            return ([], NetworkBlockNotificationState(seen: allIDs, seenDedicatedLog: hasDedicatedLog, legacyWatermark: hasDedicatedLog ? nil : snapshotWatermark))
        }
        let cutoff: Date?
        if hasDedicatedLog && !next.seenDedicatedLog {
            // Upgrading from a legacy extension exposes older backfilled blocks; notify only blocks newer than the last legacy poll.
            cutoff = next.legacyWatermark
            next.seenDedicatedLog = true
            next.legacyWatermark = nil
        } else {
            cutoff = nil
            if !hasDedicatedLog {
                next.legacyWatermark = next.legacyWatermark.map { max($0, snapshotWatermark) } ?? snapshotWatermark
            }
        }
        // Retries to one host arrive in bursts; one notification per host per poll is enough.
        var hosts = Set<String>()
        var rows: [FeedEvent] = []
        for event in blocked.reversed() where !next.seen.contains(event.id.uuidString) {
            if let cutoff, event.timestamp <= cutoff { continue }
            if let row = FeedEvent(network: event), hosts.insert(event.threat?.hostname ?? "").inserted { rows.append(row) }
        }
        next.seen.formUnion(allIDs)
        return (rows, next)
    }
    private func announceNetworkBlocks() {
        guard let snapshot = network.snapshot else { return }
        let update = Self.nextNetworkBlockNotifications(snapshot: snapshot, state: announcedNetworkBlocks)
        announcedNetworkBlocks = update.state
        for row in update.rows { notify(row) }
    }
    func recordFindingNotifications(incomplete: Bool) -> Bool {
        var previous = Set(defaults.stringArray(forKey: "boxcop.inventory.notified") ?? [])
        var current = Set<String>()
        for item in activeFindings {
            for advisory in item.advisories {
                let key = item.historyKey(for: advisory)
                current.insert(key)
                // Consume the old version key once, including on a partial scan.
                // Retaining it could suppress a later revision of this review.
                if advisory.reviewScope == "installation",
                   previous.remove(item.historyKey(for: advisory, versionOnly: true)) != nil {
                    previous.insert(key)
                }
            }
        }
        defaults.set(Array(incomplete ? previous.union(current) : current), forKey: "boxcop.inventory.notified")
        return !current.isSubset(of: previous)
    }
    private func notifySkills(held: Int, installed: Int) async {
        guard !preview, skills.enabled, notificationsEnabled else { return }
        let center = UNUserNotificationCenter.current()
        let settings = await center.notificationSettings()
        guard settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional else { return }
        let content = UNMutableNotificationContent()
        content.title = installed > 0 ? "Malicious skill still installed" : "\(held) malicious skill\(held == 1 ? "" : "s") quarantined"
        content.body = installed > 0 ? "BoxCop could not move every confirmed match. Review skills in Health before using your agent."
                                     : "Open Health for details. Restart affected agents to clear loaded instructions."
        content.userInfo = ["page": Page.health.rawValue]
        try? await center.add(UNNotificationRequest(identifier: "boxcop-skill-protection", content: content, trigger: nil))
    }

    private func notifyFindings(_ report: SoftwareInventoryReport) async {
        guard recordFindingNotifications(incomplete: report.incomplete), notificationsEnabled else { return }
        let center = UNUserNotificationCenter.current()
        let settings = await center.notificationSettings()
        guard settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional else { return }
        let content = UNMutableNotificationContent()
        let count = activeFindings.count
        content.title = "\(count) software finding\(count == 1 ? "" : "s") to review"
        content.body = "Open Health to review security advisories for installed software. A finding alone does not indicate an attack."
        content.userInfo = ["page": Page.health.rawValue]
        try? await center.add(UNNotificationRequest(identifier: "boxcop-software-review", content: content, trigger: nil))
    }
    func openNotification(userInfo: [AnyHashable: Any], identifier: String) {
        if let event = userInfo["event"] as? String { showEvent(event) }
        else if let page = (userInfo["page"] as? String).flatMap(Page.init(rawValue:)) { self.page = page; showWindow() }
        else { showWindow() }
    }
    private func updateSettingsHelper() {
        if network.setupPhase == .extensionApproval && network.extensionState != .installed {
            settingsHelper.show("Turn on BoxCop under Network Extensions")
        } else { settingsHelper.stop() }
    }

    // MARK: Settings

    func setLoginEnabled(_ enabled: Bool) {
        Task {
            do {
                if enabled { try await Task.detached(priority: .utility) { try SMAppService.mainApp.register() }.value }
                else { try await SMAppService.mainApp.unregister() }
                refreshLogin()
            } catch { refreshLogin(); loginMessage = "The login item could not be changed. Check System Settings, under General, Login Items." }
        }
    }
    private func refreshLogin() {
        let status = SMAppService.mainApp.status
        loginEnabled = status == .enabled
        switch status {
        case .requiresApproval: loginMessage = "Approve BoxCop in System Settings, under General, Login Items."
        case .notFound: loginMessage = "Start at login needs BoxCop installed in Applications."
        default: loginMessage = ""
        }
    }
    /// Takes BoxCop out of npm, pip, the agents and the network. Data and history stay.
    func removeIntegrations() {
        removalMessage = "Removing."
        skills.stop()
        for layer in [LayerID.installGate, .containment, .outboundControl, .agentChecks, .skillProtection] { setWanted(layer, false) }
        packageEnable?.cancel()
        Task {
            var problems: [String] = []
            if engineState == .running {
                if case let .packageProtection(status)? = await request(.packageProtection(.disable)) { packageStatus = status } else { problems.append("package routing") }
                if case let .scriptProtection(status)? = await request(.scriptProtection(.disable)) { scriptStatus = status } else { problems.append("script routing") }
            } else if packageStatus?.routed == true || scriptStatus?.routed == true || capabilities.engine { problems.append("package and script routing (the engine is not running)") }
            if let snapshot = await HostAgents.refresh(.remove) { agents = snapshot.connections; agentsLoaded = true } else if capabilities.engine { problems.append("agent hooks") }
            if capabilities.networkExtension, !(await network.removeProtection()) {
                problems.append("system protection: " + (network.provisioningStatus.isEmpty ? "finish macOS approval or wait for the current operation, then retry" : network.provisioningStatus))
            }
            removalMessage = Self.removalResult(problems: problems)
        }
    }
    static func removalResult(problems: [String]) -> String {
        problems.isEmpty
            ? "Hooks, package routing, script routing, network and credential protection were removed. You can now delete BoxCop."
            : "Removal is incomplete: " + problems.joined(separator: "; ") + ". Keep BoxCop installed, resolve the issue and retry."
    }
    func finishOnboarding(_ chosen: Set<LayerID>) {
        defaults.set(true, forKey: "boxcop.setup.complete")
        onboardingPresented = false
        page = .overview
        guard !preview else { return }
        for layer in LayerID.shipped where chosen.contains(layer) { setLayer(layer, on: true) }
        if chosen.contains(.installGate) || chosen.contains(.containment) || chosen.isEmpty { startEngine() }
        setLoginEnabled(true)
    }

    // MARK: Window

    func showWindow(page: Page? = nil) {
        if let page { self.page = page }
        if window == nil {
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 880, height: 600),
                                  styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
            window.title = "BoxCop"
            window.titleVisibility = .hidden
            window.titlebarAppearsTransparent = true
            window.minSize = NSSize(width: 760, height: 520)
            window.contentView = NSHostingView(rootView: MainView(model: self))
            window.isReleasedWhenClosed = false
            window.center()
            self.window = window
            // The menu bar icon can be hidden, so while the window is open BoxCop is also in the Dock and app switcher.
            NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification, object: window, queue: .main) { _ in
                MainActor.assumeIsolated { _ = NSApp.setActivationPolicy(.accessory) }
            }
        }
        _ = NSApp.setActivationPolicy(.regular)
        NSApp.activate()
        window?.makeKeyAndOrderFront(nil)
    }
}
#endif
