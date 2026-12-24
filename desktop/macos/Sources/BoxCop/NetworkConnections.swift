#if os(macOS)
import AppKit
import BoxCopCore
import NetworkExtension
import notify
import UniformTypeIdentifiers

/// Layer 3 state and actions: the system extension, the content filter, threat blocking and history.
@MainActor final class NetworkConnectionsModel: ObservableObject {
    @Published private(set) var credentialProtectionWanted = UserDefaults.standard.bool(forKey: "boxcop.credentials.wanted")
    @Published var credentials: CredentialProtectionStatus?
    @Published var snapshot: NetworkActivitySnapshot? {
        didSet {
            // Keep the last read blocked events across transient poll failures without masking `setupReady`.
            guard let snapshot else { return }
            let next = snapshot.allBlockedEvents
            if blockedEvents.map(\.id) != next.map(\.id) { blockedEvents = next }
        }
    }
    @Published private(set) var blockedEvents: [NetworkActivityEvent] = []
    @Published var result = ""
    @Published var busy = false
    @Published var provisioningStatus = ""
    @Published var extensionState: NetworkExtensionInspection.State = .checking
    @Published var filterEnabled = false
    @Published var setupPhase = NetworkSetupPhase.idle
    /// A completed upgrade supersedes a pending approval callback.
    var needsExtensionApproval: Bool {
        extensionState == .awaitingApproval || (setupPhase == .extensionApproval && extensionState != .installed)
    }
    /// The extension is installed, the filter is on and the extension answers.
    var setupReady: Bool { snapshot?.mode == "observe_all" && (filterEnabled || !provisioning.available) }
    func setupStatus(_ layer: LayerStatus) -> LayerStatus {
        guard layer.state == .needsSetup, !setupReady, extensionState != .awaitingApproval else { return layer }
        switch setupPhase {
        case .activating: return .init(.outboundControl, .working, "Activating the network extension…")
        case .filterApproval: return .init(.outboundControl, .working, "Allow BoxCop to filter network content when macOS asks.")
        case .verifying: return .init(.outboundControl, .working, "Connecting to the network filter…")
        case let .failed(reason): return .init(.outboundControl, .needsSetup, reason)
        case .declined where !provisioningStatus.isEmpty: return .init(.outboundControl, .needsSetup, provisioningStatus)
        default: return layer
        }
    }

    private let inspection = NetworkExtensionInspection()
    private var refreshTask: Task<Void, Never>?
    let provisioning = ProtectionProvisioning()
    init() {
        provisioning.update = { [weak self] in self?.provisioningStatus = $0 }
        provisioning.phaseChanged = { [weak self] in self?.setupPhase = $0 }
    }
    /// Replace only an already-enabled older extension after an app upgrade.
    /// First installation and a disabled filter still need an explicit choice.
    func upgradeInstalledExtension() async {
        guard provisioning.available, !busy else { return }
        busy = true
        defer { busy = false }
        guard await inspection.inspect() == .upgradeRequired else {
            await refresh()
            return
        }
        setupPhase = .activating
        let activated = await provisioning.activate(NetworkFilterControl.identifier)
        setupPhase = activated ? .verifying : .failed(provisioningStatus)
        await refresh()
        if activated {
            if filterEnabled && !setupReady { wakeService() }
            setupPhase = .idle
        }
    }

    private func wakeService() {
        notify_post(NetworkControlCommand.retryServiceNotification)
    }

    func enable() {
        guard !busy else { return }
        busy = true
        Task {
            defer { busy = false }
            await connect(configure: provisioning.enableNetworkFilter, wake: wakeService, check: refresh)
        }
    }

    /// Saving an enabled configuration does not restart the extension's control service.
    /// Ask a running extension to retry startup without interrupting its flow verdicts.
    func connect(configure: () async -> Bool, wake: () -> Void, check: () async -> Void,
                 delay: Duration = .milliseconds(500)) async {
        result = ""
        provisioningStatus = ""
        if !filterEnabled || extensionState != .installed {
            guard await configure() else {
                await check()
                return
            }
        }
        setupPhase = .verifying
        let deadline = ContinuousClock.now + .seconds(5)
        for attempt in 0...10 {
            if attempt > 0 {
                do { try await Task.sleep(for: delay) } catch { setupPhase = .idle; return }
            }
            wake()
            await check()
            if setupReady { setupPhase = .idle; return }
            if ContinuousClock.now >= deadline { break }
        }
        provisioningStatus = filterEnabled
            ? "The filter still isn’t answering. Restart your Mac, then reopen BoxCop."
            : "The filter is off. Allow BoxCop in System Settings → Network → Filters."
        setupPhase = .failed(provisioningStatus)
    }

    func setCredentialProtection(_ enabled: Bool) {
        guard !busy else { return }
        busy = true
        Task {
            defer { busy = false }
            if enabled && credentials == nil {
                guard await provisioning.enableNetworkFilter() else {
                    await refresh()
                    return
                }
            }
            result = await NetworkServiceClient.send(enabled ? "credential-protection-on" : "credential-protection-off") ?? "The extension did not answer. Finish system protection setup and retry."
            await refresh()
        }
    }

    func allowCredentialRead(_ id: UUID) {
        guard !busy else { return }
        busy = true
        Task {
            result = await NetworkServiceClient.send("credential-allow " + id.uuidString) ?? "The extension did not answer."
            await refresh()
            busy = false
        }
    }

    func openFullDiskAccess() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
            NSWorkspace.shared.open(url)
        }
    }

    func setThreatBlocking(_ enabled: Bool) {
        guard !busy else { return }
        busy = true
        Task {
            if await NetworkServiceClient.send(enabled ? "network-threat-blocking-on" : "network-threat-blocking-off") == nil {
                result = "The network extension did not answer. Try again."
            } else {
                result = ""
            }
            await refresh()
            busy = false
        }
    }

    @discardableResult
    func addUserRule(_ raw: String) -> String? {
        let rule: NetworkHostRule
        do {
            rule = try NetworkHostRule.parse(raw)
        } catch {
            return error.localizedDescription
        }
        guard !busy else { return "Wait for the current action to finish." }
        busy = true
        Task {
            result = await NetworkServiceClient.send("network-rule-add " + rule.pattern)
                ?? "The network extension did not answer. Try again."
            await refresh()
            busy = false
        }
        return nil
    }

    func removeUserRule(_ pattern: String) {
        guard let rule = try? NetworkHostRule.parse(pattern), !busy else { return }
        busy = true
        Task {
            result = await NetworkServiceClient.send("network-rule-remove " + rule.pattern)
                ?? "The network extension did not answer. Try again."
            await refresh()
            busy = false
        }
    }

    func removeProtection() async -> Bool {
        guard !busy else { return false }
        busy = true
        defer { busy = false }
        let removed = await provisioning.removeExtensions()
        await refresh()
        if removed {
            credentialProtectionWanted = false
            UserDefaults.standard.set(false, forKey: "boxcop.credentials.wanted")
        }
        return removed
    }

    func refresh() async {
        await refresh(using: readStatus)
    }

    // A verification poll that overlaps the periodic refresh needs its result.
    func refresh(using read: @escaping @MainActor () async -> Void) async {
        if let refreshTask { return await refreshTask.value }
        let task = Task {
            defer { refreshTask = nil }
            await read()
        }
        refreshTask = task
        await task.value
    }

    private func readStatus() async {
        if provisioning.available { extensionState = await inspection.inspect() }
        let credentialReply = await NetworkServiceClient.send("credential-protection-status")
        credentials = credentialReply?.data(using: .utf8).flatMap { try? JSONDecoder().decode(CredentialProtectionStatus.self, from: $0) }
        if let credentials {
            credentialProtectionWanted = credentials.enabled
            UserDefaults.standard.set(credentials.enabled, forKey: "boxcop.credentials.wanted")
        }
        let reply = await NetworkServiceClient.send("network-activity")
        snapshot = reply?.data(using: .utf8).flatMap { try? JSONDecoder().decode(NetworkActivitySnapshot.self, from: $0) }
        guard provisioning.available else { return }
        let manager = NEFilterManager.shared()
        do {
            try await manager.loadFromPreferences()
            filterEnabled = manager.providerConfiguration?.filterDataProviderBundleIdentifier == NetworkFilterControl.identifier && manager.isEnabled
        } catch { filterEnabled = false }
        if setupReady, case .failed = setupPhase {
            setupPhase = .idle
            provisioningStatus = ""
        }
    }

    func exportHistory() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "BoxCop-network-history.json"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        busy = true
        Task {
            defer { busy = false }
            guard let data = await NetworkServiceClient.send("network-activity-export")?.data(using: .utf8),
                  (try? JSONDecoder().decode([NetworkActivityEvent].self, from: data)) != nil else {
                result = "Could not export the connection history. Check that outbound control is on."
                return
            }
            do {
                try data.write(to: url, options: .atomic)
                // Every app's connections, with process arguments: not for other accounts on this Mac.
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
                result = "Exported the retained connection history."
            }
            catch { result = "Could not write the export file." }
        }
    }
    func disable() {
        guard !busy else { return }; busy = true
        Task {
            defer { busy = false }
            let manager = NEFilterManager.shared()
            do {
                try await manager.loadFromPreferences()
                guard manager.providerConfiguration?.filterDataProviderBundleIdentifier == NetworkFilterControl.identifier else { return }
                manager.isEnabled = false; try await manager.saveToPreferences()
                setupPhase = .idle; provisioningStatus = ""; result = ""
            } catch { result = "Could not turn off outbound control. Turn off BoxCop under Network, Filters in System Settings." }
            await refresh()
        }
    }
}
#endif
