#if os(macOS)
import AppKit
import Foundation
import BoxCopCore

/// `BoxCop --status [--json]`: every layer's state without the GUI. Reads only; changes nothing.
enum StatusCommand {
    static func run(arguments: [String]) -> Never {
        let report = StatusReport(collect())
        print(arguments.contains("--json") ? report.json() : report.text())
        exit(report.exitCode)
    }

    static func collect(defaults: UserDefaults = .standard) -> ProtectionSummary {
        func wants(_ layer: LayerID) -> Bool { defaults.bool(forKey: AppModel.key(layer)) }
        let engine = EngineTools.available
        let directory = EngineTools.dataDirectory.path
        let protection = engine ? EngineTools.run(["--protection-status", "--data-dir", directory], timeout: 10).flatMap(EngineProtectionStatus.decode) : nil
        // A listener exists only while the app's engine is running.
        let running = protection.map { $0.package.listening || $0.scripts.listening } ?? false
        let snapshot = NetworkServiceClient.request("network-activity").flatMap { try? JSONDecoder().decode(NetworkActivitySnapshot.self, from: Data($0.utf8)) }
        let threat = snapshot?.threatProtection
        let bundled = NetworkFilterControl.bundled
        let appRunning = Bundle.main.bundleIdentifier.map { bundle in
            NSRunningApplication.runningApplications(withBundleIdentifier: bundle)
                .contains { $0.processIdentifier != ProcessInfo.processInfo.processIdentifier }
        } ?? false
        let sinceCheck = Date().timeIntervalSince1970 - defaults.double(forKey: SkillProtection.checkedKey)
        let layers = [
            LayerRules.installGate(engineAvailable: engine, engineRunning: running, wanted: wants(.installGate), configured: protection?.package.configured,
                                   routed: protection?.package.routed ?? false, listening: protection?.package.listening ?? false,
                                   routingMatches: protection?.package.routingMatches ?? true),
            LayerRules.containment(engineAvailable: engine, engineRunning: running, wanted: wants(.containment),
                                   routed: protection?.scripts.routed ?? false, listening: protection?.scripts.listening ?? false),
            LayerRules.outboundControl(bundled: bundled || snapshot != nil, wanted: wants(.outboundControl), extensionState: .unknown, filterEnabled: nil,
                                       reachable: snapshot != nil, threatBlocking: threat?.enabled ?? false, threatError: threat?.error, hosts: threat?.domainCount,
                                       journalAvailable: snapshot?.journalError == nil),
            LayerRules.skillProtection(engineAvailable: engine, wanted: wants(.skillProtection),
                                       checked: appRunning && (0...900).contains(sinceCheck),
                                       needsAttention: defaults.bool(forKey: SkillProtection.attentionKey), paused: defaults.bool(forKey: "boxcop.paused")),
            LayerRules.machineHealth(engineAvailable: engine, wanted: wants(.machineHealth),
                                     hasReport: FileManager.default.fileExists(atPath: SoftwareInventory.cacheURL.path))
        ]
        return ProtectionSummary(layers: layers, paused: defaults.bool(forKey: "boxcop.paused"))
    }
}
#endif
