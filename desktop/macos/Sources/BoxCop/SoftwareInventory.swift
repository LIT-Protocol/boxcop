#if os(macOS)
import CryptoKit
import Foundation
import BoxCopCore
import Darwin

struct ExposureAdvisory: Decodable, Identifiable {
    let id: String
    let state: String
    let source: String
    let verification: String
    let prerequisites: String
    let remediation: String
    let affectedRange: String
    let fixedVersions: String
    let reviewScope: String?
    let reviewedAt: String?
    let buildDate: String?
    let reportedFixDate: String?
    var fixReported: Bool { state == "fix_reported" }
    var needsReview: Bool { !fixReported && !["fixed_for_advisory", "not_applicable_architecture"].contains(state) }
    var reviewRevision: String? {
        guard reviewScope == "installation", state == "unresolved", let reviewedAt, !reviewedAt.isEmpty else { return nil }
        // Guidance can change twice on one date. Keep version and scan timestamps
        // out of the revision so only advisory changes reopen the review.
        let fields = [reviewedAt, source, verification, affectedRange, fixedVersions, prerequisites, remediation]
        let data = Data(fields.joined(separator: "\u{0}").utf8)
        return Data(SHA256.hash(data: data)).base64EncodedString()
    }
    var assessment: FindingItem.Assessment {
        switch state {
        case "affected_version": return .affected
        case "update_available": return .updateAvailable
        default: return .needsCheck
        }
    }
}
struct SoftwareObservation: Decodable, Identifiable {
    let id: String
    let name: String
    let version: String
    let path: String
    let kind: String
    var advisories: [ExposureAdvisory]
}
extension SoftwareObservation {
    func identity(for advisory: ExposureAdvisory, versionOnly: Bool = false) -> SoftwareFindingIdentity {
        SoftwareFindingIdentity(name: name, version: version, path: path, kind: kind,
            advisoryID: advisory.id, state: advisory.state, fixedVersions: advisory.fixedVersions,
            reviewRevision: versionOnly ? nil : advisory.reviewRevision)
    }
    func isIgnored(_ advisory: ExposureAdvisory, by ignored: Set<SoftwareFindingIdentity>) -> Bool {
        let finding = identity(for: advisory)
        // Older versions saved exact-version choices. Honor those only for the original version.
        return ignored.contains(finding) || (finding.reviewRevision != nil && ignored.contains(identity(for: advisory, versionOnly: true)))
    }
    // Earlier versions kept one timestamp per installed version. Migrate it on the next scan.
    var legacyTimeKey: String { id + "|" + version }

    func historyKey(for advisory: ExposureAdvisory, versionOnly: Bool = false) -> String {
        let finding = identity(for: advisory, versionOnly: versionOnly)
        let scope = finding.reviewRevision.map { "review-" + $0 + "|" + name } ?? version
        return [id, scope, advisory.id, advisory.state].joined(separator: "|")
    }
}
struct SoftwareScanIssue: Decodable {
    let reason: String
    let path: String
    var explanation: String {
        switch reason {
        case "unreadable_or_invalid_metadata": return "Could not read or parse software metadata. Updating or reinstalling this app through its vendor may restore it."
        case "root_unavailable": return "This location could not be opened. Check that it exists and is readable."
        case "root_entry_limit", "scan_limit_reached", "depth_limit": return "The scanner reached a resource limit. Rechecking unchanged software may give the same result."
        default: return reason.replacingOccurrences(of: "_", with: " ")
        }
    }
}
struct SoftwareScanRoot: Decodable {
    let path: String
    let state: String
}
struct SoftwareInventoryReport: Decodable {
    let schema: String
    let generatedAt: String
    let reviewedAt: String
    let incomplete: Bool
    let issues: [String]
    let limitations: [String]?
    let issueDetails: [SoftwareScanIssue]?
    let roots: [SoftwareScanRoot]?
    let coverage: String
    let elapsedMs: Double
    let cacheStatus: String?
    var remediationResults: [SoftwareFixResult]? = nil
    var remediationItems: [SoftwareFixItem]? = nil
    let records: [SoftwareObservation]
    var findings: [SoftwareObservation] { records.filter { $0.advisories.contains(where: \.needsReview) } }
    var reportedFixes: [SoftwareObservation] {
        records.compactMap { record in
            var info = record
            info.advisories = record.advisories.filter(\.fixReported)
            return info.advisories.isEmpty ? nil : info
        }
    }
}

enum SoftwareInventory {
    static let findingExplanation = "Findings include known issues and advisories that need verification. A finding alone does not indicate an attack."
    /// A dedicated engine run. Output and runtime are bounded; inspected binaries are never started.
    static func scan(roots: [String] = [], cache: Bool = false) -> Data? {
        EngineTools.run(["--software-inventory"] + (cache ? ["--cache"] : []) + roots.flatMap { ["--root", $0] }, timeout: 15)
    }
    static func decode(_ bytes: Data) -> SoftwareInventoryReport? {
        let decoder = JSONDecoder(); decoder.keyDecodingStrategy = .convertFromSnakeCase
        guard let report = try? decoder.decode(SoftwareInventoryReport.self, from: bytes),
              report.schema == "boxcop.software-inventory.v2" else { return nil }
        return report
    }
    static func run() {
        let args = Array(CommandLine.arguments.dropFirst(2))
        guard let data = EngineTools.run(["--software-inventory"] + args, timeout: 15) else {
            fputs("Inventory unavailable or invalid arguments. Use --root PATH and --format inventory|findings|agent.\n", stderr)
            exit(1)
        }
        try? FileHandle.standardOutput.write(contentsOf: data)
    }
    static func refresh() async -> SoftwareInventoryReport? {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async { continuation.resume(returning: scan(cache: true).flatMap(decode)) }
        }
    }
    /// The report the last check saved, so findings show before the first check of this launch finishes.
    static var cacheURL: URL { EngineTools.dataDirectory.appendingPathComponent("software-inventory.json") }
    static func cached() -> SoftwareInventoryReport? {
        guard let data = try? Data(contentsOf: cacheURL), data.count <= 2 * 1024 * 1024 else { return nil }
        return decode(data)
    }
}
#endif
