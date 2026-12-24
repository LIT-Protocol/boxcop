import Foundation
import os
import BoxCopCore

/// Confined to the activity writer after startup. An unavailable journal must never
/// look like an empty history, or accept writes before authenticated replay succeeds.
final class NetworkJournalSession {
    private let directory: URL
    private let encryption: JournalEncryption?
    private var journal: NetworkActivityJournal?
    private var retryAt: DispatchTime?
    private(set) var warning: String?
    private(set) var failures: UInt64 = 0
    var retentionBytes: Int { (journal?.limit ?? 0) * 2 }

    init(directory: URL, encryption: JournalEncryption? = nil) {
        self.directory = directory
        self.encryption = encryption
    }

    func restore(now: DispatchTime = .now()) -> [NetworkActivityEvent] {
        retryAt = nil
        do {
            let candidate = try NetworkActivityJournal(directory: directory, encryption: encryption)
            let events = try candidate.events()
            journal = candidate
            warning = nil
            return events
        } catch {
            journal = nil
            let failure = error as NSError
            Logger(subsystem: "local.sentinel.endpoint.network-filter", category: "activity")
                .error("Connection history unavailable (\(failure.domain, privacy: .public) \(failure.code)).")
            if case JournalEncryption.Failure.keychain = error {
                retryAt = now + .seconds(60)
                warning = "The connection history key is unavailable. Recording and export are paused. BoxCop will retry automatically."
            } else {
                warning = "BoxCop couldn’t read saved connections. Recording and export are paused. Preserve the history files for troubleshooting."
            }
            return []
        }
    }

    func append(_ event: NetworkActivityEvent, now: DispatchTime = .now()) {
        if let retryAt, now >= retryAt { _ = restore(now: now) }
        // Keep gaps visible to workflow consumers even after the Keychain recovers.
        if (try? journal?.append(event)) == nil { failures &+= 1 }
    }

    func export() -> String {
        guard let journal, let data = try? JSONEncoder().encode(journal.events()) else {
            return "Could not read connection history."
        }
        return String(decoding: data, as: UTF8.self)
    }

    func workflow(after cursor: UUID?, dropped: UInt64, startedAt: Date) -> String {
        guard let journal, let events = try? journal.events() else { return "Network workflow history unavailable" }
        let page = NetworkWorkflowPage(retained: events, after: cursor, loggingDropped: dropped,
                                       writeFailures: failures, providerStartedAt: startedAt)
        guard let data = try? JSONEncoder().encode(page) else { return "Network workflow history unavailable" }
        return String(decoding: data, as: UTF8.self)
    }
}
