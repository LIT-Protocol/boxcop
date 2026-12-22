#if os(macOS)
import Foundation
import Combine
import BoxCopCore

struct SkillFinding: Decodable, Identifiable, Equatable {
    let id: String
    let path: String
    let rule: String
    let reason: String
    let confirmed: Bool
    var observedAt: TimeInterval
    var name: String { URL(fileURLWithPath: path).lastPathComponent }
    var reviewKey: String { rule + ":" + id }

    func event(heldID: String? = nil) -> FeedEvent {
        let title = heldID != nil ? "Skill quarantined" : confirmed ? "Malicious skill still installed" : "Skill needs review"
        return FeedEvent(id: "skill:" + (heldID ?? id), time: Date(timeIntervalSince1970: observedAt),
                         layer: .skillProtection, status: .finding, title: title + " · " + name,
                         reason: reason, subject: path, source: "Skill protection", policyIDs: [rule])
    }
}

struct HeldSkill: Decodable, Identifiable, Equatable {
    let id: String
    let item: SkillFinding
}

struct SkillReport: Decodable {
    let schema: String
    let checkedAt: TimeInterval
    let checked: Int
    let incomplete: Bool
    let incompletePaths: [String]
    let hashOnly: Int
    let feedRevision: Int
    let feedPublishedAt: TimeInterval
    let stale: Bool
    var findings: [SkillFinding]
    let quarantined: [HeldSkill]
}

@MainActor final class SkillProtection: ObservableObject {
    nonisolated static let checkedKey = "boxcop.skills.checked"
    nonisolated static let incompleteKey = "boxcop.skills.incomplete"
    private static let projectsKey = "boxcop.skills.projects"
    private static let notifiedKey = "boxcop.skills.notified"
    private static let reviewedKey = "boxcop.skills.reviewed"
    private let defaults: UserDefaults
    private(set) var enabled = false
    @Published private(set) var projects: [String]
    @Published private var reviewedKeys: [String]
    @Published var report: SkillReport?
    @Published private(set) var held: [HeldSkill] = []
    @Published private(set) var busy = false
    @Published private(set) var failed = false
    @Published private(set) var updateFailed = false
    @Published private(set) var actionError: String?
    @Published private(set) var watchFailed = false
    var onConfirmed: ((_ held: Int, _ installed: Int) -> Void)?

    private var watcher: SkillWatcher?
    private var pending = false
    private var operation: Task<Void, Never>?
    private var refresh: Task<Void, Never>?
    private let run: ([String]) async -> Data?
    private let home: String
    private let directory: URL

    init(defaults: UserDefaults, home: String = FileManager.default.homeDirectoryForCurrentUser.path,
         directory: URL = EngineTools.dataDirectory,
         run: @escaping ([String]) async -> Data? = { await EngineTools.runCancellable($0, timeout: 30) }) {
        self.defaults = defaults
        self.home = home
        self.directory = directory
        self.run = run
        projects = Array((defaults.stringArray(forKey: Self.projectsKey) ?? []).prefix(32))
        reviewedKeys = Array((defaults.stringArray(forKey: Self.reviewedKey) ?? []).suffix(512))
    }

    private func isReviewed(_ item: SkillFinding) -> Bool {
        !item.confirmed && reviewedKeys.contains(item.reviewKey)
    }
    var findings: [SkillFinding] { report?.findings.filter { !isReviewed($0) } ?? [] }
    var reviewed: [SkillFinding] { report?.findings.filter(isReviewed) ?? [] }

    /// Acknowledgment removes a reminder for this exact installation and rule.
    /// It never changes engine decisions or hides a confirmed match.
    func markReviewed(_ item: SkillFinding, reviewed: Bool) {
        guard !item.confirmed, report?.findings.contains(item) == true else { return }
        var keys = reviewedKeys.filter { $0 != item.reviewKey }
        if reviewed { keys.append(item.reviewKey) }
        reviewedKeys = Array(keys.suffix(512))
        defaults.set(reviewedKeys, forKey: Self.reviewedKey)
    }

    var events: [FeedEvent] { findings.map { $0.event() } + held.map { $0.item.event(heldID: $0.id) } }
    var quarantineURL: URL { directory.appendingPathComponent("skill-protection/quarantine") }
    var incomplete: Bool { report?.incomplete == true || watchFailed }

    private func arguments(_ action: String, id: String? = nil) -> [String] {
        var args = ["--skill-protection", action, "--data-dir", directory.path]
        if let id { args.append(id) }
        if action != "refresh" && action != "held" {
            args += projects.flatMap { ["--project", $0] }
        }
        return args
    }

    func start() {
        guard !enabled else { return }
        enabled = true
        watch()
        check()
        updateFeed()
    }

    func stop() {
        enabled = false
        watcher = nil
        operation?.cancel()
        refresh?.cancel()
        refresh = nil
        operation = nil
        busy = false
        pending = false
        report = nil
        failed = false
        updateFailed = false
        watchFailed = false
        actionError = nil
        defaults.removeObject(forKey: Self.checkedKey)
    }

    func setProjects(_ paths: [String]) {
        var seen = Set<String>()
        projects = Array(paths.filter { $0.hasPrefix("/") && $0 != "/" && $0 != home && seen.insert($0).inserted }.prefix(32))
        defaults.set(projects, forKey: Self.projectsKey)
        if enabled { watch(); check() }
    }

    private func watch() {
        watcher = SkillWatcher(paths: SkillWatcher.paths(home: home, projects: projects)) { [weak self] in
            Task { @MainActor in self?.check() }
        }
        watchFailed = watcher == nil
    }

    private struct Refresh: Decodable { let changed: Bool }

    /// Refreshes are independent of the filesystem. No user action, skill
    /// name, file digest or path is sent with a request.
    func updateFeed() {
        guard enabled, refresh == nil else { return }
        refresh = Task { [weak self] in
            guard let self, !Task.isCancelled else { return }
            let data = await run(arguments("refresh"))
            guard !Task.isCancelled else { return }
            refresh = nil
            let result = data.flatMap { try? JSONDecoder().decode(Refresh.self, from: $0) }
            updateFailed = result == nil
            // The normal scheduled check already hashes every file. Repeat it
            // immediately only for new rules or to clear a stale list warning.
            if let result, result.changed || report?.stale != false { check() }
        }
    }

    func check() {
        guard enabled else { return }
        if busy { pending = true; return }
        if watcher == nil { watch() }
        perform("protect")
    }

    // Keep recovery available after protection is disabled or the app restarts.
    func loadHeld() {
        guard !enabled, !busy, FileManager.default.fileExists(atPath: quarantineURL.path) else { return }
        perform("held")
    }

    func quarantine(_ item: SkillFinding) {
        guard enabled, !busy, findings.contains(item) else { return }
        perform("quarantine", id: item.id)
    }

    func restore(_ entry: HeldSkill) {
        guard !busy, held.contains(where: { $0.id == entry.id }) else { return }
        guard !entry.item.confirmed || !enabled else {
            actionError = "Turn off Skill protection before restoring confirmed malware. It will be checked again when protection resumes."
            return
        }
        perform("restore", id: entry.id)
    }

    private struct Recovery: Decodable {
        let quarantined: [HeldSkill]
        let incomplete: Bool
    }

    /// Coalesce a burst of file events into at most one additional pass while
    /// a check is in flight. Mutations use IDs issued by the engine, never paths.
    private func perform(_ action: String, id: String? = nil) {
        busy = true
        if action != "protect" { actionError = nil }
        let args = arguments(action, id: id)
        operation = Task { [weak self] in
            guard let self, !Task.isCancelled else { return }
            let data = await run(args)
            guard !Task.isCancelled else { return }
            let decoder = JSONDecoder()
            decoder.keyDecodingStrategy = .convertFromSnakeCase
            busy = false
            operation = nil
            if action == "restore" {
                if data == nil {
                    actionError = "Could not restore this skill. Check that the original project is selected, its skill folder exists and the destination is free."
                } else {
                    held.removeAll { $0.id == id }
                    pending = true
                }
            } else if action == "held" {
                if let recovery = data.flatMap({ try? decoder.decode(Recovery.self, from: $0) }) {
                    held = recovery.quarantined
                    if recovery.incomplete { actionError = "Some quarantine records could not be read." }
                } else { actionError = "Quarantine records are unavailable." }
            } else if let result = data.flatMap({ try? decoder.decode(SkillReport.self, from: $0) }),
                      result.schema == "boxcop.skill-protection.v1" {
                apply(result)
            } else if action == "quarantine" {
                actionError = "The skill changed or could not be moved. Review the latest check."
                pending = true
            } else {
                failed = true
                defaults.removeObject(forKey: Self.checkedKey)
            }
            if pending { pending = false; check() }
        }
    }

    func apply(_ result: SkillReport) {
        let previous = Dictionary((report?.findings ?? []).map { ($0.reviewKey, $0.observedAt) }, uniquingKeysWith: min)
        var updated = result
        for i in updated.findings.indices {
            if let time = previous[updated.findings[i].reviewKey] { updated.findings[i].observedAt = time }
        }
        failed = false
        report = updated
        held = result.quarantined
        defaults.set(result.checkedAt, forKey: Self.checkedKey)
        defaults.set(incomplete, forKey: Self.incompleteKey)
        let prior = Set(defaults.stringArray(forKey: Self.notifiedKey) ?? [])
        let active = Set(findings.filter(\.confirmed).map(\.id))
        let moved = Set(held.filter { $0.item.confirmed }.map(\.id))
        let current = active.union(moved)
        let remembered = result.incomplete ? current.union(prior) : current
        defaults.set(Array(remembered.sorted().prefix(1024)), forKey: Self.notifiedKey)
        if !current.isSubset(of: prior) {
            onConfirmed?(moved.subtracting(prior).count, active.subtracting(prior).count)
        }
    }
}
#endif
