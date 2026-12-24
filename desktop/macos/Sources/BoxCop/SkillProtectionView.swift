#if os(macOS)
import AppKit
import SwiftUI
import BoxCopCore

struct SkillProtectionDetails: View {
    @ObservedObject var model: AppModel
    private var skills: SkillProtection { model.skills }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("BoxCop checks installed skills in .agents, .claude, .codex and .cursor in your home folder and selected projects. It downloads a signed list and compares files on this Mac.")
                .font(.system(size: 12)).foregroundStyle(Palette.quiet).fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Open Health") { model.page = .health }.buttonStyle(.quiet)
                Button("Add project…", action: addProjects).buttonStyle(.quiet)
                    .disabled(skills.projects.count >= 32 || skills.busy)
                if skills.projects.count >= 32 { Text("32 project limit reached.").font(.caption) }
            }
            if skills.skippedProjects {
                Text("Some projects were skipped. Choose up to 32 folders with supported paths.")
                    .font(.caption).foregroundStyle(Palette.amber)
            }
            ForEach(skills.projects, id: \.self) { project in
                HStack {
                    Image(systemName: "folder").foregroundStyle(Palette.quiet)
                    Text(verbatim: project).font(.system(size: 12)).lineLimit(1).truncationMode(.middle).help(project)
                    Spacer()
                    Button("Remove") { skills.setProjects(skills.projects.filter { $0 != project }) }
                        .buttonStyle(.quiet).disabled(skills.busy)
                        .help("Stop checking this project. Its files stay in place.")
                }
            }
        }
    }

    private func addProjects() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = true
        panel.prompt = "Add project"
        panel.message = "Choose project roots. Only their agent skill folders and skills-lock.json will be checked."
        if panel.runModal() == .OK {
            skills.setProjects(skills.projects + panel.urls.map { $0.resolvingSymlinksInPath().path })
        }
    }
}

struct SkillHealthView: View {
    @ObservedObject var model: AppModel
    @State private var restore: HeldSkill?
    private var active: Bool { model.wants(.skillProtection) && !model.paused }
    private var skills: SkillProtection { model.skills }

    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack {
                SectionTitle("Agent skills")
                Spacer()
                if skills.busy { ProgressView().controlSize(.small) }
                if active {
                    Button("Check skills") { skills.check() }.buttonStyle(.quiet).disabled(skills.busy)
                }
                Button("Manage folders") { model.page = .protections }.buttonStyle(.quiet)
            }
            if let report = skills.report {
                Text("Checked \(report.checked) skill\(report.checked == 1 ? "" : "s") on \(stamp(report.checkedAt)). " + feedDescription(report))
                    .foregroundStyle(Palette.quiet)
                if report.incomplete {
                    Text(report.needsAttention
                         ? "Some locations could not be read or a skill could not be moved. Review the affected locations."
                         : "Some locations were unavailable, linked outside the checked folders or beyond the scan limits.")
                        .foregroundStyle(report.needsAttention ? Palette.amber : Palette.quiet)
                    if !report.incompletePaths.isEmpty {
                        DisclosureGroup("Show affected locations (up to 8)") {
                            ForEach(report.incompletePaths, id: \.self) { path in
                                Text(verbatim: path).font(.system(size: 11, design: .monospaced))
                                    .frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled)
                            }
                        }
                    }
                }
                if let count = report.omittedFindings, count > 0 {
                    Text("Health lists up to \(report.findings.count) findings, prioritizing confirmed matches. \(count) more could not be displayed.")
                        .foregroundStyle(Palette.quiet)
                }
                if report.deferred > 0 {
                    Text("BoxCop will continue text checks on the next pass. Files with pending checks were still checked for known malware.")
                        .foregroundStyle(Palette.quiet)
                }
                if !report.unmatchedLocks.isEmpty {
                    DisclosureGroup("Reported sources without a matching installed skill") {
                        ForEach(report.unmatchedLocks, id: \.self) { lock in
                            Text(verbatim: lock).font(.system(size: 11, design: .monospaced))
                                .frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled)
                        }
                    }
                    .foregroundStyle(Palette.quiet)
                }
                if report.hashOnly > 0 {
                    Text("Checked \(report.hashOnly) binary or large file\(report.hashOnly == 1 ? "" : "s") against known malware hashes only.").foregroundStyle(Palette.quiet)
                }
            }
            if skills.watchFailed { Text("Folder monitoring is unavailable. BoxCop will still check every five minutes.").foregroundStyle(Palette.amber) }
            if skills.failed { Text("The latest check failed. Check skills again to refresh these results.").foregroundStyle(Palette.amber) }
            if skills.updateFailed { Text("The signed list could not be refreshed. BoxCop will retry automatically.").foregroundStyle(Palette.amber) }
            if let message = skills.actionError { Text(message).foregroundStyle(Palette.amber) }
            if skills.reviewable.count > 1 {
                Button("Mark all as reviewed (\(skills.reviewable.count))") { skills.markAllReviewed() }
                    .buttonStyle(.quiet).disabled(skills.busy)
                    .help("Dismiss these review reminders until the skill or matching rule changes. Confirmed matches stay visible.")
            }
            if !skills.findings.isEmpty || !skills.held.isEmpty {
                RowGroup {
                    ForEach(skills.findings) { finding in
                        row(finding, entry: nil)
                    }
                    ForEach(skills.held) { entry in
                        row(entry.item, entry: entry)
                    }
                }
                if !skills.held.isEmpty {
                    Text("Quarantine moves the skill out of its agent folder. Restart affected agents to clear loaded instructions. Existing sessions and running commands can continue.")
                        .foregroundStyle(Palette.quiet)
                    Button("Show quarantine in Finder") { NSWorkspace.shared.activateFileViewerSelecting([skills.quarantineURL]) }.buttonStyle(.quiet)
                }
            }
            if !skills.reviewed.isEmpty {
                DisclosureGroup("Reviewed skills (\(skills.reviewed.count))") {
                    ForEach(skills.reviewed) { item in
                        HStack {
                            Text(verbatim: item.path).textSelection(.enabled)
                            Spacer()
                            Button("Review again") { skills.markReviewed(item, reviewed: false) }.buttonStyle(.quiet)
                        }
                    }
                }
            }
        }
        .font(.system(size: 12))
        .fixedSize(horizontal: false, vertical: true)
        .alert(item: $restore) { entry in
            Alert(title: Text(skills.warnsOnRestore(entry) ? "Restore a skill flagged as malware?" : "Restore this skill?"),
                  message: Text(restoreMessage(entry)),
                  primaryButton: .destructive(Text("Restore")) { skills.restore(entry) },
                  secondaryButton: .cancel())
        }
    }

    private func restoreMessage(_ entry: HeldSkill) -> String {
        let warning = skills.warnsOnRestore(entry)
            ? (active ? "BoxCop will refuse to restore it if the current list still confirms malware. "
                      : "This may expose your Mac to malware. Resuming checks may quarantine it again. ")
            : ""
        return warning + "Restoring \(entry.item.name) makes its instructions and scripts available to agents again. An existing installation will never be overwritten."
    }

    private func stamp(_ seconds: TimeInterval) -> String {
        Date(timeIntervalSince1970: seconds).formatted(date: .abbreviated, time: .shortened)
    }

    private func feedDescription(_ report: SkillReport) -> String {
        if report.feedPublishedAt == 0 { return "Using the list bundled with BoxCop." }
        return "Signed list \(report.feedRevision) from \(stamp(report.feedPublishedAt))." + (report.stale ? " This list is out of date." : "")
    }

    private func row(_ item: SkillFinding, entry: HeldSkill?) -> some View {
        let label = entry != nil ? "Quarantined" : item.confirmed ? "Malware still installed" : "Review"
        return HStack(alignment: .top, spacing: 12) {
            Image(systemName: entry != nil ? "archivebox" : "exclamationmark.triangle")
                .foregroundStyle(item.confirmed ? Palette.red : Palette.amber)
            VStack(alignment: .leading, spacing: 5) {
                Text(verbatim: "\(label) · \(item.name)").font(.system(size: 13, weight: .semibold))
                Text(verbatim: item.reason)
                Text(verbatim: item.path).font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(Palette.quiet).textSelection(.enabled)
                if item.unlisted {
                    Text(entry == nil ? "BoxCop could not list every file. Inspect this folder in Finder."
                                      : "BoxCop could not list every file and cannot verify this folder for restore. Keep the skill isolated.")
                        .foregroundStyle(Palette.amber)
                } else if entry == nil && !item.confirmed {
                    Button("Mark reviewed") { skills.markReviewed(item, reviewed: true) }.buttonStyle(.link)
                        .help("Dismiss this reminder until the skill or matching rule changes. Confirmed malware is always checked.")
                }
                if let entry, !item.unlisted && skills.warnsOnRestore(entry) && active {
                    Text("Restore checks the latest list. Confirmed malware stays isolated while protection is on.").foregroundStyle(Palette.quiet)
                }
            }
            Spacer()
            if let entry {
                VStack(alignment: .trailing) {
                    if !item.unlisted {
                        Button("Restore…") { restore = entry }.buttonStyle(.quiet).disabled(skills.busy)
                    }
                    Button("Show in Finder") {
                        NSWorkspace.shared.activateFileViewerSelecting([skills.quarantineURL.appendingPathComponent(entry.id)])
                    }.buttonStyle(.quiet)
                }
            } else {
                Button("Show in Finder") {
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: item.path)])
                }.buttonStyle(.quiet)
                if !item.unlisted || item.confirmed {
                    Button("Quarantine") { skills.quarantine(item) }.buttonStyle(.quiet)
                        .disabled(skills.busy || !active)
                        .help("Move this skill into private storage.")
                }
            }
        }
        .padding(12)
        .overlay(alignment: .bottom) { RowDivider() }
    }
}
#endif
