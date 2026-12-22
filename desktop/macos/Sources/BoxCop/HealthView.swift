#if os(macOS)
import SwiftUI
import BoxCopCore

extension ExposureAdvisory {
    /// How pressing a finding is, from what the check could establish.
    var severity: (label: String, color: Color) {
        switch assessment {
        case .affected: return ("Vulnerable", Palette.red)
        case .updateAvailable: return ("Update available", Palette.amber)
        case .needsCheck: return ("Needs a check", Palette.accent)
        }
    }
}

/// Software findings, what to do about each, and a guided fix for the ones BoxCop can update.
struct HealthView: View {
    @ObservedObject var model: AppModel
    @State private var console: SoftwareConsoleSelection?
    @State private var copied: String?
    @State private var expanded = Set<String>()
    @State private var showIgnored = false
    @State private var showReported = false

    private struct FixGroup: Identifiable {
        let id: String
        let title: String
        let action: String
        let explanation: String
        let items: [SoftwareFixItem]
        var automatic: Bool { items.allSatisfy(\.automatic) }
    }
    private var groups: [FixGroup] {
        let grouped = Dictionary(grouping: model.activeFixItems) { item -> String in
            if item.automatic { return item.adapter }
            if item.state == "migration_needed" { return "migration-" + item.name }
            if item.name == "node" && item.location.contains("/.nvm/") { return "node-migration" }
            if item.name.hasSuffix("-browser") { return "browser-review" }
            return "review-" + item.name
        }
        let order = ["homebrew": 0, "homebrew_cleanup": 1, "pillow": 2, "node-migration": 3, "browser-review": 4]
        return grouped.map { key, values -> FixGroup in
            let rows = values.sorted { ($0.name, $0.location) < ($1.name, $1.location) }
            switch key {
            case "homebrew": return FixGroup(id: key, title: "Homebrew packages", action: "Update with Homebrew",
                                             explanation: "Updates the selected packages, checks the new version, then removes the affected old copies.", items: rows)
            case "homebrew_cleanup": return FixGroup(id: key, title: "Old Homebrew versions", action: "Remove old versions",
                                                     explanation: "A fixed version is installed. This removes the affected copies left behind.", items: rows)
            case "pillow": return FixGroup(id: key, title: "Pillow in Python environments", action: "Update Pillow",
                                           explanation: "Finds a compatible fixed release for each selected environment.", items: rows)
            case "node-migration": return FixGroup(id: key, title: "Old Node versions", action: "Move projects to a supported Node",
                                                   explanation: "Check which projects still use these versions before replacing or removing them.", items: rows)
            case "browser-review": return FixGroup(id: key, title: "Apps with a built-in browser", action: "Check the vendor's guidance",
                                                   explanation: "The app version alone can't confirm this browser fix. Checking again may give the same result after an update.", items: rows)
            default:
                let first = rows.first
                let name = first?.name ?? key
                return FixGroup(id: key, title: name, action: name == "lm-studio" ? "Update and check plugins" : "Read the vendor's guidance",
                                explanation: first?.detail ?? "", items: rows)
            }
        }.sorted { (order[$0.id] ?? 5, $0.id) < (order[$1.id] ?? 5, $1.id) }
    }
    private var busy: Bool { model.fixBusy || model.inventoryBusy }
    private var automatic: [SoftwareFixItem] { model.activeFixItems.filter(\.automatic) }

    var body: some View {
        let groups = self.groups
        let count = model.activeFindings.count
        PageScaffold(title: "Health", subtitle: subtitle(count)) {
            HStack(spacing: 10) {
                Button(copied == "all" ? "Copied" : "Copy all steps for my agent") {
                    copyInstructions(model.activeFixItems, copyID: "all")
                }
                .buttonStyle(.quiet).fixedSize().disabled(busy || model.activeFixItems.isEmpty)
                .help("Copies active findings and repair guidance, including local paths. Review before sharing with an agent.")
                if model.inventoryBusy { ProgressView().controlSize(.small) }
                Button(model.inventoryBusy ? "Checking" : "Check now") { Task { await model.refreshInventory() } }
                    .buttonStyle(.quiet).fixedSize().disabled(busy || !model.capabilities.engine)
            }
        } content: {
            if let error = model.inventoryError { Text(error).font(.system(size: 12.5)).foregroundStyle(Palette.amber) }
            if !model.wants(.machineHealth) {
                notice("Machine health is off.", "Turn it on to check installed software for known security issues every five minutes.", "Turn on") { model.setLayer(.machineHealth, on: true) }
            } else if model.inventory == nil {
                Text(model.capabilities.engine ? "The first check has not finished yet." : LayerRules.engineMissing).font(.system(size: 12.5)).foregroundStyle(Palette.quiet)
            } else if groups.isEmpty {
                HStack(spacing: 10) {
                    Image(systemName: "checkmark.circle.fill").font(.system(size: 18)).foregroundStyle(Palette.green)
                    Text("No findings need your attention.")
                        .font(.system(size: 13))
                }
            } else {
                RowGroup {
                    ForEach(Array(groups.enumerated()), id: \.element.id) { index, group in
                        if index > 0 { RowDivider() }
                        row(group)
                    }
                }
                if !automatic.isEmpty { fixBar }
            }
            if !model.fixStatus.isEmpty { Text(model.fixStatus).font(.system(size: 12.5)) }
            if let active = model.activeFix { Button("Show live console") { console = active }.buttonStyle(.quiet) }
            if !model.fixPlans.isEmpty && !model.fixBusy { plan }
            if model.wants(.machineHealth), let rows = model.inventory?.reportedFixes, !rows.isEmpty { reported(rows) }
            if !model.ignoredFindings.isEmpty { ignored }
            if let report = model.inventory, report.incomplete {
                Text("This check was incomplete: \(report.coverage)").font(.system(size: 11.5)).foregroundStyle(Palette.quiet).fixedSize(horizontal: false, vertical: true)
            }
            Text(SoftwareInventory.findingExplanation)
                .font(.system(size: 11.5)).foregroundStyle(Palette.quiet)
        }
        .sheet(item: $console) { SoftwareConsoleView(selection: $0, isActive: model.activeFix?.id == $0.id) }
    }

    private func subtitle(_ count: Int) -> String {
        var checked = "Not checked yet."
        if let date = model.inventoryCheckedAt { checked = "Last checked " + date.formatted(date: .omitted, time: .shortened) + "." }
        else if let report = model.inventory { checked = "Last checked " + Format.stamp(report.generatedAt) + "." }
        guard count > 0 else { return checked }
        return "\(count) finding\(count == 1 ? "" : "s") to review. " + checked
    }

    private func notice(_ title: String, _ text: String, _ button: String, action: @escaping () -> Void) -> some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.system(size: 13, weight: .semibold))
                Text(text).font(.system(size: 12.5)).foregroundStyle(Palette.quiet)
            }
            Spacer()
            Button(button, action: action).buttonStyle(.primary).disabled(!model.capabilities.engine)
        }
        .padding(14)
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.border))
    }

    private func row(_ group: FixGroup) -> some View {
        let selected = group.items.filter { model.selectedFixes.contains($0.id) }.count
        let ids = Set(group.items.flatMap(\.observationIds))
        let findings = model.activeFindings.filter { ids.contains($0.id) }
        let advisories = findings.flatMap(\.advisories)
        let worst = advisories.min { $0.assessment.rawValue < $1.assessment.rawValue }?.severity
        let single = group.items.count == 1 && ids.count == 1 && advisories.count == 1
            ? findings.first?.identity(for: advisories[0]) : nil
        let open = expanded.contains(group.id)
        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 10) {
                if group.automatic {
                    Toggle("", isOn: Binding(get: { selected == group.items.count }, set: { checked in
                        let ids = Set(group.items.map(\.id))
                        if checked { model.selectedFixes.formUnion(ids) } else { model.selectedFixes.subtract(ids) }
                    })).toggleStyle(CheckStyle()).labelsHidden().disabled(busy).accessibilityLabel("Fix \(group.title)")
                } else {
                    Image(systemName: "person.crop.circle.badge.questionmark").font(.system(size: 13)).foregroundStyle(Palette.quiet).frame(width: 16)
                }
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(group.title).font(.system(size: 13, weight: .semibold))
                        if let worst { Pill(text: worst.label, color: worst.color) }
                        if group.items.contains(where: { $0.state == "failed" }) { Pill(text: "Last update failed", color: Palette.amber) }
                    }
                    Text(group.items.map { "\($0.name) \($0.versions)" }.joined(separator: " · ")).font(.system(size: 12, design: .monospaced)).foregroundStyle(Palette.quiet).lineLimit(1)
                    Text(group.action + ". " + group.explanation).font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 8)
                VStack(alignment: .trailing, spacing: 6) {
                    if group.automatic { Pill(text: "BoxCop can fix", color: Palette.green) }
                    else { Button(copied == group.id ? "Copied" : "Copy steps for my agent") { copyInstructions(group) }.buttonStyle(.quiet)
                        .help("Copies the installed versions, paths, advisories and repair options. Nothing is sent anywhere.") }
                    if let single { ignoreButton(single) }
                    Button(open ? "Hide details" : (single == nil && !advisories.isEmpty ? "Details & ignore" : "Details")) {
                        if open { expanded.remove(group.id) } else { expanded.insert(group.id) }
                    }
                    .buttonStyle(.plain).font(.system(size: 11.5, weight: .medium)).foregroundStyle(Palette.accent)
                }
            }
            if open { details(group, findings: findings, individualButtons: single == nil) }
        }
        .padding(12)
    }

    private func ignoreButton(_ finding: SoftwareFindingIdentity, inDetails: Bool = false) -> some View {
        let versionOnly = finding.reviewRevision == nil
        let title = versionOnly ? (inDetails ? "Ignore this finding" : "Ignore this version") : "Ignore this review"
        return Button(title) { model.ignoreFinding(finding) }
            .buttonStyle(.quiet).disabled(busy)
            .help(versionOnly
                  ? "Hide this advisory for \(finding.name) \(finding.version) at this location. New versions will be checked again."
                  : "Hide this advisory for \(finding.name) at this location across updates until the review changes.")
            .accessibilityLabel("\(title) for \(finding.name), \(finding.advisoryID)")
            .accessibilityHint("You can restore it under Ignored findings.")
    }

    private func details(_ group: FixGroup, findings: [SoftwareObservation], individualButtons: Bool) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(group.items) { item in
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        if item.automatic {
                            Toggle("", isOn: Binding(get: { model.selectedFixes.contains(item.id) }, set: { checked in
                                if checked { model.selectedFixes.insert(item.id) } else { model.selectedFixes.remove(item.id) }
                            })).toggleStyle(CheckStyle()).labelsHidden().disabled(busy).accessibilityLabel("Fix \(item.name)")
                        }
                        Text("\(item.name) \(item.versions)").font(.system(size: 12.5, weight: .medium))
                    }
                    Text(item.location).font(.system(size: 11.5, design: .monospaced)).foregroundStyle(Palette.quiet).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    ForEach(findings.filter { item.observationIds.contains($0.id) }) { observation in
                        if item.observationIds.count > 1 {
                            Text("\(observation.version) · \(observation.path)").font(.system(size: 11.5, design: .monospaced)).foregroundStyle(Palette.quiet)
                        }
                        ForEach(observation.advisories) { advisory in
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 8) {
                                    Text(advisory.id).font(.system(size: 12, weight: .medium))
                                    Pill(text: advisory.severity.label, color: advisory.severity.color)
                                }
                                Text(advisory.prerequisites).font(.system(size: 12))
                                if advisory.state == "unresolved", let fix = advisory.reportedFixDate {
                                    Text("A fix was reported on \(fix). BoxCop couldn't identify a later stable build here.")
                                        .font(.system(size: 12))
                                }
                                Text(advisory.remediation).font(.system(size: 12))
                                Text(advisory.assessment == .needsCheck
                                     ? "\(advisory.affectedRange). \(advisory.fixedVersions)."
                                     : "Affected: \(advisory.affectedRange). Fixed in: \(advisory.fixedVersions).")
                                    .font(.system(size: 11.5)).foregroundStyle(Palette.quiet)
                                if let url = URL(string: advisory.source), url.scheme == "https" { Link("Read the security advisory", destination: url).font(.system(size: 11.5)) }
                                if individualButtons { ignoreButton(observation.identity(for: advisory), inDetails: true).padding(.vertical, 4) }
                            }
                        }
                    }
                    if let result = model.fixResults.first(where: { $0.id == item.id }) {
                        Text("\(result.title). \(result.detail)").font(.system(size: 12)).foregroundStyle(Palette.quiet).fixedSize(horizontal: false, vertical: true)
                        Button("Show update log") { console = SoftwareConsoleSelection(id: result.id, name: item.name) }.buttonStyle(.quiet)
                    }
                }
            }
        }
        .padding(.leading, 26)
    }

    private var fixBar: some View {
        HStack(spacing: 10) {
            Text("\(model.selectedFixes.count) of \(automatic.count) automatic fixes selected").font(.system(size: 12)).foregroundStyle(Palette.quiet)
            Spacer()
            Button("Select all") { model.selectedFixes = Set(automatic.map(\.id)) }.buttonStyle(.quiet).disabled(busy)
            Button("Fix selected") { Task { await model.prepareFixes() } }.buttonStyle(.primary).disabled(model.selectedFixes.isEmpty || busy)
                .help("Shows the exact versions and changes first. Nothing is installed until you apply the plan.")
        }
    }

    private var plan: some View {
        VStack(alignment: .leading, spacing: 9) {
            SectionTitle("Review the plan")
            ForEach(model.fixPlans) { plan in
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(plan.name): \(plan.versions) → \(plan.ready ? plan.target : "needs a manual check")").font(.system(size: 12.5, weight: .medium))
                    Text(plan.impact).font(.system(size: 12)).foregroundStyle(Palette.quiet).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    if let diagnostics = plan.diagnostics, !diagnostics.isEmpty {
                        Text(diagnostics).font(.system(size: 11, design: .monospaced)).foregroundStyle(Palette.quiet).textSelection(.enabled)
                    }
                }
            }
            Text("Updates can change dependencies. BoxCop does not quit apps, restart services or change project version pins. Keep BoxCop open until the updates finish.")
                .font(.system(size: 11.5)).foregroundStyle(Palette.quiet).fixedSize(horizontal: false, vertical: true)
            HStack {
                let readyCount = model.fixPlans.filter(\.ready).count
                Button("Apply \(readyCount) update\(readyCount == 1 ? "" : "s")") { Task { await model.applyFixes() } }
                    .buttonStyle(.primary).disabled(readyCount == 0)
                Button("Cancel") { model.cancelFixPlan() }.buttonStyle(.quiet)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.sidebar.opacity(0.6), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.border))
    }

    private func disclosure<Content: View>(_ title: String, expanded: Binding<Bool>, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            Button { expanded.wrappedValue.toggle() } label: {
                HStack(spacing: 5) {
                    Image(systemName: expanded.wrappedValue ? "chevron.down" : "chevron.right")
                        .font(.system(size: 9, weight: .semibold)).accessibilityHidden(true)
                    SectionTitle(title)
                }.foregroundStyle(Palette.quiet).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityValue(expanded.wrappedValue ? "Expanded" : "Collapsed")
            if expanded.wrappedValue { content() }
        }
    }

    private func reported(_ rows: [SoftwareObservation]) -> some View {
        disclosure("Reported fixes (\(rows.count))", expanded: $showReported) {
            RowGroup {
                ForEach(Array(rows.enumerated()), id: \.element.id) { index, observation in
                    if index > 0 { RowDivider() }
                    VStack(alignment: .leading, spacing: 4) {
                        Text("\(observation.name) \(observation.version)").font(.system(size: 12.5, weight: .medium))
                        Text(observation.path).font(.system(size: 11.5, design: .monospaced)).foregroundStyle(Palette.quiet).textSelection(.enabled)
                        ForEach(observation.advisories) { advisory in
                            Text(advisory.prerequisites)
                            if let build = advisory.buildDate, let fix = advisory.reportedFixDate {
                                Text("This build (\(build)) came after the reported fix (\(fix)). BoxCop can't confirm that it includes the patch.")
                            }
                            if let url = URL(string: advisory.source), url.scheme == "https" { Link("Read the report", destination: url) }
                        }
                    }
                    .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(12)
                }
            }
        }
    }

    private var ignored: some View {
        let rows = model.ignoredFindings.sorted { ($0.name, $0.version, $0.advisoryID, $0.path) < ($1.name, $1.version, $1.advisoryID, $1.path) }
        return disclosure("Ignored findings (\(rows.count))", expanded: $showIgnored) {
            RowGroup {
                ForEach(Array(rows.enumerated()), id: \.element) { index, finding in
                    if index > 0 { RowDivider() }
                    HStack(spacing: 8) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("\(finding.name) \(finding.reviewRevision == nil ? finding.version : "· until review changes")")
                                .font(.system(size: 12, weight: .medium))
                            Text("\(finding.advisoryID) · \(finding.path)")
                                .font(.system(size: 11.5, design: .monospaced)).foregroundStyle(Palette.quiet)
                                .lineLimit(2).truncationMode(.middle).help(finding.path)
                        }
                        Spacer()
                        Button("Restore") { model.restoreFinding(finding) }.buttonStyle(.quiet).fixedSize().disabled(busy)
                            .accessibilityLabel("Restore \(finding.name), \(finding.advisoryID)")
                    }
                    .padding(.horizontal, 10).padding(.vertical, 8)
                }
            }
        }
    }

    private func copyInstructions(_ group: FixGroup) {
        copyInstructions(group.items, copyID: group.id)
    }

    private func copyInstructions(_ items: [SoftwareFixItem], copyID: String) {
        guard let report = model.inventory else { return }
        let installations = items.map { item -> SoftwareAgentInstructions.Installation in
            let advisories = model.activeFindings.filter { item.observationIds.contains($0.id) }.flatMap(\.advisories).filter(\.needsReview)
            var seen = Set<String>()
            return SoftwareAgentInstructions.Installation(name: item.name, versions: item.versions, path: item.location,
                advisories: advisories.filter { seen.insert($0.id + "|" + $0.state).inserted }.map {
                    SoftwareAgentInstructions.Advisory(id: $0.id, state: $0.state, affectedRange: $0.affectedRange,
                        fixedVersions: $0.fixedVersions, source: $0.source, prerequisites: $0.prerequisites, remediation: $0.remediation)
                })
        }
        guard let text = SoftwareAgentInstructions.make(installations: installations, scannedAt: report.generatedAt,
                                                       incomplete: report.incomplete, coverage: report.coverage) else { return }
        Format.copy(text); copied = copyID
    }
}
#endif
