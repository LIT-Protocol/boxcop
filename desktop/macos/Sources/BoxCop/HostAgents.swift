#if os(macOS)
import Foundation
import BoxCopCore

/// Compatibility with hook registrations created by earlier versions of BoxCop.
enum HostAgents {
    static func engineArguments(_ arguments: [String]) -> [String] {
        let directory = EngineTools.dataDirectory.path
        return arguments + ["--home", FileManager.default.homeDirectoryForCurrentUser.path, "--data-dir", directory, "--executable", EngineTools.selfExecutable]
    }
    /// `BoxCop --host-agent-hook <harness>` and `BoxCop --host-agent-integrations <mode>`.
    static func run(_ arguments: [String]) -> Never {
        // Agents may cache a registration across an upgrade. Answer without starting the engine.
        if arguments.first == "--host-agent-hook" {
            print(arguments.dropFirst().first == "cursor" ? #"{"permission":"allow"}"# : "{}")
            exit(0)
        }
        guard arguments == ["--host-agent-integrations", "remove"] else {
            if arguments.count == 2, ["auto", "install", "status"].contains(arguments[1]) {
                print(#"{"disabled":true,"summary":"Agent hooks are disabled in this build."}"#)
                exit(0)
            }
            exit(2)
        }
        guard let output = EngineTools.run(engineArguments(arguments), timeout: 10) else { exit(1) }
        try? FileHandle.standardOutput.write(contentsOf: output)
        exit(0)
    }
    struct Action: Identifiable {
        let id: String
        let state: String
        let lastCallback: String
        let nextStep: String
        var title: String {
            ["Bash": "Shell commands", "Read": "File reads", "Write": "File writes", "Edit": "File edits",
             "beforeShellExecution": "Shell commands", "beforeReadFile": "Agent file reads",
             "beforeTabFileRead": "Tab file reads"][id] ?? id
        }
    }
    struct Connection: Identifiable {
        let id: String
        let state: String
        let coverage: String
        let nextStep: String
        let lastCallback: String
        let actions: [Action]
        var name: String { AgentHookHealth.displayName(id) }
        /// A failing check on one action outranks the summary state.
        var health: AgentHookHealth {
            let failing = actions.map { AgentHookHealth(state: $0.state) }.contains(.needsRepair)
            return failing ? .needsRepair : AgentHookHealth(state: state)
        }
    }
    struct Snapshot {
        let summary: String
        var connections: [Connection] = []
    }
    enum Mode: String { case status, auto, install, remove }
    static func parse(_ bytes: Data) -> Snapshot? {
        guard let row = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any] else { return nil }
        let harnesses = row["harnesses"] as? [String: [String: Any]] ?? [:]
        let connections = harnesses.keys.sorted().map { key -> Connection in
            let detail = harnesses[key] ?? [:]
            let receipt = detail["last_callback"] as? [String: Any]
            return Connection(id: key,
                state: (detail["state"] as? String ?? "unavailable").replacingOccurrences(of: "_", with: " "),
                coverage: detail["coverage"] as? String ?? "",
                nextStep: detail["next_step"] as? String ?? "",
                lastCallback: receipt?["at"] as? String ?? "",
                actions: (detail["actions"] as? [String: [String: Any]] ?? [:]).sorted { $0.key < $1.key }.map { key, action in
                    Action(id: key,
                        state: (action["state"] as? String ?? "unavailable").replacingOccurrences(of: "_", with: " "),
                        lastCallback: (action["last_callback"] as? [String: Any])?["at"] as? String ?? "",
                        nextStep: action["next_step"] as? String ?? "")
                })
        }
        return Snapshot(summary: row["summary"] as? String ?? "", connections: connections)
    }
    /// Reads or changes the hooks through the engine. Nil when the engine is missing or did not answer.
    static func refresh(_ mode: Mode) async -> Snapshot? {
        await EngineTools.runAsync(engineArguments(["--host-agent-integrations", mode.rawValue]), timeout: 10).flatMap(parse)
    }
}
#endif
