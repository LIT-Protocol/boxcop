#if os(macOS)
import Foundation
import Darwin
import BoxCopCore

/// Where the engine and its data live, and one-shot engine runs outside the pipe service.
enum EngineTools {
    /// True inside an installed or built `.app`. Development overrides are ignored there.
    static var packaged: Bool {
        var url = Bundle.main.bundleURL.standardizedFileURL
        while url.path != "/" {
            if url.pathExtension.lowercased() == "app" { return true }
            url.deleteLastPathComponent()
        }
        return false
    }
    /// One directory for everything. `BOXCOP_DATA_DIR` moves it for development runs outside an app bundle.
    static var dataDirectory: URL {
        if !packaged, let path = ProcessInfo.processInfo.environment["BOXCOP_DATA_DIR"], path.hasPrefix("/"), !path.contains("\0") {
            return URL(fileURLWithPath: path, isDirectory: true)
        }
        return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/BoxCop", isDirectory: true)
    }
    static func configuration(dataDirectory: URL? = nil) -> EngineConfiguration? {
        try? EngineConfiguration.resolve(bundleURL: Bundle.main.bundleURL, environment: ProcessInfo.processInfo.environment,
                                         dataDirectory: dataDirectory ?? self.dataDirectory)
    }
    static var available: Bool {
        configuration().map { FileManager.default.isExecutableFile(atPath: $0.executableURL.path) } ?? false
    }
    static var selfExecutable: String { Bundle.main.executablePath ?? CommandLine.arguments.first ?? "" }
    /// Where the engine keeps the downloaded triage model. It is always under the home folder, whatever the data directory is.
    static var modelDirectory: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/BoxCop/models", isDirectory: true)
    }
    /// Bytes of model files on disk, or nil when there is no complete model. A partial download does not count as a model.
    static func downloadedModelBytes(in directory: URL = modelDirectory) -> Int64? {
        let keys: Set<URLResourceKey> = [.isRegularFileKey, .fileSizeKey]
        guard let files = FileManager.default.enumerator(at: directory, includingPropertiesForKeys: Array(keys), options: [.skipsHiddenFiles]) else { return nil }
        var total: Int64 = 0
        var complete = false
        for case let file as URL in files {
            guard let values = try? file.resourceValues(forKeys: keys), values.isRegularFile == true else { continue }
            let size = Int64(values.fileSize ?? 0)
            total += size
            if file.pathExtension.lowercased() == "gguf", size >= 100_000_000 { complete = true }
        }
        return complete ? total : nil
    }

    /// A cancelled protection pass must not continue moving files after Pause.
    /// Serialize launch and cancellation so a queued run can be stopped too.
    final class Cancellation: @unchecked Sendable {
        private let lock = NSLock()
        private var process: Process?
        private var cancelled = false

        func launch(_ child: Process) throws {
            lock.lock()
            defer { lock.unlock() }
            guard !cancelled else { throw CancellationError() }
            try child.run()
            process = child
        }

        func cancel() {
            lock.lock()
            defer { lock.unlock() }
            cancelled = true
            if let process, process.isRunning { process.terminate() }
        }
    }

    static func runCancellable(_ arguments: [String], timeout: TimeInterval, requireSuccess: Bool = true) async -> Data? {
        let cancellation = Cancellation()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .utility).async {
                    continuation.resume(returning: run(arguments, timeout: timeout, requireSuccess: requireSuccess, cancellation: cancellation))
                }
            }
        } onCancel: {
            cancellation.cancel()
        }
    }

    /// Runs the engine once and returns its standard output. Blocks the calling thread; never call it on the main thread from the app.
    static func run(_ arguments: [String], input: Data? = nil, timeout: TimeInterval? = 15, limit: Int = 2 * 1024 * 1024, requireSuccess: Bool = true, cancellation: Cancellation? = nil) -> Data? {
        guard let configuration = configuration() else { return nil }
        let process = Process()
        let output = Pipe()
        let stdinPipe = input != nil ? Pipe() : nil
        process.executableURL = configuration.executableURL
        process.arguments = configuration.arguments + arguments
        process.environment = EngineConfiguration.cleanEnvironment(ProcessInfo.processInfo.environment)
        if configuration.arguments.isEmpty { process.currentDirectoryURL = configuration.executableURL.deletingLastPathComponent() }
        process.standardInput = stdinPipe ?? FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do {
            if let cancellation { try cancellation.launch(process) }
            else { try process.run() }
        } catch { return nil }
        let pid = process.processIdentifier
        let killer = DispatchWorkItem { if process.isRunning { kill(pid, SIGKILL) } }
        if let timeout { DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: killer) }
        defer {
            killer.cancel()
            try? output.fileHandleForReading.close()
        }
        if let input, let stdinPipe {
            try? stdinPipe.fileHandleForWriting.write(contentsOf: input)
            try? stdinPipe.fileHandleForWriting.close()
        }
        var bytes = Data()
        var oversized = false
        while let chunk = try? output.fileHandleForReading.read(upToCount: 65536), !chunk.isEmpty {
            if bytes.count + chunk.count <= limit { bytes.append(chunk) } else { oversized = true }
        }
        process.waitUntilExit()
        guard !oversized, !requireSuccess || process.terminationStatus == 0 else { return nil }
        return bytes
    }
    static func runAsync(_ arguments: [String], input: Data? = nil, timeout: TimeInterval? = 15, requireSuccess: Bool = true,
                         priority: DispatchQoS.QoSClass = .utility) async -> Data? {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: priority).async {
                continuation.resume(returning: run(arguments, input: input, timeout: timeout, requireSuccess: requireSuccess))
            }
        }
    }
}
#endif
