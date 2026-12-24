#if os(macOS)
import CoreServices
import Foundation

/// FSEvents are hints to rescan the configured roots. A callback never
/// supplies an inspection or quarantine path, including on dropped events.
final class SkillWatcher {
    /// Events arrive on the main queue. Check the first change promptly and
    /// retain one trailing check if a helper keeps writing inside its folder.
    final class Handler {
        private let changed: () -> Void
        private let interval: TimeInterval
        private var next = DispatchTime.now()
        private var pending = false

        init(interval: TimeInterval = 5, _ changed: @escaping () -> Void) {
            self.interval = interval
            self.changed = changed
        }

        func receive() {
            guard !pending else { return }
            if DispatchTime.now() >= next {
                next = .now() + interval
                changed()
            } else {
                pending = true
                DispatchQueue.main.asyncAfter(deadline: next) { [weak self] in
                    guard let self else { return }
                    pending = false
                    receive()
                }
            }
        }
    }
    private let stream: FSEventStreamRef

    static func paths(home: String, projects: [String]) -> [String] {
        let folders = [".agents/skills", ".claude/skills", ".codex/skills", ".cursor/skills"]
        return ([home] + projects).flatMap { base in
            let lock = base == home ? ".agents/.skill-lock.json" : "skills-lock.json"
            return (folders + [lock]).map { URL(fileURLWithPath: base).appendingPathComponent($0).path }
        }
    }

    init?(paths: [String], changed: @escaping () -> Void) {
        let handler = Handler(changed)
        var context = FSEventStreamContext(version: 0, info: Unmanaged.passUnretained(handler).toOpaque(),
            retain: { info in
                guard let info else { return nil }
                return UnsafeRawPointer(Unmanaged<Handler>.fromOpaque(info).retain().toOpaque())
            },
            release: { info in
                if let info { Unmanaged<Handler>.fromOpaque(info).release() }
            }, copyDescription: nil)
        let flags = FSEventStreamCreateFlags(kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagWatchRoot)
        let created = withExtendedLifetime(handler) {
            FSEventStreamCreate(nil, { _, info, _, _, _, _ in
                if let info { Unmanaged<Handler>.fromOpaque(info).takeUnretainedValue().receive() }
            }, &context, paths as CFArray, FSEventStreamEventId(kFSEventStreamEventIdSinceNow), 0.4, flags)
        }
        guard let created else { return nil }
        stream = created
        FSEventStreamSetDispatchQueue(stream, .main)
        guard FSEventStreamStart(stream) else { return nil }
    }

    deinit {
        FSEventStreamStop(stream)
        FSEventStreamInvalidate(stream)
        FSEventStreamRelease(stream)
    }
}
#endif
