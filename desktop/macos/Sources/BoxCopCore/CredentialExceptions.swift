import Foundation

/// Exceptions are per process incarnation, file identity, and operation, never interpreter-wide.
public struct CredentialExceptions {
    public struct Access: Hashable {
        public let process: Data
        public let device: Int32
        public let inode: UInt64
        public let operation: String
        public init(process: Data, device: Int32, inode: UInt64, operation: String = "open") {
            self.process = process; self.device = device; self.inode = inode; self.operation = operation
        }
    }
    private var blocked: [UUID: Access] = [:]
    private var order: [UUID] = []
    private var approved: [Access: TimeInterval] = [:]
    public init() {}
    public mutating func record(_ id: UUID, access: Access) {
        // Retain only the recent events offered by the UI; all maps are bounded.
        // The oldest goes first, so the newest blocks stay approvable.
        order.removeAll { $0 == id || blocked[$0] == nil }
        while order.count >= 50 { blocked[order.removeFirst()] = nil }
        order.append(id)
        blocked[id] = access
    }
    public mutating func approve(_ id: UUID, now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Bool {
        guard let access = blocked.removeValue(forKey: id) else { return false }
        approved = approved.filter { $0.value > now }
        guard approved.count < 50 else { return false }
        approved[access] = now + 300
        return true
    }
    public func allows(_ access: Access, now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Bool {
        approved[access].map { $0 > now } ?? false
    }
}
