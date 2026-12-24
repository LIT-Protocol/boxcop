import Foundation
import NetworkExtension
import Network
import notify
import os
import BoxCopCore

@objc(BoxCopFilterDataProvider)
final class FilterDataProvider: NEFilterDataProvider {
    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        // The default action explicitly excludes loopback; local proxies must not bypass policy.
        let loopback = [("127.0.0.1", 8), ("::1", 128)].map { host, prefix in
            NEFilterRule(networkRule: NENetworkRule(destinationNetwork: NWHostEndpoint(hostname: host, port: "0"), prefix: prefix, protocol: .any), action: .filterData)
        }
        let settings = NEFilterSettings(rules: loopback, defaultAction: .filterData)
        apply(settings, completionHandler: completionHandler)
    }
    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard flow.direction == .outbound else { return .allow() }
        let socket = flow as? NEFilterSocketFlow
        let remote = socket?.remoteEndpoint as? NWHostEndpoint
        let local = socket?.localEndpoint as? NWHostEndpoint
        let destination = NetworkActivityEvent.destination(urlHost: flow.url?.host, remoteHostname: socket?.remoteHostname)
        let threat = threatProtection.match(urlHost: flow.url?.host, remoteHostname: socket?.remoteHostname)
        let event = NetworkActivityEvent(id: flow.identifier,
            remoteAddress: remote.map { String($0.hostname.prefix(512)) }, remotePort: remote.map { String($0.port.prefix(16)) },
            localAddress: local.map { String($0.hostname.prefix(512)) }, localPort: local.map { String($0.port.prefix(16)) },
            hostname: destination.name, hostnameSource: destination.source, url: flow.url.map { String($0.absoluteString.prefix(2048)) },
            transport: socket?.socketProtocol == IPPROTO_TCP ? "tcp" : socket?.socketProtocol == IPPROTO_UDP ? "udp" : "other",
            socketFamily: socket?.socketFamily, socketType: socket?.socketType, socketProtocol: socket?.socketProtocol,
            flowType: socket == nil ? "non_socket" : "socket", threat: threat, bootSessionID: networkBootSessionID)
        activityService.current?.observe(event, processToken: flow.sourceProcessAuditToken, appToken: flow.sourceAppAuditToken)
        // Match before payload transfer. Logging failures and unknown process identity cannot bypass this verdict.
        return threat == nil ? .allow() : .drop()
    }
}
let networkBootSessionID: String? = {
    var size = 0
    guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 0, size < 128 else { return nil }
    var bytes = [CChar](repeating: 0, count: size)
    guard sysctlbyname("kern.bootsessionuuid", &bytes, &size, nil, 0) == 0 else { return nil }
    return String(cString: bytes)
}()
// Only the main queue starts the service. Flow callbacks read the published instance
// without waiting for disk, Keychain, or the previous extension to release its lock.
final class ActivityServiceStartup<Service> {
    private let notification: String
    private let launch: (_ firstAttempt: Bool) throws -> Service
    private let schedule: (DispatchTime, DispatchWorkItem) -> Void

    init(notification: String,
         schedule: @escaping (DispatchTime, DispatchWorkItem) -> Void = { DispatchQueue.main.asyncAfter(deadline: $0, execute: $1) },
         launch: @escaping (_ firstAttempt: Bool) throws -> Service) {
        self.notification = notification
        self.schedule = schedule
        self.launch = launch
    }

    private let lock = NSLock()
    private var service: Service?
    var current: Service? { lock.withLock { service } }
    private var retryToken: Int32?
    private var nextAttempt = DispatchTime.now()
    private var backoff = 0
    private var pending: (deadline: DispatchTime, work: DispatchWorkItem)?
    private let logger = Logger(subsystem: "local.sentinel.endpoint.network-filter", category: "activity")

    // A wakeup can bring a delayed retry forward, but never postpone or duplicate it.
    private func scheduleRetry(at deadline: DispatchTime) {
        guard current == nil else { return }
        if let pending, pending.deadline <= deadline { return }
        pending?.work.cancel()
        let work = DispatchWorkItem { [weak self] in
            self?.pending = nil
            self?.start()
        }
        pending = (deadline, work)
        schedule(deadline, work)
    }

    func start() {
        guard current == nil, pending == nil else { return }
        // Anyone can post a wakeup. Rate-limit retries and run the same ownership,
        // lock and peer checks as at launch. Never touch a running service.
        do {
            let candidate = try launch(backoff == 0)
            lock.withLock { service = candidate }
            if let retryToken { notify_cancel(retryToken) }
        } catch {
            let failure = error as NSError
            logger.error("Control service startup failed (\(failure.domain, privacy: .public) \(failure.code)).")
            let now = DispatchTime.now()
            nextAttempt = now + .seconds(1)
            backoff = min(60, max(1, backoff * 2))
            if retryToken == nil {
                var token: Int32 = -1
                let status = notify_register_dispatch(notification, &token, .main) { [weak self] _ in
                    guard let self else { return }
                    scheduleRetry(at: nextAttempt)
                }
                if status == NOTIFY_STATUS_OK {
                    retryToken = token
                } else {
                    logger.error("Could not register for control service retries (\(status)).")
                }
            }
            scheduleRetry(at: now + .seconds(backoff))
        }
    }
}

let activityService = ActivityServiceStartup(notification: NetworkControlCommand.retryServiceNotification) { firstAttempt in
    let candidate = try NetworkActivityService(allowOwnerCreation: firstAttempt)
    try candidate.start()
    return candidate
}
let threatProtection = NetworkThreatProtection()
NEProvider.startSystemExtensionMode()
activityService.start()
dispatchMain()
