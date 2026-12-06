import Dispatch
import GNUnetNodeNative
import Network

/// How the node reaches its peers. Local GNUnet IPC is available in either mode.
public enum GNUnetNodePeers: Sendable {
    /// Select peer listeners here or through the configuration file.
    case listening(tcp: String? = nil, udp4: String? = nil, udp6: String? = nil)
    /// Dial peers over TCP without opening peer-facing listeners.
    case outboundTCP
}

public struct GNUnetNodeOptions: Sendable {
    public var stateDirectory: String
    public var ipcDirectory: String
    public var configurationFile: String?
    /// Optional completed immutable generation installed by GNUnetBootstrap.
    public var bootstrapDataDirectory: String?
    public var peers: GNUnetNodePeers
    public var dnsServers: [String]
    public var startupTimeoutMilliseconds: UInt32
    public var drainTimeoutMilliseconds: UInt32

    public init(
        stateDirectory: String,
        ipcDirectory: String,
        configurationFile: String? = nil,
        bootstrapDataDirectory: String? = nil,
        peers: GNUnetNodePeers = .listening(tcp: "127.0.0.1:0", udp4: "127.0.0.1:0"),
        dnsServers: [String] = [],
        startupTimeoutMilliseconds: UInt32 = 15_000,
        drainTimeoutMilliseconds: UInt32 = 2_000
    ) {
        self.stateDirectory = stateDirectory
        self.ipcDirectory = ipcDirectory
        self.configurationFile = configurationFile
        self.bootstrapDataDirectory = bootstrapDataDirectory
        self.peers = peers
        self.dnsServers = dnsServers
        self.startupTimeoutMilliseconds = startupTimeoutMilliseconds
        self.drainTimeoutMilliseconds = drainTimeoutMilliseconds
    }
}

public enum GNUnetNodeError: Error, Sendable {
    case start(Int32)
    /// The admitted worker failed before publishing readiness.
    case startupFailed(String)
    case snapshot(Int32)
    case invalidListenerInventory
    case dnsServers(Int32)
    case notRunning
    case invalidPhase(UInt32)
}

/// Owns one app-scoped node. All calls into Rust use one private serial queue.
public final class GNUnetNode: Sendable {
    private let owner: Owner

    public init(options: GNUnetNodeOptions) {
        owner = Owner(options: options)
    }

    deinit {
        enqueueStop {}
    }

    /// Launches the native owner; read `snapshot()` to observe readiness.
    public func start() async throws {
        let result: Result<Void, GNUnetNodeError> = await withCheckedContinuation { continuation in
            enqueueStart { continuation.resume(returning: $0) }
        }
        try result.get()
    }

    public func snapshot() async throws -> GNUnetNodeStatus {
        let result: Result<GNUnetNodeStatus, GNUnetNodeError> = await withCheckedContinuation {
            continuation in
            owner.queue.async { [owner] in continuation.resume(returning: owner.snapshot()) }
        }
        return try result.get()
    }

    /// Enqueues an address rescan on the current node after a path change.
    public func notifyNetworkChange() {
        owner.signalNetworkChange()
    }

    /// Replaces the current network's DNS endpoints and requests an address rescan.
    /// Pass an empty array when the network has no permitted DNS upstreams.
    public func setDnsServers(_ servers: [String]) async throws {
        let snapshot = try NodeDnsSnapshot(servers)
        let result: Result<Void, GNUnetNodeError> = await withCheckedContinuation { continuation in
            owner.queue.async { [owner] in
                continuation.resume(returning: owner.setDnsServers(snapshot))
            }
        }
        try result.get()
    }

    /// Requests shutdown and waits for the native owner to retire off the main thread.
    public func stop() async {
        await withCheckedContinuation { continuation in
            enqueueStop { continuation.resume() }
        }
    }

    private func enqueueStart(_ completion: @escaping @Sendable (Result<Void, GNUnetNodeError>) -> Void) {
        owner.queue.async { [owner] in completion(owner.start()) }
    }

    func enqueueStartReportingFailure(_ onError: @escaping @Sendable (GNUnetNodeError) -> Void) {
        owner.queue.async { [owner] in owner.startReportingFailure(onError) }
    }

    func enqueueStop(_ completion: @escaping @Sendable () -> Void) {
        owner.queue.async { [owner] in
            owner.stop()
            completion()
        }
    }

    // The native handle and current path monitor are accessed only on `queue`.
    private final class Owner: @unchecked Sendable {
        private final class StartupObservation: Sendable {
            let onError: @Sendable (GNUnetNodeError) -> Void

            init(_ onError: @escaping @Sendable (GNUnetNodeError) -> Void) {
                self.onError = onError
            }
        }

        private static let initialStartupPollMilliseconds = 50
        private static let maximumStartupPollMilliseconds = 250
        let queue = DispatchQueue(label: "org.gnunet.node.lifecycle", qos: .utility)
        let options: GNUnetNodeOptions
        private let networkChanges: any DispatchSourceUserDataOr
        private var nativeStatus: NativeNodeStatusReader?
        private var handle: OpaquePointer? { nativeStatus?.handle }
        private var pathMonitor: NWPathMonitor?
        private var startupObservation: StartupObservation?

        init(options: GNUnetNodeOptions) {
            self.options = options
            networkChanges = DispatchSource.makeUserDataOrSource(queue: queue)
            networkChanges.setEventHandler { [weak self] in self?.applyNetworkChange() }
            networkChanges.activate()
        }

        func start() -> Result<Void, GNUnetNodeError> {
            guard handle == nil else { return .success(()) }
            do {
                return try options.withNativeOptions { input in
                    var started: OpaquePointer?
                    let result = gnunet_node_start(&input, &started)
                    guard result == 0, let started else { return .failure(.start(result)) }
                    nativeStatus = NativeNodeStatusReader(started)
                    let monitor = NWPathMonitor()
                    monitor.pathUpdateHandler = { [weak self, weak monitor] _ in
                        guard let self, let monitor, self.pathMonitor === monitor else { return }
                        self.applyNetworkChange()
                    }
                    pathMonitor = monitor
                    monitor.start(queue: queue)
                    return .success(())
                }
            } catch { return .failure(error) }
        }

        func startReportingFailure(_ onError: @escaping @Sendable (GNUnetNodeError) -> Void) {
            switch start() {
            case .success:
                let observation = StartupObservation(onError)
                startupObservation = observation
                observeStartup(observation, pollAfterMilliseconds: Self.initialStartupPollMilliseconds)
            case .failure(let error):
                onError(error)
            }
        }

        private func observeStartup(_ original: StartupObservation, pollAfterMilliseconds: Int) {
            guard startupObservation === original, let handle else { return }
            do {
                let snapshot = try NativeNodeSnapshot(handle)
                if snapshot.phase == .starting {
                    let deadline = DispatchTime.now() + .milliseconds(pollAfterMilliseconds)
                    let nextDelay = min(pollAfterMilliseconds * 2, Self.maximumStartupPollMilliseconds)
                    queue.asyncAfter(deadline: deadline) { [weak self, weak original] in
                        guard let original else { return }
                        self?.observeStartup(original, pollAfterMilliseconds: nextDelay)
                    }
                    return
                }
                startupObservation = nil
                // Initial readiness is retained even if the worker later fails.
                if snapshot.phase == .failed && !snapshot.hasBeenReady {
                    let message = snapshot.failureMessage() ?? "Node failed before readiness"
                    original.onError(.startupFailed(message))
                }
            } catch {
                startupObservation = nil
                original.onError(error)
            }
        }

        func setDnsServers(_ snapshot: NodeDnsSnapshot) -> Result<Void, GNUnetNodeError> {
            guard let handle else { return .failure(.notRunning) }
            do { try snapshot.apply(to: handle); return .success(()) }
            catch { return .failure(error) }
        }

        func snapshot() -> Result<GNUnetNodeStatus, GNUnetNodeError> {
            do {
                guard let status = try nativeStatus?.status() else { return .failure(.notRunning) }
                return .success(status)
            }
            catch { return .failure(error) }
        }

        func signalNetworkChange() {
            networkChanges.or(data: 1)
        }

        private func applyNetworkChange() {
            if let handle {
                _ = gnunet_node_notify_network_change(handle)
            }
        }

        func stop() {
            startupObservation = nil
            guard let original = handle else { return }
            nativeStatus = nil
            pathMonitor?.cancel()
            pathMonitor = nil
            gnunet_node_destroy(original)
        }
    }
}
