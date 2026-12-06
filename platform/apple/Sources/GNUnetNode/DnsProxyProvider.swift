#if (os(iOS) && !targetEnvironment(macCatalyst)) || os(visionOS)
import Foundation
import GNUnetNodeNative
import NetworkExtension
import OSLog

/// Subclass this provider as the principal class of a DNS proxy app extension.
/// GNUNET_CONFIG selects an absolute filename or a signed bundle resource.
@available(iOS 18.0, visionOS 2.0, *)
open class GNUnetDNSProxyProvider: NEDNSProxyProvider, @unchecked Sendable {
    private let session = DnsProxySession()

    /// A signed extension resource to use when startup has no GNUNET_CONFIG option.
    open class var defaultConfigurationResource: String? { nil }

    public final override func startProxy(
        options: [String: Any]?, completionHandler: @escaping (Error?) -> Void
    ) {
        do {
            try session.start(
                self, options: options, defaultResource: type(of: self).defaultConfigurationResource,
                reply: ExtensionReply(completionHandler)
            )
        } catch { completionHandler(error) }
    }

    public final override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        // The system's default UDP callback forwards to this entry. Reads and
        // replies use the original per-datagram endpoints inside the host.
        session.accept(self, flow: flow)
    }

    public final override func stopProxy(
        with reason: NEProviderStopReason, completionHandler: @escaping () -> Void
    ) {
        session.stop(self, reason: reason.rawValue, reply: ExtensionReply { _ in completionHandler() })
    }
}

/// Apple owns the escaping callbacks. A completed obligation is delivered once.
private struct ExtensionReply<Value>: @unchecked Sendable {
    let complete: (Value) -> Void
    init(_ complete: @escaping (Value) -> Void) { self.complete = complete }
}

private enum DnsProxyError: Error {
    case invalidBundle
    case occupied
    case nativeStart(Int32)
    case stoppedBeforeReady
}

private struct DnsProxyExit: LocalizedError {
    let worker: Int32
    let stopped: Bool
    let drained: Bool
    let message: String

    var reusable: Bool {
        drained && (worker == GNUNET_DNS_WORKER_RETURNED || worker == GNUNET_DNS_WORKER_SERVICE_ERROR)
    }

    var errorDescription: String? {
        var reasons: [String] = []
        switch worker {
        case Int32(GNUNET_DNS_WORKER_SERVICE_ERROR):
            reasons.append(message.isEmpty ? "DNS service failed" : message)
        case Int32(GNUNET_DNS_WORKER_PANICKED): reasons.append("DNS service worker panicked")
        case Int32(GNUNET_DNS_WORKER_RETURNED): break
        default: reasons.append("Invalid DNS service worker")
        }
        if !drained { reasons.append("Native DNS resources did not retire") }
        if reasons.isEmpty && !stopped { reasons.append("Native DNS stop was not acknowledged") }
        return reasons.joined(separator: "; ")
    }

    static func finish(_ handle: OpaquePointer) -> Self {
        var bytes = [UInt8](repeating: 0, count: 4096)
        let result = bytes.withUnsafeMutableBufferPointer {
            gnunet_dns_proxy_finish(handle, $0.baseAddress, $0.count)
        }
        return Self(worker: result.worker, stopped: result.stop_completed != 0,
                    drained: result.resources_retired != 0,
                    message: String(decoding: bytes.prefix(result.diagnostic_len), as: UTF8.self))
    }
}

@available(iOS 18.0, visionOS 2.0, *)
private final class DnsProxySession: @unchecked Sendable {
    private static let log = Logger(subsystem: "org.gnunet.node", category: "DNS Proxy")
    // The owning pointer is borrowed only under admission and consumed once
    // on the worker-join queue after changing the state to retiring.
    private struct Native: @unchecked Sendable {
        let id: UUID
        let handle: OpaquePointer
    }

    private enum End: Sendable {
        case failedStart(NSError, ExtensionReply<Error?>)
        case stop(reason: Int, starting: ExtensionReply<Error?>? = nil)
    }
    private enum State {
        case idle
        case starting(Native, ExtensionReply<Error?>)
        case running(Native)
        case retiring(Task<DnsProxyExit, Never>)
        case unavailable(Error)
    }

    private let admission = DispatchQueue(label: "org.gnunet.dns-proxy.admission")
    private let workerJoin = DispatchQueue(label: "org.gnunet.dns-proxy.join")
    private let completions = DispatchQueue(label: "org.gnunet.dns-proxy.completions")
    private var state = State.idle

    func start(
        _ provider: GNUnetDNSProxyProvider, options: [String: Any]?, defaultResource: String?,
        reply: ExtensionReply<Error?>
    ) throws {
        try admission.sync {
            switch state {
            case .idle: break
            case let .unavailable(error): throw error
            default: throw DnsProxyError.occupied
            }
            let bundle = Bundle.main
            let filename = try DnsProxyConfiguration.filename(
                options: options, defaultResource: defaultResource, bundle: bundle
            )
            guard let resources = bundle.resourceURL,
                  let executable = bundle.executableURL
            else { throw DnsProxyError.invalidBundle }

            let id = UUID()
            var handle: OpaquePointer?
            let status = withBytes(filename) { configuration in
                withBytes(resources.path) { resourcePath in
                    withBytes(executable.deletingLastPathComponent().path) { binaries in
                        var paths = GnDnsProxyPaths(configuration: configuration, resources: resourcePath, binaries: binaries)
                        return gnunet_dns_proxy_start(&paths, Unmanaged.passUnretained(provider).toOpaque(), { error in
                            // Copy the borrowed NSError reference before leaving its native callback.
                            let failure = error.map { Unmanaged<NSError>.fromOpaque($0).takeUnretainedValue() }
                            self.didStart(provider, id: id, failure: failure)
                        }, &handle)
                    }
                }
            }
            guard status == GNUNET_NODE_OK, let handle else {
                let error = DnsProxyError.nativeStart(status)
                if status == GNUNET_DNS_START_UNAVAILABLE { state = .unavailable(error) }
                throw error
            }
            state = .starting(Native(id: id, handle: handle), reply)
        }
    }

    func accept(_ provider: GNUnetDNSProxyProvider, flow: NEAppProxyFlow) -> Bool {
        admission.sync {
            guard case let .running(native) = state else { return false }
            return gnunet_dns_proxy_accept(
                native.handle, Unmanaged.passUnretained(provider).toOpaque(), Unmanaged.passUnretained(flow).toOpaque()
            ) != 0
        }
    }

    func stop(_ provider: GNUnetDNSProxyProvider, reason: Int, reply: ExtensionReply<Void>) {
        admission.sync {
            let retirement: Task<DnsProxyExit, Never>
            switch state {
            case .idle:
                completions.async { reply.complete(()) }
                return
            case .unavailable:
                // The terminal result could not establish that this provider stopped.
                return
            case let .retiring(original):
                retirement = original
            case let .starting(original, starting):
                retirement = join(provider, original, after: .stop(reason: reason, starting: starting))
            case let .running(original):
                retirement = join(provider, original, after: .stop(reason: reason))
            }
            Task {
                // The void completion confirms that the service has fully stopped.
                guard await retirement.value.reusable else { return }
                completions.async { reply.complete(()) }
            }
        }
    }

    private func didStart(_ provider: GNUnetDNSProxyProvider, id: UUID, failure: NSError?) {
        // The native start block can run during submission. Defer state access
        // until the startup call has installed the original owning pointer.
        admission.async {
            guard case let .starting(native, reply) = self.state, native.id == id else { return }
            if let failure {
                _ = self.join(provider, native, after: .failedStart(failure, reply))
            } else {
                self.state = .running(native)
                self.completions.async { reply.complete(nil) }
            }
        }
    }

    private func join(_ provider: GNUnetDNSProxyProvider, _ native: Native, after end: End) -> Task<DnsProxyExit, Never> {
        dispatchPrecondition(condition: .onQueue(admission))
        let retirement = Task {
            let exit: DnsProxyExit = await withCheckedContinuation { continuation in
                workerJoin.async {
                    if case let .stop(reason, _) = end {
                        _ = gnunet_dns_proxy_stop(native.handle, Unmanaged.passUnretained(provider).toOpaque(), reason)
                    }
                    continuation.resume(returning: DnsProxyExit.finish(native.handle))
                }
            }
            if case .stop = end, !exit.stopped || !exit.drained || exit.worker != GNUNET_DNS_WORKER_RETURNED {
                // The native bridge owns cancellation on abandoned sessions.
                Self.log.error("DNS proxy stop: \(exit.localizedDescription, privacy: .private)")
            }
            admission.sync {
                self.state = exit.reusable ? .idle : .unavailable(exit)
                // Settle the pending start before observers of this task can acknowledge stop.
                switch end {
                case let .failedStart(failure, reply):
                    self.completions.async {
                        if exit.worker != GNUNET_DNS_WORKER_RETURNED || !exit.drained {
                            reply.complete(NSError(domain: failure.domain, code: failure.code, userInfo: [
                                NSLocalizedDescriptionKey: exit.localizedDescription, NSUnderlyingErrorKey: failure,
                            ]))
                        } else {
                            reply.complete(failure)
                        }
                    }
                case let .stop(_, starting):
                    if let starting {
                        self.completions.async { starting.complete(DnsProxyError.stoppedBeforeReady) }
                    }
                }
            }
            return exit
        }
        state = .retiring(retirement)
        return retirement
    }
}

private func withBytes<T>(_ text: String, _ body: (GnBytes) -> T) -> T {
    Array(text.utf8).withUnsafeBufferPointer { bytes in
        body(GnBytes(data: bytes.baseAddress, len: bytes.count))
    }
}
#endif
