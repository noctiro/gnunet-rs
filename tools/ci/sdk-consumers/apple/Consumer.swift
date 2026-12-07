import Dispatch
import Foundation
import GNUnetGNSClient
import GNUnetNode
import OSLog
import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

@main
enum Consumer {
    @MainActor
    static func main() async {
#if os(macOS) || targetEnvironment(macCatalyst)
        // Run the archive-linked node on a headless host without launching the UI.
        if let probe = LifecycleProbe(CommandLine.arguments) {
            _ = await probe.run(inForegroundApp: false)
            return
        }
#endif
        ConsumerWindow.main()
    }
}

private struct ConsumerWindow: App {
    @StateObject private var lifecycle = ConsumerLifecycle()

    var body: some Scene {
        WindowGroup {
            VStack {
                Text(lifecycle.status)
#if canImport(UIKit)
                if CommandLine.arguments.contains("--gnunet-window-lifecycle") {
                    Button("Inspect node", action: lifecycle.inspectWindowNode)
                }
#endif
            }.onAppear(perform: lifecycle.start)
        }
    }
}

@MainActor
private final class ConsumerLifecycle: ObservableObject {
    @Published private(set) var status = "\(GNUnetNode.self) + \(GNUnetGNSClient.self)"
    private var started = false
#if canImport(UIKit)
    private var windowNode: GNUnetApplicationLifecycle?

    func inspectWindowNode() {
        do {
            if windowNode == nil {
                let node = GNUnetNode(options: try appContainerOptions())
                windowNode = GNUnetApplicationLifecycle(node: node, application: .shared) { [weak self] failure in
                    self?.status = String(describing: failure)
                }
            }
        } catch {
            status = String(describing: error)
            return
        }
        guard let node = windowNode?.node else { return }
        Task {
            do {
                let snapshot = try await node.snapshot()
                if snapshot.phase == .ready, let ready = snapshot.ready {
                    let key = ready.peer.map { String(format: "%02x", $0) }.joined()
                    status = ([key] + ready.listeners.map { ListenerReceipt($0).label }).joined(separator: "\n")
                } else {
                    status = snapshot.failure ?? String(describing: snapshot.phase)
                }
            } catch {
                status = String(describing: error)
            }
        }
    }
#endif

    func start() {
        guard !started else { return }
        started = true
        let arguments = CommandLine.arguments
        if let probe = LifecycleProbe(arguments) {
            Task { status = await probe.run(inForegroundApp: true) }
            return
        }
#if (os(iOS) && !targetEnvironment(macCatalyst)) || os(visionOS)
        if let probe = SiteLocalTCPProbe(arguments) {
            Task { status = await Task.detached { probe.run() }.value }
        }
#endif
    }
}

private struct ListenerReceipt: Encodable {
    let transport: String
    let address: String
    let port: UInt16
    let scopeID: UInt32?
    let flowInfo: UInt32?

    init(_ listener: GNUnetNodeListener) {
        switch listener.transport {
        case .tcp: transport = "tcp"
        case .udp: transport = "udp"
        case .quic: transport = "quic"
        case .http3: transport = "http3"
        }
        switch listener.address {
        case .ipv4(let ip):
            address = ip.debugDescription
            scopeID = nil
            flowInfo = nil
        case let .ipv6(ip, scope, flow):
            address = ip.debugDescription
            scopeID = scope
            flowInfo = flow
        }
        port = listener.port
    }

    var label: String {
        switch scopeID {
        case nil: return "\(transport) \(address):\(port)"
        case 0: return "\(transport) [\(address)]:\(port)"
        case .some(let scope): return "\(transport) [\(address)%\(scope)]:\(port)"
        }
    }
}

private func appContainerOptions() throws -> GNUnetNodeOptions {
    let files = FileManager.default
#if os(tvOS)
    let stateRoot: FileManager.SearchPathDirectory = .cachesDirectory
#else
    let stateRoot: FileManager.SearchPathDirectory = .applicationSupportDirectory
#endif
    let home = try files.url(for: stateRoot, in: .userDomainMask, appropriateFor: nil, create: true)
    let state = home.appendingPathComponent("NodeProbe", isDirectory: true)
    // Keep the directory component short for Darwin's Unix socket path limit.
    let ipc = files.temporaryDirectory.appendingPathComponent("gp", isDirectory: true)
    for directory in [state, ipc] {
        try files.createDirectory(at: directory, withIntermediateDirectories: true,
                                  attributes: [.posixPermissions: 0o700])
    }
    return GNUnetNodeOptions(stateDirectory: state.path, ipcDirectory: ipc.path)
}

@MainActor
private struct LifecycleProbe {
    private static let observationIntervalNanoseconds: UInt64 = 50_000_000

    private enum Input {
        case appContainer
        case explicit(GNUnetNodeOptions)

        func options() throws -> GNUnetNodeOptions {
            switch self {
            case .appContainer: return try appContainerOptions()
            case let .explicit(options): return options
            }
        }
    }

    let token: String
    private let input: Input
    private let outbound: Bool

    init?(_ arguments: [String]) {
        guard arguments.count == 3 || arguments.count == 5 else { return nil }
        switch arguments[1] {
        case "--gnunet-lifecycle-probe": outbound = false
        case "--gnunet-outbound-lifecycle-probe" where arguments.count == 5: outbound = true
        default: return nil
        }
        let token = arguments[2]
        guard token.utf8.count == 32,
              token.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
        else { return nil }
        self.token = token
        if arguments.count == 3 {
            input = .appContainer
        } else {
            input = .explicit(GNUnetNodeOptions(stateDirectory: arguments[3], ipcDirectory: arguments[4]))
        }
    }

    func run(inForegroundApp: Bool) async -> String {
        let receipt: Receipt
        do {
            var options = try input.options()
            options.peers = outbound ? .outboundTCP : .listening(
                tcp: "127.0.0.1:0", udp4: "127.0.0.1:0", udp6: "[::1]:0"
            )
#if canImport(UIKit)
            if inForegroundApp { try await requireStartupFailure(options) }
#endif
            let node = GNUnetNode(options: options)
            let ready = try await exerciseNode(node, inForegroundApp: inForegroundApp)
            receipt = Receipt(
                token: token, ok: true,
                peer: ready.peer.map { String(format: "%02x", $0) }.joined(),
                listeners: ready.listeners.map(ListenerReceipt.init), error: nil
            )
        } catch {
            receipt = Receipt(
                token: token, ok: false, peer: nil, listeners: nil,
                error: String(describing: error)
            )
        }
        do {
            let bytes = try JSONEncoder().encode(receipt)
            switch input {
            case .appContainer:
                var line = Data("GNUNET_NODE_LIFECYCLE ".utf8)
                line.append(bytes)
                line.append(0x0a)
                try FileHandle.standardOutput.write(contentsOf: line)
            case let .explicit(options):
                let output = URL(fileURLWithPath: options.stateDirectory, isDirectory: true)
                    .appendingPathComponent("gnunet-lifecycle-\(token).json")
                try bytes.write(to: output, options: .atomic)
            }
        } catch {
            let message = String(describing: error)
            Logger(subsystem: "org.gnunet.sdk.link-probe", category: "lifecycle")
                .error("Could not write SDK receipt: \(message, privacy: .public)")
            return message
        }
        return receipt.error ?? "GNUnet node started and stopped"
    }

#if canImport(UIKit)
    private func requireStartupFailure(_ options: GNUnetNodeOptions) async throws {
        var missing = options
        missing.stateDirectory = URL(fileURLWithPath: options.stateDirectory, isDirectory: true)
            .appendingPathComponent("missing-\(token)", isDirectory: true).path
        guard !FileManager.default.fileExists(atPath: missing.stateDirectory) else {
            throw Failure("startup failure probe requires an absent state directory")
        }

        let node = GNUnetNode(options: missing)
        var reported: GNUnetNodeError?
        let lifecycle = GNUnetApplicationLifecycle(node: node, application: .shared) { reported = $0 }
        defer { withExtendedLifetime(lifecycle) {} }
        do {
            let limit = DispatchTime.now() + .seconds(10)
            while reported == nil && DispatchTime.now() < limit {
                try await Task.sleep(nanoseconds: Self.observationIntervalNanoseconds)
            }
            guard let reported else { throw Failure("no startup failure callback within 10 seconds") }
            guard case let .startupFailed(message) = reported else {
                throw Failure("expected a startup failure from the Rust worker, got \(reported)")
            }
            let status = try await node.snapshot()
            guard status.phase == .failed, !message.isEmpty, status.failure == message else {
                throw Failure("startup failure callback did not preserve the worker diagnostic")
            }
        } catch {
            await node.stop()
            throw error
        }
        await node.stop()
    }
#endif

    private func exerciseNode(_ node: GNUnetNode, inForegroundApp: Bool) async throws -> GNUnetNodeReady {
        let ready = try await startConfigureAndRetire(node, inForegroundApp: inForegroundApp)
        do {
            _ = try await node.snapshot()
        } catch GNUnetNodeError.notRunning {
            return ready
        }
        throw Failure("node retained a live snapshot after stop")
    }

    private func startConfigureAndRetire(_ node: GNUnetNode, inForegroundApp: Bool) async throws -> GNUnetNodeReady {
#if canImport(UIKit)
        if inForegroundApp {
            var startError: GNUnetNodeError?
            let lifecycle = GNUnetApplicationLifecycle(node: node, application: .shared) { startError = $0 }
            defer { withExtendedLifetime(lifecycle) {} }
            return try await configureReadyNode(node, startError: { startError })
        }
#endif
        let ready: GNUnetNodeReady
        do {
            try await node.start()
            ready = try await configureReadyNode(node)
        } catch {
            await node.stop()
            throw error
        }
        await node.stop()
        return ready
    }

    private func configureReadyNode(
        _ node: GNUnetNode, startError: () -> GNUnetNodeError? = { nil }
    ) async throws -> GNUnetNodeReady {
        let limit = DispatchTime.now() + .seconds(20)
        while DispatchTime.now() < limit {
            if let error = startError() { throw error }
            let status: GNUnetNodeStatus
            do {
                status = try await node.snapshot()
            } catch GNUnetNodeError.notRunning {
                // UIKit may activate the first scene just after its view appears.
                try await Task.sleep(nanoseconds: Self.observationIntervalNanoseconds)
                continue
            }
            switch status.phase {
            case .starting:
                try await Task.sleep(nanoseconds: Self.observationIntervalNanoseconds)
            case .ready:
                guard let ready = status.ready, ready.peer.count == 32,
                      ready.peer.contains(where: { $0 != 0 })
                else { throw Failure("node readiness omitted its identity") }
                guard ready.unixMtu == nil else { throw Failure("unexpected UNIX communicator") }
                try await node.setDnsServers([])
                return ready
            case .failed:
                throw Failure(status.failure ?? "node failed without a startup diagnostic")
            case .stopping, .stopped:
                throw Failure("node stopped before readiness: \(status.phase)")
            }
        }
        throw Failure("node did not become ready within 20 seconds")
    }

    private struct Receipt: Encodable {
        let token: String
        let ok: Bool
        let peer: String?
        let listeners: [ListenerReceipt]?
        let error: String?
    }

    private struct Failure: Error, CustomStringConvertible {
        let description: String

        init(_ description: String) {
            self.description = description
        }
    }
}
