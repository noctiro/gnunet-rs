import Dispatch
import Foundation
import GNUnetNode
import OSLog
import SwiftUI

@main
struct Consumer: App {
    @StateObject private var lifecycle = ConsumerLifecycle()

    var body: some Scene {
        WindowGroup {
            Text(lifecycle.status).onAppear(perform: lifecycle.start)
        }
    }
}

@MainActor
private final class ConsumerLifecycle: ObservableObject {
    @Published private(set) var status = "GNUnet SDK consumer"
    private var started = false

    func start() {
        guard !started, let probe = LifecycleProbe(CommandLine.arguments) else { return }
        started = true
        Task { status = await probe.run() }
    }
}

private struct LifecycleProbe: Sendable {
    let token: String
    let options: GNUnetNodeOptions

    init?(_ arguments: [String]) {
        guard arguments.count == 5, arguments[1] == "--gnunet-lifecycle-probe" else { return nil }
        let token = arguments[2]
        guard token.utf8.count == 32,
              token.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
        else { return nil }
        self.token = token
        self.options = GNUnetNodeOptions(stateDirectory: arguments[3], ipcDirectory: arguments[4])
    }

    func run() async -> String {
        let receipt: Receipt
        do {
            let ready = try await exerciseNode()
            receipt = Receipt(
                token: token, ok: true,
                peer: ready.peer.map { String(format: "%02x", $0) }.joined(),
                tcpPort: ready.tcpPort, udp4Port: ready.udp4Port, error: nil
            )
        } catch {
            receipt = Receipt(
                token: token, ok: false, peer: nil, tcpPort: nil, udp4Port: nil,
                error: String(describing: error)
            )
        }
        do {
            let files = FileManager.default
            let documents = try files.url(
                for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true
            )
            let output = documents.appendingPathComponent("gnunet-lifecycle-\(token).json")
            try JSONEncoder().encode(receipt).write(to: output, options: .atomic)
        } catch {
            let message = String(describing: error)
            Logger(subsystem: "org.gnunet.sdk.link-probe", category: "lifecycle")
                .error("Could not write SDK receipt: \(message, privacy: .public)")
            return message
        }
        return receipt.error ?? "GNUnet node started and stopped"
    }

    private func exerciseNode() async throws -> GNUnetNodeReady {
        let node = GNUnetNode(options: options)
        let ready: GNUnetNodeReady
        do {
            try await node.start()
            ready = try await readiness(of: node)
            try await node.setDnsServers([])
        } catch {
            await node.stop()
            throw error
        }
        await node.stop()
        do {
            _ = try await node.snapshot()
        } catch GNUnetNodeError.notRunning {
            return ready
        }
        throw Failure("node retained a live snapshot after stop")
    }

    private func readiness(of node: GNUnetNode) async throws -> GNUnetNodeReady {
        let limit = DispatchTime.now() + .seconds(20)
        while DispatchTime.now() < limit {
            let status = try await node.snapshot()
            switch status.phase {
            case .starting:
                try await Task.sleep(nanoseconds: 50_000_000)
            case .ready:
                guard let ready = status.ready, ready.peer.count == 32,
                      ready.peer.contains(where: { $0 != 0 }), ready.tcpPort != 0, ready.udp4Port != 0
                else { throw Failure("node readiness omitted identity or listeners") }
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
        let tcpPort: UInt16?
        let udp4Port: UInt16?
        let error: String?
    }

    private struct Failure: Error, CustomStringConvertible {
        let description: String

        init(_ description: String) {
            self.description = description
        }
    }
}
