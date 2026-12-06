#if targetEnvironment(simulator)
import Foundation
import GNUnetGNSClient
import SwiftUI

struct HTTPSProbeView: View {
    let probe: HTTPSProbe
    @StateObject private var check = Check()

    var body: some View {
        Text(check.status).task { await check.run(probe) }
    }

    @MainActor
    private final class Check: ObservableObject {
        @Published private(set) var status = "Testing GNUnet GNS"
        private var started = false

        func run(_ probe: HTTPSProbe) async {
            guard !started else { return }
            started = true
            status = await probe.run()
        }
    }
}

struct HTTPSProbe {
    private let token: String
    private let destination: URL
    private let client: GNUnetGNSClient

    init?(_ arguments: [String]) {
        guard arguments.count == 5, arguments[1] == "--gnunet-https-probe",
              let origin = URL(string: arguments[4]), origin.host == "127.0.0.1",
              let client = try? GNUnetGNSClient(origin: origin)
        else { return nil }
        let token = arguments[2]
        guard token.utf8.count == 32,
              token.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
        else { return nil }
        self.token = token
        self.destination = URL(fileURLWithPath: arguments[3], isDirectory: true)
            .appendingPathComponent("gnunet-https-\(token).json")
        self.client = client
    }

    func run() async -> String {
        let error: String?
        do {
            try await lookup()
            error = nil
        } catch let failure {
            error = String(describing: failure)
        }
        do {
            try JSONEncoder().encode(Receipt(token: token, ok: error == nil, error: error))
                .write(to: destination, options: .atomic)
        } catch {
            return "Cannot record GNS probe: \(error)"
        }
        return error ?? "GNS HTTPS checks passed"
    }

    private func lookup() async throws {
        let record = try await client.lookup("record.gnu", recordType: "A")
        guard record.name == "record.gnu", record.records.map(\.value) == ["192.0.2.17"] else {
            throw Failure.record
        }
        let empty = try await client.lookup("empty.gnu", recordType: "A")
        guard empty.name == "empty.gnu", empty.records.isEmpty else { throw Failure.empty }
        do {
            _ = try await client.lookup("missing.gnu", recordType: "A")
            throw Failure.missing
        } catch GNUnetGNSClientError.nameNotFound {}

        let cancelled = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await client.lookup("cancelled.gnu", recordType: "A")
        }
        do {
            _ = try await cancelled.value
            throw Failure.cancellation
        } catch is CancellationError {}
    }

    private enum Failure: Error {
        case record, empty, missing, cancellation
    }

    private struct Receipt: Encodable {
        let token: String
        let ok: Bool
        let error: String?
    }
}
#endif
