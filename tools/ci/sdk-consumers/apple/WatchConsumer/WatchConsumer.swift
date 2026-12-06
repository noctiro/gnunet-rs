import Foundation
import GNUnetGNSClient
import SwiftUI

@main
struct WatchConsumer: App {
    var body: some Scene {
        WindowGroup {
#if targetEnvironment(simulator)
            if let probe = HTTPSProbe(CommandLine.arguments) {
                HTTPSProbeView(probe: probe)
            } else {
                LookupView()
            }
#else
            LookupView()
#endif
        }
    }
}

private struct LookupView: View {
    @AppStorage("gnunet.gns.origin") private var origin = ""
    @AppStorage("gnunet.gns.name") private var name = ""
    @StateObject private var lookup = Lookup()

    var body: some View {
        ScrollView {
            VStack(alignment: .leading) {
                Text("GNS lookup").font(.headline)
                TextField("HTTPS origin", text: $origin)
                TextField("GNS name", text: $name)
                Button("Look up A") {
                    lookup.submit(origin: trimmed(origin), name: trimmed(name))
                }
                .disabled(lookup.request != nil || trimmed(origin).isEmpty || trimmed(name).isEmpty)
                if lookup.request != nil {
                    ProgressView()
                    Button("Cancel", role: .cancel) { lookup.cancel() }
                }
                if let result = lookup.result {
                    Text(result)
                }
            }
        }
        .task(id: lookup.request) { [request = lookup.request] in
            guard let request else { return }
            await lookup.resolve(request)
        }
    }

    private func trimmed(_ value: String) -> String {
        value.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

@MainActor
private final class Lookup: ObservableObject {
    struct Request: Equatable {
        let id = UUID()
        let origin: String
        let name: String
    }

    @Published private(set) var request: Request?
    @Published private(set) var result: String?

    func submit(origin: String, name: String) {
        guard request == nil else { return }
        result = nil
        request = Request(origin: origin, name: name)
    }

    func cancel() {
        guard request != nil else { return }
        request = nil
        result = "Lookup cancelled."
    }

    func resolve(_ original: Request) async {
        guard request == original else { return }
        defer {
            if request == original { request = nil }
        }
        guard let url = URL(string: original.origin) else {
            result = "Enter a valid HTTPS origin."
            return
        }
        do {
            try Task.checkCancellation()
            let client = try GNUnetGNSClient(origin: url)
            let answer = try await client.lookup(original.name, recordType: "A")
            try Task.checkCancellation()
            guard request == original else { return }
            let addresses = answer.records.map(\.value).joined(separator: "\n")
            result = answer.name + "\n" + (addresses.isEmpty ? "No A records" : addresses)
        } catch {
            if request == original, !Task.isCancelled { result = "Lookup failed: \(error)" }
        }
    }
}
