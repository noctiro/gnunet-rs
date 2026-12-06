import GNUnetNodeNative

/// A bounded logical DNS snapshot; Rust validates numeric endpoint syntax.
struct NodeDnsSnapshot: Sendable {
    let text: String

    init(_ servers: [String]) throws(GNUnetNodeError) {
        guard servers.count <= 32, servers.allSatisfy({ server in
            !server.isEmpty && server.utf8.count <= 256 &&
                !server.utf8.contains(0) && !server.contains(where: { $0.isWhitespace })
        }) else { throw .dnsServers(Int32(GNUNET_NODE_INVALID)) }
        let text = servers.joined(separator: " ")
        guard text.utf8.count <= 4096 else { throw .dnsServers(Int32(GNUNET_NODE_INVALID)) }
        self.text = text
    }

    func apply(to node: OpaquePointer) throws(GNUnetNodeError) {
        let bytes = Array(text.utf8)
        let code = bytes.withUnsafeBufferPointer {
            gnunet_node_set_dns_servers(node, GnBytes(data: $0.baseAddress, len: $0.count))
        }
        guard code == 0 else { throw .dnsServers(code) }
    }
}

extension GNUnetNodeOptions {
    /// Both public owners lend the same copied options through the C call.
    func withNativeOptions<T>(
        dnsSnapshot: NodeDnsSnapshot? = nil,
        _ body: (inout GnNodeOptions) -> T
    ) throws(GNUnetNodeError) -> T {
        let bindings: (mode: UInt32, tcp: String, udp4: String, udp6: String)
        switch peers {
        case let .listening(tcp, udp4, udp6):
            bindings = (UInt32(GNUNET_NODE_PEERS_LISTENING), tcp ?? "", udp4 ?? "", udp6 ?? "")
        case .outboundTCP:
            bindings = (UInt32(GNUNET_NODE_PEERS_OUTBOUND_TCP), "", "", "")
        }
        let dns: NodeDnsSnapshot
        if let dnsSnapshot { dns = dnsSnapshot }
        else { dns = try NodeDnsSnapshot(dnsServers) }
        let fields = [
            stateDirectory, ipcDirectory, configurationFile ?? "", bootstrapDataDirectory ?? "",
            bindings.tcp, bindings.udp4, bindings.udp6, dns.text,
        ]
        var bytes: [UInt8] = []
        let ranges = fields.map { field -> Range<Int> in
            let start = bytes.count
            bytes.append(contentsOf: field.utf8)
            return start..<bytes.count
        }
        return bytes.withUnsafeBufferPointer { buffer in
            func field(_ index: Int) -> GnBytes {
                let range = ranges[index]
                return GnBytes(
                    data: range.isEmpty ? nil : buffer.baseAddress?.advanced(by: range.lowerBound),
                    len: range.count
                )
            }
            var input = GnNodeOptions(
                state_dir: field(0), ipc_dir: field(1), config_file: field(2), bootstrap_data_dir: field(3),
                tcp_bind: field(4), udp4_bind: field(5), udp6_bind: field(6), dns_servers: field(7),
                peer_mode: bindings.mode,
                startup_timeout_ms: startupTimeoutMilliseconds, drain_timeout_ms: drainTimeoutMilliseconds
            )
            return body(&input)
        }
    }
}
