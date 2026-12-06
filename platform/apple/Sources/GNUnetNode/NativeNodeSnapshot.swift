import Foundation
import GNUnetNodeNative
import Network

/// Kept beside the native worker on its serial owner. Readiness is published once.
struct NativeNodeStatusReader {
    let handle: OpaquePointer
    private var ready: GNUnetNodeReady?

    init(_ handle: OpaquePointer) { self.handle = handle }

    mutating func status() throws(GNUnetNodeError) -> GNUnetNodeStatus {
        try status(from: NativeNodeSnapshot(handle))
    }

    /// The phase confirms retirement even if decoding the public status fails.
    mutating func terminalStatus() throws(GNUnetNodeError) -> Result<GNUnetNodeStatus, GNUnetNodeError>? {
        let snapshot = try NativeNodeSnapshot(handle)
        guard snapshot.phase == .stopped || snapshot.phase == .failed else { return nil }
        return Result { () throws(GNUnetNodeError) in try status(from: snapshot) }
    }

    private mutating func status(from snapshot: NativeNodeSnapshot) throws(GNUnetNodeError) -> GNUnetNodeStatus {
        if ready == nil { ready = try snapshot.readiness() }
        return GNUnetNodeStatus(phase: snapshot.phase, ready: ready, failure: snapshot.failureMessage())
    }
}

/// Read the phase cheaply for startup observation; copy readiness only for public status.
struct NativeNodeSnapshot {
    private let node: OpaquePointer
    private let value: GnNodeSnapshot
    let phase: GNUnetNodePhase
    var hasBeenReady: Bool { value.has_ready != 0 }

    init(_ node: OpaquePointer) throws(GNUnetNodeError) {
        var value = GnNodeSnapshot()
        let result = gnunet_node_snapshot(node, &value)
        guard result == 0 else { throw .snapshot(result) }
        guard let phase = GNUnetNodePhase(rawValue: value.phase) else { throw .invalidPhase(value.phase) }
        self.node = node
        self.phase = phase
        self.value = value
    }

    fileprivate func readiness() throws(GNUnetNodeError) -> GNUnetNodeReady? {
        guard hasBeenReady else { return nil }
        return GNUnetNodeReady(
            peer: withUnsafeBytes(of: value.peer) { Array($0) },
            listeners: try listeners(),
            unixMtu: value.unix_mtu == 0 ? nil : value.unix_mtu
        )
    }

    private func listeners() throws(GNUnetNodeError) -> [GNUnetNodeListener] {
        // The Rust owner bounds binds and publishes an immutable inventory with readiness.
        let count = value.listener_count
        guard count >= 0, count <= Int.max / MemoryLayout<GnNodeListener>.stride else {
            throw .invalidListenerInventory
        }
        guard count > 0 else { return [] }
        var entries = [GnNodeListener](repeating: GnNodeListener(), count: count)
        let result = entries.withUnsafeMutableBufferPointer {
            gnunet_node_listeners(node, $0.baseAddress, $0.count)
        }
        guard result == 0 else { throw .snapshot(result) }
        return try entries.map { (entry) throws(GNUnetNodeError) in try GNUnetNodeListener(entry) }
    }

    func failureMessage() -> String? {
        guard phase == .failed else { return nil }
        let count = gnunet_node_error(node, nil, 0)
        guard count > 0 else { return nil }
        var bytes = [UInt8](repeating: 0, count: count)
        let reported = bytes.withUnsafeMutableBufferPointer {
            gnunet_node_error(node, $0.baseAddress, $0.count)
        }
        return String(decoding: bytes.prefix(min(reported, count)), as: UTF8.self)
    }
}

private extension GNUnetNodeListener {
    init(_ native: GnNodeListener) throws(GNUnetNodeError) {
        switch Int(native.transport) {
        case GNUNET_NODE_LISTENER_TCP: transport = .tcp
        case GNUNET_NODE_LISTENER_UDP: transport = .udp
        case GNUNET_NODE_LISTENER_QUIC: transport = .quic
        case GNUNET_NODE_LISTENER_HTTP3: transport = .http3
        default: throw .invalidListenerInventory
        }
        guard native.port != 0 else { throw .invalidListenerInventory }
        port = native.port
        address = try withUnsafeBytes(of: native.address) { (bytes) throws(GNUnetNodeError) in
            switch native.family {
            case 4:
                guard native.scope_id == 0, native.flow_info == 0, bytes.dropFirst(4).allSatisfy({ $0 == 0 }),
                      let address = IPv4Address(Data(bytes.prefix(4)))
                else { throw .invalidListenerInventory }
                return .ipv4(address)
            case 6:
                guard let address = IPv6Address(Data(bytes)) else { throw .invalidListenerInventory }
                return .ipv6(address, scopeID: native.scope_id, flowInfo: native.flow_info)
            default:
                throw .invalidListenerInventory
            }
        }
    }
}
