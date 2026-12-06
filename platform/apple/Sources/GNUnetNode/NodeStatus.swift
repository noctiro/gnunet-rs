import Network

public enum GNUnetNodePhase: UInt32, Sendable {
    case starting = 0
    case ready = 1
    case stopping = 2
    case stopped = 3
    case failed = 4
}

public struct GNUnetNodeListener: Hashable, Sendable {
    public enum Transport: Hashable, Sendable {
        case tcp, udp, quic, http3
    }

    public enum Address: Hashable, Sendable {
        case ipv4(IPv4Address)
        case ipv6(IPv6Address, scopeID: UInt32, flowInfo: UInt32)
    }

    public let transport: Transport
    public let address: Address
    public let port: UInt16
}

public struct GNUnetNodeReady: Sendable {
    /// The verified peer identity at initial readiness.
    public let peer: [UInt8]
    /// The complete set of IP listeners bound at initial readiness.
    public let listeners: [GNUnetNodeListener]
    public let unixMtu: UInt16?
}

public struct GNUnetNodeStatus: Sendable {
    public let phase: GNUnetNodePhase
    public let ready: GNUnetNodeReady?
    public let failure: String?
}
