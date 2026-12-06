use std::cmp::Reverse;

/// Services owned by the native node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Service {
    /// Native resolver IPC and DNS requests.
    Resolver,
    /// Local signed GNS block cache.
    Namecache,
    /// Persistent peer root and verified signing service.
    Pils,
    /// TRANSPORT and its public PEERSTORE listener.
    Transport,
    /// Native address registration and NAT discovery for the communicators.
    Nat,
    /// Authenticated peer sessions and CORE client IPC.
    Core,
    /// Network size estimation over the authenticated CORE topology.
    Nse,
    /// HELLO gossip and connection preferences over the node's local services.
    Topology,
    /// DHT storage, routing and local client IPC.
    Dht,
    /// CADET channel routing and local client IPC.
    Cadet,
    /// SETU reconciliation over the node's original CADET endpoint.
    Setu,
    /// Durable GNS key revocation inventory and peer synchronization.
    Revocation,
    /// GNUnet Name System client IPC and resolution.
    Gns,
    /// REGEX IPC with the node's original DHT and PILS connections.
    Regex,
    /// Application-owned VPN packet and route provider.
    Vpn,
    /// Peer-facing TCP communicator.
    Tcp,
    /// Peer-facing UDP communicator.
    Udp,
    /// Peer-facing raw QUIC communicator.
    Quic,
    /// Peer-facing HTTP/3 communicator.
    Http3,
    /// Private UNIX datagram testing communicator.
    Unix,
}

impl Service {
    pub(super) const ALL: [Self; Self::Unix as usize + 1] = [
        Self::Resolver,
        Self::Namecache,
        Self::Pils,
        Self::Transport,
        Self::Nat,
        Self::Core,
        Self::Nse,
        Self::Topology,
        Self::Dht,
        Self::Cadet,
        Self::Setu,
        Self::Revocation,
        Self::Gns,
        Self::Regex,
        Self::Vpn,
        Self::Tcp,
        Self::Udp,
        Self::Quic,
        Self::Http3,
        Self::Unix,
    ];

    pub(super) fn stage(self) -> Stage {
        match self {
            Self::Resolver | Self::Namecache | Self::Pils => Stage::Foundation,
            Self::Transport | Self::Nat => Stage::Transport,
            Self::Core | Self::Tcp | Self::Udp | Self::Quic | Self::Http3 | Self::Unix => {
                Stage::Consumers
            }
            Self::Nse | Self::Topology => Stage::PeerPolicy,
            Self::Dht => Stage::Discovery,
            Self::Cadet | Self::Regex => Stage::Applications,
            Self::Setu => Stage::Setu,
            Self::Vpn | Self::Revocation => Stage::Revocation,
            Self::Gns => Stage::Resolution,
        }
    }

    // These services can finish starting while later stages start. The node
    // still waits for their readiness before publishing its own.
    pub(super) fn gates_successor(self) -> bool {
        !matches!(
            self,
            Self::Tcp | Self::Udp | Self::Quic | Self::Http3 | Self::Unix | Self::Vpn
        )
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Stage {
    Foundation,
    Transport,
    Consumers,
    PeerPolicy,
    Discovery,
    Applications,
    Setu,
    Revocation,
    Resolution,
}

impl Stage {
    pub(super) const ALL: [Self; Self::Resolution as usize + 1] = [
        Self::Foundation,
        Self::Transport,
        Self::Consumers,
        Self::PeerPolicy,
        Self::Discovery,
        Self::Applications,
        Self::Setu,
        Self::Revocation,
        Self::Resolution,
    ];

    pub(super) fn successor(self) -> Option<Self> {
        Self::ALL.get(self as usize + 1).copied()
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Phase {
    Starting(Stage),
    Running,
    Stopping(Reverse<Stage>),
}

impl Phase {
    pub(crate) const START: Self = Self::Starting(Stage::Foundation);
    pub(super) const STOP: Self = Self::Stopping(Reverse(Stage::Resolution));

    pub(super) fn stopping(stage: Stage) -> Self {
        Self::Stopping(Reverse(stage))
    }

    pub(super) fn is_stopping(self) -> bool {
        matches!(self, Self::Stopping(_))
    }
}
