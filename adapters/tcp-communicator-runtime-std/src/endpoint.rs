use std::net::SocketAddr;

/// One peer endpoint and its observed category at native admission time.
/// The category neither authenticates the peer nor establishes reachability.
#[derive(Clone, Copy, Debug)]
pub struct PeerEndpoint {
    pub(crate) address: SocketAddr,
    pub(crate) network: u32,
}
