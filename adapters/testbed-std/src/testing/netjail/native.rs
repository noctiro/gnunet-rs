//! Linux mechanisms for provisioning an original private TESTING topology.

mod namespace;
mod nat;
mod route;

pub(super) use namespace::PrivateNetworkNamespace;
pub use namespace::enter_fixture_user_namespace;
pub(super) use nat::enable_ipv4_masquerade;
pub(super) use route::{Ipv4Prefix, LinkName, RouteSocket};
