//! Names used by the installed communicator and its native configuration.
use crate::Profile;

pub(crate) const fn section(profile: Profile) -> &'static [u8] {
    match profile {
        Profile::Raw => b"communicator-quic",
        Profile::Http3 => b"communicator-http3",
    }
}
