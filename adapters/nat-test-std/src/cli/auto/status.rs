//! NAT status text shared by proposal diagnostics and the reachability result.
use super::client::auto_ipc::Status;
use gnunet_program_host::locale::Translations;
use std::{borrow::Cow, io};

// GNUNET_NAT_AUTO_status2string translates known statuses; the fallback is literal.
pub(super) fn text(catalog: &dyn Translations, status: Status) -> io::Result<Cow<'static, [u8]>> {
    match message(status) {
        Some(name) => catalog.gettext(Some(b"gnunet"), name).map(Cow::Owned),
        None => Ok(Cow::Borrowed(b"unknown status code")),
    }
}

fn message(status: Status) -> Option<&'static [u8]> {
    Some(match status {
        Status::SUCCESS => b"Operation Successful",
        Status::IPC_FAILURE => b"IPC failure",
        Status::INTERNAL_NETWORK_ERROR => b"Failure in network subsystem, check permissions.",
        Status::TIMEOUT => b"Encountered timeout while performing operation",
        Status::NOT_ONLINE => b"detected that we are offline",
        Status::UPNPC_NOT_FOUND => b"`upnpc` command not found",
        Status::UPNPC_FAILED => b"Failed to run `upnpc` command",
        Status::UPNPC_TIMEOUT => b"`upnpc' command took too long, process killed",
        Status::UPNPC_PORTMAP_FAILED => b"`upnpc' command failed to establish port mapping",
        Status::EXTERNAL_IP_UTILITY_NOT_FOUND => b"`external-ip' command not found",
        Status::EXTERNAL_IP_UTILITY_FAILED => b"Failed to run `external-ip` command",
        Status::EXTERNAL_IP_UTILITY_OUTPUT_INVALID => b"`external-ip' command output invalid",
        Status::EXTERNAL_IP_UTILITY_ADDRESS_INVALID => {
            b"no valid address was returned by `external-ip'"
        }
        Status::NO_VALID_IF_IP_COMBO => {
            b"Could not determine interface with internal/local network address"
        }
        Status::HELPER_NAT_SERVER_NOT_FOUND => {
            b"No functioning gnunet-helper-nat-server installation found"
        }
        Status::NAT_TEST_START_FAILED => b"NAT test could not be initialized",
        Status::NAT_TEST_TIMEOUT => b"NAT test timeout reached",
        Status::NAT_REGISTER_FAILED => b"could not register NAT",
        Status::HELPER_NAT_CLIENT_NOT_FOUND => {
            b"No working gnunet-helper-nat-client installation found"
        }
        _ => return None,
    })
}
