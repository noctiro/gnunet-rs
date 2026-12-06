use crate::*;
use config::{PEERS_LISTENING, PEERS_OUTBOUND_TCP};

#[cfg(unix)]
mod gns;

fn bytes(value: &str) -> GnBytes {
    GnBytes {
        data: value.as_ptr(),
        len: value.len(),
    }
}

pub(super) const SENTINEL: GnNodeListener = GnNodeListener {
    transport: 0,
    family: 0,
    port: 0,
    scope_id: 0,
    flow_info: 0,
    address: [u8::MAX; 16],
};

#[expect(
    unsafe_code,
    reason = "The test owns the output storage loaned to C ABI"
)]
pub(super) fn listener_inventory(
    node: &GnNode,
    count: usize,
) -> Result<Vec<GnNodeListener>, Box<dyn std::error::Error>> {
    let mut rows = vec![SENTINEL; count];
    let out = if rows.is_empty() {
        ptr::null_mut()
    } else {
        rows.as_mut_ptr()
    };
    // SAFETY: the live handle and complete independent output extent are lent.
    if unsafe { gnunet_node_listeners(node, out, rows.len()) } != OK {
        return Err("SDK did not copy the listener inventory".into());
    }
    Ok(rows)
}

#[test]
#[expect(
    unsafe_code,
    reason = "The test owns the strings loaned to the ABI decoder"
)]
fn listening_bind_fields_are_independent() -> Result<(), Box<dyn std::error::Error>> {
    let directory = std::env::current_dir()?;
    let directory = directory.to_str().ok_or("SDK fixture directory encoding")?;
    for (tcp, udp4, udp6, accepted) in [
        ("127.0.0.1:0", "", "", true),
        ("[::1]:0", "", "", true),
        ("", "127.0.0.1:0", "", true),
        ("", "", "[::1]:0", true),
        ("", "127.0.0.1:0", "[::1]:0", true),
        ("[::1]:0", "127.0.0.1:0", "[::1]:0", true),
        ("", "", "[::ffff:127.0.0.1]:0", false),
        ("", "[::1]:0", "[::1]:0", false),
        ("", "127.0.0.1:0", "127.0.0.1:0", false),
    ] {
        let options = GnNodeOptions {
            state_dir: bytes(directory),
            ipc_dir: bytes(directory),
            tcp_bind: bytes(tcp),
            udp4_bind: bytes(udp4),
            udp6_bind: bytes(udp6),
            peer_mode: PEERS_LISTENING,
            startup_timeout_ms: 5000,
            drain_timeout_ms: 1000,
            ..GnNodeOptions::default()
        };
        // SAFETY: every nonempty field borrows its live input in this scope.
        let parsed = unsafe { config::Options::read(&options) };
        assert_eq!(
            parsed.is_some(),
            accepted,
            "binds: {tcp:?}, {udp4:?}, {udp6:?}"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
#[expect(
    unsafe_code,
    reason = "The test owns the strings loaned to the ABI decoder"
)]
fn listening_accepts_configured_listener_without_abi_binds()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let root = directory
        .path()
        .to_str()
        .ok_or("SDK fixture directory encoding")?;
    let config = directory.path().join("gnunet.conf");
    let config_path = config.to_str().ok_or("SDK fixture config encoding")?;
    let mut options = GnNodeOptions {
        state_dir: bytes(root),
        ipc_dir: bytes(root),
        peer_mode: PEERS_LISTENING,
        startup_timeout_ms: 5000,
        drain_timeout_ms: 1000,
        ..GnNodeOptions::default()
    };
    // SAFETY: every nonempty field borrows its live input in this scope.
    let empty = unsafe { config::Options::read(&options) }.ok_or("empty binds rejected by ABI")?;
    assert!(empty.prepare().is_err());

    options.config_file = bytes(config_path);
    for carrier in ["communicator-tcp", "communicator-udp", "communicator-quic"] {
        std::fs::write(&config, format!("[{carrier}]\nBINDTO = [::1]:0\n"))?;
        // SAFETY: the optional configuration path also borrows a live input.
        let node = unsafe { config::Options::read(&options) }
            .ok_or("configured listener rejected by ABI")?
            .prepare()?;
        assert_eq!(
            node.configuration()
                .get(b"communicator-tcp", b"BINDTO")
                .is_some(),
            carrier == "communicator-tcp",
        );
    }
    Ok(())
}

#[test]
#[expect(
    unsafe_code,
    reason = "The test owns the FFI inputs, result storage and null sentinels"
)]
fn invalid_peer_selection_never_transfers_a_handle() {
    for (mode, tcp, udp4) in [
        (PEERS_LISTENING, "not a numeric bind", ""),
        (PEERS_OUTBOUND_TCP, "127.0.0.1:0", ""),
        (0, "", ""),
    ] {
        let mut handle = ptr::dangling_mut();
        let options = GnNodeOptions {
            state_dir: bytes("/private/state"),
            ipc_dir: bytes("/private/ipc"),
            tcp_bind: bytes(tcp),
            udp4_bind: bytes(udp4),
            peer_mode: mode,
            startup_timeout_ms: 5000,
            drain_timeout_ms: 1000,
            ..GnNodeOptions::default()
        };
        // SAFETY: options borrows string literals and handle is a separate output.
        let result = unsafe { gnunet_node_start(&options, &mut handle) };
        assert_eq!(result, INVALID, "peer mode {mode}");
        assert!(handle.is_null(), "peer mode {mode}");
    }
}

#[cfg(unix)]
#[test]
fn sdk_worker_reports_readiness_and_joins_the_original_node()
-> Result<(), Box<dyn std::error::Error>> {
    run_worker(PEERS_LISTENING)
}

#[cfg(unix)]
#[test]
fn ordinary_sdk_worker_can_start_without_peer_listeners() -> Result<(), Box<dyn std::error::Error>>
{
    run_worker(PEERS_OUTBOUND_TCP)
}

#[cfg(unix)]
#[test]
#[expect(
    unsafe_code,
    reason = "The fixture owns the path strings loaned to the ABI decoder"
)]
fn outbound_sdk_rejects_the_independent_ip_dhtu_listener() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = gnunet_test_fixtures::private_directory()?;
    let root = directory
        .path()
        .to_str()
        .ok_or("SDK fixture directory encoding")?;
    let config = directory.path().join("gnunet.conf");
    std::fs::write(&config, "[dhtu-ip]\nENABLED = YES\n")?;
    let options = GnNodeOptions {
        state_dir: bytes(root),
        ipc_dir: bytes(root),
        config_file: bytes(config.to_str().ok_or("SDK fixture config encoding")?),
        peer_mode: PEERS_OUTBOUND_TCP,
        startup_timeout_ms: 5000,
        drain_timeout_ms: 1000,
        ..GnNodeOptions::default()
    };
    // SAFETY: the options borrow live path strings through decoding.
    let options = unsafe { config::Options::read(&options) }.ok_or("outbound options rejected")?;
    let error = options
        .prepare()
        .err()
        .ok_or("outbound SDK enabled IP DHTU")?;
    assert!(error.to_string().contains("direct-IP DHTU"));
    Ok(())
}

#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "The test exclusively owns its original ABI handle and local output slots"
)]
fn run_worker(peer_mode: u32) -> Result<(), Box<dyn std::error::Error>> {
    use readiness::Transport;
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        time::{Duration, Instant},
    };

    struct Private(std::path::PathBuf);
    impl Drop for Private {
        fn drop(&mut self) {
            let _cleanup = fs::remove_dir_all(&self.0);
        }
    }
    struct Handle(*mut GnNode);
    #[expect(
        unsafe_code,
        reason = "The fixture owns exactly one transferred SDK handle"
    )]
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: no other owner or concurrent operation exists after fixture scope.
            unsafe {
                gnunet_node_destroy(self.0);
            }
        }
    }

    let parent = if cfg!(target_os = "macos") {
        "/private/tmp".into()
    } else {
        std::env::temp_dir()
    };
    let namespace = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let root = parent.join(format!("gn-sdk-{}-{namespace:x}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    let root = Private(root);
    let config = root.0.join("gnunet.conf");
    let listening = peer_mode == PEERS_LISTENING;
    let configuration = format!(
        concat!(
            "[nat]\nUSE_STUN = NO\nENABLE_UPNP = NO\n",
            "[nse]\nWORKBITS = 0\n",
            "[communicator-tcp]\nBINDTO = 127.0.0.1:0\n",
            "[communicator-udp]\nBINDTO = 127.0.0.1:0\nDISABLE_BROADCAST = YES\n",
            "[communicator-quic]\nBINDTO = 127.0.0.1:0\n",
            "[communicator-http3]\nBINDTO = 127.0.0.1:0\n",
            "[communicator-unix]\nUNIXPATH = {}\n",
        ),
        root.0.join("datagram").display(),
    );
    let binds = if listening { "127.0.0.1:0" } else { "" };
    fs::write(&config, configuration)?;
    let directory = root.0.to_str().ok_or("SDK fixture directory encoding")?;
    let config = config.to_str().ok_or("SDK fixture config encoding")?;
    let options = GnNodeOptions {
        state_dir: bytes(directory),
        ipc_dir: bytes(directory),
        config_file: bytes(config),
        tcp_bind: bytes(binds),
        udp4_bind: bytes(binds),
        peer_mode,
        startup_timeout_ms: 5000,
        drain_timeout_ms: 1000,
        ..GnNodeOptions::default()
    };
    let mut raw = ptr::null_mut();
    // SAFETY: fields borrow live fixture strings. raw is the separate output.
    let status = unsafe { gnunet_node_start(&options, &mut raw) };
    if status != OK || raw.is_null() {
        return Err("SDK did not supply a worker".into());
    }
    let handle = Handle(raw);
    // SAFETY: the fixture retains this original live handle throughout the call.
    if unsafe { gnunet_node_notify_network_change(handle.0) } != OK {
        return Err("SDK did not accept the starting worker's network notice".into());
    }
    // SAFETY: each range and the original handle are valid for both calls.
    unsafe {
        if gnunet_node_set_dns_servers(handle.0, bytes("0.0.0.0:53")) != INVALID
            || gnunet_node_set_dns_servers(handle.0, bytes("127.0.0.1:1053")) != OK
        {
            return Err("SDK did not validate the upstream snapshot".into());
        }
    }

    let mut initial = None;
    for expected in [1, 3] {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let mut snapshot = GnNodeSnapshot::default();
            // SAFETY: the fixture retains the handle and writable snapshot for the call.
            if unsafe { gnunet_node_snapshot(handle.0, &mut snapshot) } != OK {
                return Err("SDK did not supply a snapshot".into());
            }
            if snapshot.phase == 4 {
                let mut error = [0; 4096];
                // SAFETY: live handle and independent fixed output buffer of the stated size.
                let size = unsafe { gnunet_node_error(handle.0, error.as_mut_ptr(), error.len()) };
                return Err(String::from_utf8_lossy(&error[..size.min(error.len())])
                    .into_owned()
                    .into());
            }
            if snapshot.phase == expected {
                // SAFETY: the fixture owns this original handle until destruction.
                let inventory = listener_inventory(unsafe { &*handle.0 }, snapshot.listener_count)?;
                let transports = [
                    Transport::Tcp,
                    Transport::Udp,
                    Transport::Quic,
                    Transport::Http3,
                ];
                let mut octets = [0; 16];
                octets[..4].copy_from_slice(&[127, 0, 0, 1]);
                if snapshot.has_ready != 1
                    || (snapshot.unix_mtu != 0) != listening
                    || if listening {
                        inventory.len() != transports.len()
                            || inventory.iter().zip(transports).any(|(row, transport)| {
                                row.transport != transport as u8
                                    || row.port == 0
                                    || row.family != 4
                                    || row.address != octets
                                    || row.scope_id != 0
                                    || row.flow_info != 0
                            })
                            || inventory[2].port == inventory[3].port
                    } else {
                        !inventory.is_empty()
                    }
                {
                    return Err("SDK did not retain actual readiness".into());
                }
                if let Some(initial) = &initial {
                    assert_eq!(initial, &(snapshot.peer, snapshot.unix_mtu, inventory));
                } else {
                    initial = Some((snapshot.peer, snapshot.unix_mtu, inventory));
                }
                break;
            }
            if Instant::now() >= deadline {
                return Err("SDK snapshot deadline".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        // SAFETY: stop keeps this handle valid, including after worker retirement.
        if unsafe { gnunet_node_notify_network_change(handle.0) } != OK {
            return Err("SDK did not accept a network notice on the live handle".into());
        }
        if expected == 1 {
            // SAFETY: the live handle accepts an empty snapshot without borrowing bytes.
            if unsafe { gnunet_node_set_dns_servers(handle.0, GnBytes::default()) } != OK {
                return Err("SDK did not accept upstream revocation".into());
            }
            // SAFETY: the same original handle remains live. Stop retains ownership.
            if unsafe { gnunet_node_stop(handle.0) } != OK {
                return Err("SDK did not accept stop".into());
            }
        }
    }
    drop(handle);
    for endpoint in ["transport", "nse", "dht", "cadet", "datagram"] {
        if root.0.join(endpoint).try_exists()? {
            return Err(format!("SDK left the original {endpoint} listener open").into());
        }
    }
    Ok(())
}
