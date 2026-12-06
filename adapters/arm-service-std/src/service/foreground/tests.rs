use super::{Failure, Inputs, run};
use crate::service::{readiness::Readiness, reporting::Reports, settings::Settings};
use gnunet_arm_core::wire::{ArmAbi, Request, ResultCode, ResultReply, WireId};
use gnunet_config::Configuration;
use gnunet_program_host::{logging::Logger, shared_clock::SharedClock};
use gnunet_service_runtime::BoundListeners;
use std::{
    fs::{self, DirBuilder, Permissions},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, PermissionsExt},
    },
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

struct PrivateDirectory(PathBuf);

impl PrivateDirectory {
    fn new() -> Result<Self, Failure> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "arm-stop-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for PrivateDirectory {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

struct NoDaemonParent;

impl Readiness for NoDaemonParent {
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Failure>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn wire_self_stop_reaps_a_child_that_ignores_term() -> Result<(), Failure> {
    let directory = PrivateDirectory::new()?;
    let socket = directory.0.join("arm.sock");
    let child = directory.0.join("hold");
    let child_ready = child.with_extension("ready");
    fs::write(
        &child,
        b"#!/bin/sh\nsleeper=$(command -v sleep) || exit 1\ntrap '' TERM\n: > \"$0.ready\"\nexec \"$sleeper\" 15\n",
    )?;
    fs::set_permissions(&child, Permissions::from_mode(0o700))?;
    let helper = std::env::var_os("GNUNET_TEST_ARM_SPAWN_HELPER")
        .ok_or("set GNUNET_TEST_ARM_SPAWN_HELPER to the built ARM helper")?;
    let mut config = Configuration::default();
    for (section, key, value) in [
        (
            b"arm".as_slice(),
            b"UNIXPATH".as_slice(),
            socket.as_os_str().as_bytes(),
        ),
        (b"arm", b"START_USER_SERVICES", b"YES"),
        (b"arm", b"START_SYSTEM_SERVICES", b"NO"),
        (b"arm-rust", b"SPAWN_HELPER", helper.as_bytes()),
        (b"arm-rust", b"ABI", b"align8"),
        (b"arm-rust", b"SETTLEMENT_BUDGET", b"1"),
        (b"arm-rust", b"SHUTDOWN_GRACE", b"200 ms"),
        (b"arm-rust", b"KILL_GRACE", b"2 s"),
        (b"hold", b"BINARY", child.as_os_str().as_bytes()),
        (b"hold", b"TYPE", b"SIMPLE"),
        (b"hold", b"PREFIX", child.as_os_str().as_bytes()),
        (b"hold", b"RUN_PER_USER", b"YES"),
        (b"hold", b"IMMEDIATE_START", b"YES"),
        (b"hold", b"NOARMBIND", b"YES"),
    ] {
        config.set_value(section, key, Some(value))?;
    }
    let settings = Settings::read(&config)?;
    let bound =
        BoundListeners::bind_configured(&config, b"arm", settings.local_listener_access()).await?;
    let clock = SharedClock::native(16)?;
    let mut logger = Logger::new(b"arm", std::process::id(), false)?;
    let reports = Reports::new(&mut logger, &clock);
    let mut ready = NoDaemonParent;
    let arm = run(Inputs {
        bound,
        parent: None,
        settings,
        config: &config,
        clock: &clock,
        reports: &reports,
        ready: &mut ready,
    });
    let client = async {
        while !child_ready.try_exists()? {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mut requester = UnixStream::connect(socket).await?;
        let id = WireId(1);
        let request = Request::Stop {
            reserved: 0,
            id,
            service: b"ARM",
        };
        let mut bytes = vec![0; request.encoded_len()?];
        request.encode(&mut bytes)?;
        requester.write_all(&bytes).await?;
        let abi = ArmAbi::U64Align8;
        bytes.resize(abi.result_bytes(), 0);
        requester.read_exact(&mut bytes).await?;
        let reply = ResultReply::decode(abi, &bytes)?;
        if reply.result != ResultCode::STOPPING || reply.id != id {
            return Err("ARM did not acknowledge STOP".into());
        }
        if requester.read(&mut [0; 1]).await? != 0 {
            return Err("ARM did not close the persisted STOP requester after reaping".into());
        }
        Ok(())
    };
    // The child outlives this check unless ARM escalates its own wire STOP.
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(arm, client)?;
        Ok(())
    })
    .await?
}
