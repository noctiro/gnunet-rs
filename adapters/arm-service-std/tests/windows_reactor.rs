//! Native Windows child lifecycle and original managed-listener transfer.
#[cfg(windows)]
mod windows {
    use gnunet_arm_core::wire::{ArmAbi, ServiceInfo, ServiceStatus};
    use gnunet_arm_service_core::{
        ClientSlot, FrameSlot, ListenerSlot, Owner, OwnerScope, Phase, ServiceSlot,
    };
    use gnunet_arm_service_host::{
        addresses::Address,
        listeners::{Failure as ListenerFailure, ManagedListeners, Preparation},
        process::{ChildRegistry, EnvironmentSnapshot, LaunchContext, LaunchError},
        reactor::{Activity, ControlAccess, Diagnostic, Driver, Limits, State, SystemClock},
        registry::{self, Registry},
    };
    use gnunet_config::{BinaryPathCache, Configuration, ProcessEnvironment, ProjectData};
    use gnunet_service_runtime::{
        Activation, BoundListeners, LocalListenerAccess, connection::Connection,
        credentials::UnixAccess, local, service::PeerAddress,
    };
    use gnunet_service_startup::{
        CapturedStartup, ParentFailure, ReadyStatus, StopSignals, capture_from_environment,
    };
    use std::{
        error::Error,
        ffi::{OsStr, OsString},
        fs,
        future::{Future, poll_fn},
        io,
        net::Ipv4Addr,
        path::PathBuf,
        task::{Context, Poll, Waker},
        time::Duration,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;
    type Failure = Box<dyn Error>;
    const ROLE: &str = "GNUNET_ARM_NATIVE_FIXTURE";
    fn check(condition: bool, message: &'static str) -> io::Result<()> {
        if condition {
            Ok(())
        } else {
            Err(io::Error::other(message))
        }
    }
    fn core<T>(result: Result<T, gnunet_arm_service_core::Error>) -> io::Result<T> {
        result.map_err(|error| io::Error::other(format!("ARM state: {error:?}")))
    }
    struct Directory(PathBuf);
    impl Directory {
        fn new() -> io::Result<Self> {
            let mut nonce = [0; 16];
            gnunet_native::entropy::fill(&mut nonce)?;
            let name = format!("gn-arm-native-{:032x}", u128::from_be_bytes(nonce));
            let parent = std::env::temp_dir();
            gnunet_native::filesystem::Directory::open(&parent)?
                .create_private_directory(OsStr::new(&name))?;
            Ok(Self(parent.join(name)))
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _cleanup = fs::remove_dir_all(&self.0);
        }
    }
    async fn invalid_local_policy_preserves_alternative_listeners() -> Result<(), Failure> {
        let directory = Directory::new()?;
        let executable = std::env::current_exe()?;
        let image = gnunet_native::os_bytes::encode(executable.as_os_str());
        let bad = directory.0.join("invalid");
        let good = directory.0.join("valid");
        let mut config = Configuration::default();
        config.set_value(b"arm", b"START_USER_SERVICES", Some(b"YES"))?;
        config.set_value(b"arm", b"START_SYSTEM_SERVICES", Some(b"NO"))?;
        for (section, path) in [(b"bad", &bad), (b"ok!", &good)] {
            let path = gnunet_native::os_bytes::encode(path.as_os_str());
            for (key, value) in [
                (b"TYPE".as_slice(), b"SIMPLE".as_slice()),
                (b"PREFIX", image.as_ref()),
                (b"BINARY", b"gnunet-arm-native-child"),
                (b"RUN_PER_USER", b"YES"),
                (b"START_ON_DEMAND", b"YES"),
                (b"DISABLEV6", b"YES"),
                (b"UNIXPATH", path.as_ref()),
                (b"UNIX_MATCH_GID", b"YES"),
            ] {
                config.set_value(section, key, Some(value))?;
            }
        }
        config.set_value(b"bad", b"UNIX_MATCH_UID", Some(b"malformed"))?;
        config.set_value(b"bad", b"BINDTO", Some(b"127.0.0.1"))?;
        let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let tcp = port.local_addr()?;
        config.set_number(b"bad", b"PORT", u64::from(tcp.port()))?;
        let registry = Registry::from_config(
            &config,
            &ProcessEnvironment,
            &ProjectData::default(),
            &mut BinaryPathCache::new(),
            registry::Limits::default(),
        )?;
        let bad_index = registry
            .services()
            .iter()
            .position(|service| service.name == b"bad")
            .ok_or("missing service with invalid policy")?;
        let bad = gnunet_service_runtime::network::shorten_unixpath(bad.into())?.into_owned();
        let good = gnunet_service_runtime::network::shorten_unixpath(good.into())?.into_owned();
        drop(port);

        let mut managed = ManagedListeners::new(2);
        managed
            .bind_registry(&config, &registry, &ProcessEnvironment, 2)
            .await?;
        check(
            managed.preparation() == Preparation::Complete && managed.len() == 2,
            "one invalid local policy stopped independent listeners",
        )?;
        let [
            ListenerFailure::Bind {
                service,
                address: Address::Unix(path),
                error,
            },
        ] = managed.failures()
        else {
            return Err("invalid local policy did not produce one local bind diagnostic".into());
        };
        check(
            *service == bad_index
                && path == &bad
                && error.kind() == io::ErrorKind::InvalidInput
                && error
                    .get_ref()
                    .and_then(|source| source.downcast_ref::<gnunet_config::Error>())
                    .is_some_and(|error| matches!(error, gnunet_config::Error::InvalidValue))
                && !bad.try_exists()?,
            "malformed owner restriction was not rejected before binding",
        )?;
        check(
            (0..managed.len()).any(|index| managed.address(index) == Some(&Address::Tcp(tcp)))
                && gnunet_native::local_path::is_socket(&good)?,
            "valid TCP or independent AF_UNIX listener was lost",
        )?;
        Ok(())
    }
    struct Children(ChildRegistry);
    impl Drop for Children {
        fn drop(&mut self) {
            let originals: Vec<_> = self.0.children().cloned().collect();
            for original in originals {
                let _cleanup = self.0.terminate(&original, 0xffff_ff02);
            }
        }
    }
    #[derive(Clone, Copy, Debug)]
    enum StopRoute {
        Pipe,
        Program,
        ListenerWithoutReady,
        Native,
        BeforeImport,
    }
    impl StopRoute {
        fn uses_control_without_status(self) -> bool {
            matches!(self, Self::Program | Self::ListenerWithoutReady)
        }
    }
    async fn drive(
        driver: &mut Driver<'_, '_, '_, '_, '_, SystemClock>,
        stage: &'static str,
    ) -> Result<(), Failure> {
        let result = timeout(Duration::from_secs(10), driver.drive()).await;
        if let Some(diagnostic) = driver.take_diagnostic() {
            return Err(format!("{stage}: {diagnostic:?}").into());
        }
        let _activity = result.map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{stage}: {:?}", driver.counters()),
            )
        })??;
        Ok(())
    }
    async fn child(captured: CapturedStartup, activation: Activation) -> Result<(), Failure> {
        let role = std::env::var(ROLE)?;
        if matches!(role.as_str(), "program-child" | "listener-without-ready") {
            check(
                activation.len() == usize::from(role == "listener-without-ready"),
                "child received the wrong listener capabilities",
            )?;
            let mut stop = StopSignals::for_client(captured.parent_control)?;
            fs::write("control-registered", b"control registered")?;
            poll_fn(|cx| stop.poll_stop(cx)).await?;
            fs::write("cooperative-stop", b"received original control")?;
            while !std::path::Path::new("close-control").try_exists()? {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            drop(stop);
            fs::write("control-closed", b"closed original control")?;
            // Make pipe closure observable before the original process exits.
            while !std::path::Path::new("release-child").try_exists()? {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            return Ok(());
        }
        check(activation.len() == 1, "original managed listener was lost")?;
        let owner = UnixAccess {
            match_uid: true,
            match_gid: true,
        };
        let group = UnixAccess {
            match_uid: false,
            match_gid: true,
        };
        let required = if role == "group-child" { group } else { owner };
        let bound = BoundListeners::from_activation_with_access(activation, required)?;
        let listener = bound
            .listeners()
            .into_iter()
            .next()
            .ok_or("missing imported listener")?;
        let accepted = poll_fn(|cx| listener.poll_canonical_connection(cx)).await?;
        let (mut stream, peer, _) = accepted.into_parts();
        check(
            peer == PeerAddress::Unix,
            "managed local listener changed family",
        )?;
        check(
            group.allows(&stream)?,
            "inherited listener lost its original group access",
        )?;
        check(
            owner.allows(&stream)? == (role == "owner-child"),
            "inherited listener changed its original owner access",
        )?;
        let mut payload = [0; 3];
        stream.read_exact(&mut payload).await?;
        check(payload == *b"ARM", "original queued payload changed")?;
        stream.write_all(&payload).await?;
        let mut parent = captured
            .parent_control
            .ok_or("missing original supervisor")?
            .register()?;
        parent.ready.signal(ReadyStatus::AcceptRegistered).await?;
        let mut stop = StopSignals::new(Some(parent.control))?;
        poll_fn(|cx| stop.poll_stop(cx)).await?;
        fs::write("cooperative-stop", b"received original control")?;
        Ok(())
    }
    async fn parent(route: StopRoute) -> Result<(), Failure> {
        let directory = Directory::new()?;
        let executable = std::env::current_exe()?;
        let mut config = Configuration::default();
        for (key, value) in [
            (b"START_USER_SERVICES".as_slice(), b"YES".as_slice()),
            (b"START_SYSTEM_SERVICES", b"NO"),
        ] {
            config.set_value(b"arm", key, Some(value))?;
        }
        let filename = match route {
            StopRoute::Pipe | StopRoute::Program | StopRoute::ListenerWithoutReady => {
                executable.as_os_str()
            }
            StopRoute::Native | StopRoute::BeforeImport => executable
                .file_stem()
                .ok_or("missing native image basename")?,
        };
        let image = gnunet_native::os_bytes::encode(filename);
        for (key, value) in [
            (b"TYPE".as_slice(), b"SIMPLE".as_slice()),
            (b"PREFIX", image.as_ref()),
            (b"BINARY", b"gnunet-arm-native-child"),
            (b"RUN_PER_USER", b"YES"),
            (
                b"PIPECONTROL",
                match route {
                    StopRoute::Pipe | StopRoute::Program | StopRoute::ListenerWithoutReady => {
                        b"YES"
                    }
                    StopRoute::Native | StopRoute::BeforeImport => b"NO",
                },
            ),
        ] {
            config.set_value(b"native", key, Some(value))?;
        }
        if route.uses_control_without_status() {
            config.set_value(b"native", b"IMMEDIATE_START", Some(b"YES"))?;
            if matches!(route, StopRoute::Program) {
                config.set_value(b"native", b"NOARMBIND", Some(b"YES"))?;
            }
        } else {
            config.set_value(b"native", b"START_ON_DEMAND", Some(b"YES"))?;
        }
        let registry = Registry::from_config(
            &config,
            &ProcessEnvironment,
            &ProjectData::default(),
            &mut BinaryPathCache::new(),
            registry::Limits::default(),
        )?;
        check(registry.services().len() == 1, "fixture registry changed")?;
        let mut values: Vec<_> = std::env::vars_os().collect();
        let role = match route {
            StopRoute::Pipe => "owner-child",
            StopRoute::Program => "program-child",
            StopRoute::ListenerWithoutReady => "listener-without-ready",
            StopRoute::Native => "group-child",
            StopRoute::BeforeImport => "gated-child",
        };
        values.push((ROLE.into(), OsString::from(role)));
        if matches!(route, StopRoute::BeforeImport) {
            values.push((
                "GNUNET_ARM_IMPORT_GATE".into(),
                directory.0.join("import-gate").into_os_string(),
            ));
        }
        if matches!(route, StopRoute::Native | StopRoute::BeforeImport) {
            values.push((
                "pAtH".into(),
                executable
                    .parent()
                    .ok_or("missing image directory")?
                    .as_os_str()
                    .into(),
            ));
        }
        let environment =
            EnvironmentSnapshot::from_values(values, directory.0.clone(), Default::default())?;
        let mut children = Children(ChildRegistry::new(1)?);
        let mut managed = ManagedListeners::new(2);
        if !matches!(route, StopRoute::Program) {
            let access = if matches!(route, StopRoute::Native) {
                LocalListenerAccess::Group
            } else {
                LocalListenerAccess::Owner
            };
            let _bound = managed
                .bind_address(0, Address::Unix(directory.0.join("ipc")), access)
                .await?;
        }
        if matches!(route, StopRoute::BeforeImport) {
            let _second = managed
                .bind_address(
                    0,
                    Address::Tcp((Ipv4Addr::LOCALHOST, 0).into()),
                    LocalListenerAccess::Owner,
                )
                .await?;
        }
        let address = managed.address(0).cloned();
        let mut queued = match &address {
            Some(Address::Unix(path)) => {
                let mut stream = Connection::from_unix(local::Stream::connect(path).await?);
                stream.write_all(b"ARM").await?;
                Some(stream)
            }
            None if matches!(route, StopRoute::Program) => None,
            _ => return Err("local listener family changed".into()),
        };
        let specs = registry.specs();
        let mut scope = OwnerScope::new();
        let mut services = [ServiceSlot::new()];
        let mut clients = [ClientSlot::new()];
        let mut listeners: Vec<_> = (0..managed.len()).map(|_| ListenerSlot::new()).collect();
        let mut bytes = [0; 65535];
        let mut frames = [FrameSlot::new(&mut bytes)];
        let mut owner = core(Owner::new(
            &mut scope,
            &specs,
            &mut services,
            &mut clients,
            &mut listeners,
            &mut frames,
            ArmAbi::U64Align8,
        ))?;
        let control = BoundListeners::from_activation(Activation::default())?;
        let mut state = State::new(
            control,
            Limits {
                settlement_budget: if matches!(route, StopRoute::BeforeImport) {
                    1
                } else {
                    128
                },
                ..Limits::default()
            },
            &registry,
            ControlAccess::default(),
        )?;
        let mut rows = [ServiceInfo {
            name: b"",
            binary: b"",
            status: ServiceStatus::STOPPED,
            last_exit_status: 0,
            restart_at: 0,
            last_started_at: 0,
        }];
        let mut clock = SystemClock;
        {
            let mut driver = Driver::new(
                &mut owner,
                &mut managed,
                &mut children.0,
                &mut state,
                LaunchContext {
                    environment: &environment,
                },
                &mut rows,
                &mut clock,
            )?;
            if route.uses_control_without_status() {
                while !directory.0.join("control-registered").try_exists()? {
                    tokio::select! {
                        result = drive(&mut driver, "register child control") => result?,
                        () = tokio::time::sleep(Duration::from_millis(10)) => {}
                    }
                }
            } else if matches!(route, StopRoute::BeforeImport) {
                while driver.counters().spawned == 0 {
                    drive(&mut driver, "admit before listener import").await?;
                }
                driver.shutdown();
            } else {
                while driver.counters().startup_ready == 0 {
                    drive(&mut driver, "observe child startup").await?;
                }
                let mut echo = [0; 3];
                queued
                    .as_mut()
                    .ok_or("missing accept queue")?
                    .read_exact(&mut echo)
                    .await?;
                check(
                    echo == *b"ARM",
                    "queued listener transfer changed stream bytes",
                )?;
                // Cancel a real idle drive, then drop the complete temporary borrow.
                // Registry, child control, listener and stream owners stay external.
                let mut idle = false;
                for _ in 0..16 {
                    let mut future = std::pin::pin!(driver.drive());
                    match future
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                    {
                        Poll::Pending => {
                            idle = true;
                            break;
                        }
                        Poll::Ready(Ok(Activity::Progress)) => {}
                        Poll::Ready(other) => {
                            return Err(format!("unexpected idle drive: {other:?}").into());
                        }
                    }
                }
                check(idle, "original driver did not retain an idle wait")?;
            }
        }
        if matches!(route, StopRoute::BeforeImport) {
            let originals = [
                managed.id(0).ok_or("missing local managed lease")?,
                managed.id(1).ok_or("missing TCP managed lease")?,
            ];
            let mut closed = false;
            for _ in 0..128 {
                if originals.iter().all(|id| managed.descriptor(*id).is_none()) {
                    closed = true;
                    break;
                }
                let mut driver = Driver::new(
                    &mut owner,
                    &mut managed,
                    &mut children.0,
                    &mut state,
                    LaunchContext {
                        environment: &environment,
                    },
                    &mut rows,
                    &mut clock,
                )?;
                let mut drive = std::pin::pin!(driver.drive());
                if let Poll::Ready(Err(error)) =
                    drive.as_mut().poll(&mut Context::from_waker(Waker::noop()))
                {
                    return Err(error.into());
                }
            }
            check(
                closed && state.counters().term_attempts == 0,
                "managed sources were not retired before native stop",
            )?;
            // Both original endpoints must still serve the accept queues while
            // the target is blocked before provider materialization.
            let Some(Address::Unix(path)) = &address else {
                return Err("missing protected local endpoint".into());
            };
            let Some(Address::Tcp(tcp)) = managed.address(1) else {
                return Err("missing independent TCP endpoint".into());
            };
            let _retained_local = local::Stream::connect(path).await?;
            let _retained_tcp = tokio::net::TcpStream::connect(*tcp).await?;
        }
        {
            let mut driver = Driver::new(
                &mut owner,
                &mut managed,
                &mut children.0,
                &mut state,
                LaunchContext {
                    environment: &environment,
                },
                &mut rows,
                &mut clock,
            )?;
            driver.shutdown();
            if route.uses_control_without_status() {
                while !directory.0.join("cooperative-stop").try_exists()? {
                    tokio::select! {
                        result = drive(&mut driver, "deliver child stop") => result?,
                        () = tokio::time::sleep(Duration::from_millis(10)) => {}
                    }
                }
                // Close the control pipe while the original child is still live.
                fs::write(directory.0.join("close-control"), b"close child control")?;
                let receipt_required = matches!(route, StopRoute::ListenerWithoutReady);
                if !receipt_required {
                    while !directory.0.join("control-closed").try_exists()? {
                        tokio::select! {
                            result = drive(&mut driver, "close child control") => result?,
                            () = tokio::time::sleep(Duration::from_millis(10)) => {}
                        }
                    }
                }
                let wait = if receipt_required {
                    Duration::from_secs(5)
                } else {
                    Duration::from_millis(500)
                };
                let result = timeout(wait, async {
                    while driver.phase() != Phase::Closed {
                        let _activity = driver.drive().await?;
                        if let Some(diagnostic) = driver.take_diagnostic() {
                            return Ok(diagnostic);
                        }
                    }
                    Err::<Diagnostic, Failure>("child exited before release".into())
                })
                .await;
                match result {
                    Err(_) if !receipt_required => {}
                    Ok(Ok(Diagnostic::Startup(LaunchError::Io(error))))
                        if receipt_required
                            && matches!(
                                error
                                    .get_ref()
                                    .and_then(|cause| cause.downcast_ref::<ParentFailure>()),
                                Some(ParentFailure::Eof)
                            ) => {}
                    other => return Err(format!("unexpected no-receipt result: {other:?}").into()),
                }
                if let Some(Address::Unix(path)) = &address {
                    let _still_owned = local::Stream::connect(path).await?;
                }
                fs::write(directory.0.join("release-child"), b"reap original child")?;
            }
            while driver.phase() != Phase::Closed {
                drive(&mut driver, "retire supervised child").await?;
            }
            let counters = driver.counters();
            check(
                counters.spawned == 1
                    && counters.startup_ready
                        == u64::from(matches!(route, StopRoute::Pipe | StopRoute::Native))
                    && counters.term_attempts == 1
                    && counters.reaped == 1
                    && counters.preparation_retired == 0,
                "native lifecycle manufactured or lost an observation",
            )?;
        }
        check(
            directory.0.join("cooperative-stop").exists()
                == (matches!(route, StopRoute::Pipe) || route.uses_control_without_status()),
            "cooperative control was replaced by native termination",
        )?;
        check(
            children.0.pending_children() == 0 && children.0.take_reaped().is_none(),
            "original child or consuming receipt was abandoned",
        )?;
        if let Some(Address::Unix(path)) = address {
            check(
                !path.try_exists()?,
                "local endpoint outlived original listener retirement",
            )?;
        }
        Ok(())
    }
    pub fn run() -> Result<(), Failure> {
        let child_role = std::env::var_os(ROLE).is_some();
        #[expect(
            unsafe_code,
            reason = "Fresh child entry before runtime or competing native owners, receiving exclusively inherited immutable activation metadata"
        )]
        let captured = if child_role {
            // SAFETY: this is the first child ownership action before runtime.
            Some(unsafe { capture_from_environment() }?)
        } else {
            None
        };
        let (captured, activation) = match captured {
            Some(mut captured) => {
                if let Some(gate) = std::env::var_os("GNUNET_ARM_IMPORT_GATE") {
                    let until = std::time::Instant::now() + Duration::from_secs(15);
                    while !std::path::Path::new(&gate).is_file() {
                        if std::time::Instant::now() >= until {
                            return Err("private import gate expired".into());
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                let activation = captured
                    .activation
                    .take()
                    .map(|incoming| incoming.materialize().and_then(Activation::from_imported))
                    .transpose()?
                    .unwrap_or_default();
                (Some(captured), activation)
            }
            None => (None, Activation::default()),
        };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let limit = Duration::from_secs(30);
                if let Some(captured) = captured {
                    return timeout(limit, child(captured, activation))
                        .await
                        .map_err(|_| "ARM reactor fixture child timed out")?;
                }
                timeout(
                    limit,
                    invalid_local_policy_preserves_alternative_listeners(),
                )
                .await
                .map_err(|_| "ARM alternate listener fixture timed out")??;
                for route in [
                    StopRoute::Pipe,
                    StopRoute::Program,
                    StopRoute::ListenerWithoutReady,
                    StopRoute::Native,
                    StopRoute::BeforeImport,
                ] {
                    timeout(limit, parent(route))
                        .await
                        .map_err(|_| format!("ARM reactor fixture {route:?} timed out"))?
                        .map_err(|error| format!("ARM reactor fixture {route:?}: {error}"))?;
                }
                Ok(())
            })
    }
}
#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    windows::run()
}
#[cfg(not(windows))]
fn main() {}
