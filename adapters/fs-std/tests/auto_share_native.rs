//! Original indexed tree preparation, private snapshot recovery and local wire receipts.
#![cfg(all(any(unix, windows), feature = "auto-share"))]
#[path = "support/local_peer.rs"]
mod local_peer;
use gnunet_client_host::EndpointSource;
use gnunet_fs::metadata::{self, Decoded, Mode};
use gnunet_fs_host::{
    auto_share::{
        Error as ShareError, Event, ExternalState, Limits, Location, Options, Owner, ScanError,
        Stop,
    },
    durable::store::FailureKind,
    extraction::{ManualMetadata, MetadataSettings},
};
use gnunet_native::filesystem::Directory;
use gnunet_service_runtime::{clock::SystemClock, local::Stream};
use gnunet_types::AbsoluteTime;
use gnunet_wire::official::{datastore, fs as wire};
use local_peer::{Listener, Temporary};
use std::io::Write;
use std::{
    collections::HashSet,
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const WAIT: Duration = Duration::from_secs(12);

fn limits() -> Limits {
    Limits {
        stability: Duration::from_millis(1),
        minimum_scan: Duration::from_millis(2),
        maximum_scan: Duration::from_millis(4),
        operation: Duration::from_secs(8),
        lifetime: Duration::from_secs(10),
        ..Limits::default()
    }
}
fn options() -> Options {
    Options {
        disable_extractor: true,
        disable_creation_time: true,
        content_lifetime: Some(Duration::from_secs(3600)),
        ..Options::default()
    }
}

struct ExternalCatalog {
    source: PathBuf,
    path: PathBuf,
    state: ExternalState,
    _temporary: Temporary,
}

impl ExternalCatalog {
    fn new() -> Result<Self> {
        let temporary = Temporary::new()?;
        let source = temporary.0.join("source");
        fs::create_dir(&source)?;
        let path = temporary.0.join("catalog");
        let state = ExternalState::new(path.clone())?;
        Ok(Self {
            source,
            path,
            state,
            _temporary: temporary,
        })
    }

    fn open_for(&self, source: &Path) -> std::result::Result<Owner, ShareError> {
        self.open_with_limits(source, limits())
    }

    fn open_with_limits(
        &self,
        source: &Path,
        limits: Limits,
    ) -> std::result::Result<Owner, ShareError> {
        let clock = Arc::new(SystemClock);
        Owner::open_with_metadata(
            Location::External {
                source,
                state: &self.state,
            },
            EndpointSource::unix_with_clock(source.join("fs.sock"), clock.clone()),
            EndpointSource::unix_with_clock(source.join("ds.sock"), clock),
            options(),
            limits,
            Stop::default(),
            Default::default(),
        )
    }
}

#[test]
fn external_catalog_bounds_source_traversal_without_charging_the_state() -> Result {
    let case = ExternalCatalog::new()?;
    let mut limits = limits();
    limits.scan.objects = 1;
    fs::write(case.source.join("first"), b"a")?;
    fs::write(case.source.join("second"), b"b")?;
    assert!(matches!(
        case.state.initialize(&case.source, limits),
        Err(ShareError::Scan(ScanError::Limit))
    ));
    assert!(!case.path.exists());

    fs::remove_file(case.source.join("second"))?;
    case.state.initialize(&case.source, limits)?;
    drop(case.open_with_limits(&case.source, limits)?);
    assert!(case.path.join("catalog.image").is_file());
    Ok(())
}

#[test]
fn external_catalog_requires_explicit_initialization_and_one_writer() -> Result {
    let case = ExternalCatalog::new()?;
    assert!(case.open_for(&case.source).is_err());
    assert!(!case.path.exists());
    assert!(!case.source.join(".auto-share-rust").exists());

    case.state.initialize(&case.source, limits())?;
    let owner = case.open_for(&case.source)?;
    let duplicate = case.open_for(&case.source);
    assert!(matches!(
        duplicate,
        Err(ShareError::Storage(error)) if error.failure().kind == FailureKind::Locked
    ));
    drop(owner);

    drop(case.open_for(&case.source)?);
    assert!(case.path.join("catalog.image").is_file());
    assert!(fs::read_dir(&case.source)?.next().is_none());
    Ok(())
}

#[test]
fn external_catalog_refuses_wrong_source_and_overlapping_state() -> Result {
    let case = ExternalCatalog::new()?;
    let nested = case.source.join("nested-state");
    let overlapping = ExternalState::new(nested.clone())?;
    assert!(overlapping.initialize(&case.source, limits()).is_err());
    assert!(!nested.exists());

    case.state.initialize(&case.source, limits())?;
    let foreign = case.path.with_file_name("foreign-source");
    fs::create_dir(&foreign)?;
    let image = fs::read(case.path.join("catalog.image"))?;
    let journal = fs::read(case.path.join("records.wal"))?;
    assert!(case.open_for(&foreign).is_err());
    assert!(!foreign.join(".auto-share-rust").exists());
    assert_eq!(fs::read(case.path.join("catalog.image"))?, image);
    assert_eq!(fs::read(case.path.join("records.wal"))?, journal);

    drop(case.open_for(&case.source)?);
    Ok(())
}

#[cfg(unix)]
#[test]
fn external_catalog_can_traverse_an_ancestor_without_listing_access() -> Result {
    use std::os::unix::fs::PermissionsExt;

    let case = ExternalCatalog::new()?;
    let ancestor = case.path.with_file_name("traverse-only");
    let parent = ancestor.join("state-parent");
    fs::create_dir_all(&parent)?;
    let path = parent.join("catalog");
    let case = ExternalCatalog {
        state: ExternalState::new(path.clone())?,
        path,
        ..case
    };
    let permissions = fs::metadata(&ancestor)?.permissions();
    fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o100))?;
    let reopened = case
        .state
        .initialize(&case.source, limits())
        .and_then(|()| case.open_for(&case.source));
    fs::set_permissions(&ancestor, permissions)?;
    drop(reopened?);
    assert!(case.path.join("catalog.image").is_file());
    Ok(())
}

#[test]
fn external_catalog_does_not_recreate_a_missing_image() -> Result {
    let case = ExternalCatalog::new()?;
    case.state.initialize(&case.source, limits())?;
    let image = case.path.join("catalog.image");
    fs::remove_file(&image)?;
    let journal = fs::read(case.path.join("records.wal"))?;

    assert!(case.open_for(&case.source).is_err());
    assert!(case.state.initialize(&case.source, limits()).is_err());
    assert!(!image.exists());
    assert_eq!(fs::read(case.path.join("records.wal"))?, journal);
    assert!(!case.source.join(".auto-share-rust").exists());
    Ok(())
}

async fn frame(stream: &mut Stream) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0; 4];
    if stream.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    stream.read_exact(&mut header[1..]).await?;
    let length = usize::from(u16::from_be_bytes([header[0], header[1]]));
    if length < 4 {
        return Err(io::Error::other("short original frame"));
    }
    let mut bytes = vec![0; length];
    bytes[..4].copy_from_slice(&header);
    stream.read_exact(&mut bytes[4..]).await?;
    Ok(Some(bytes))
}
async fn indexes(listener: &Listener, expected: &HashSet<[u8; 64]>) -> Result {
    let mut seen = HashSet::new();
    for _ in expected {
        let (mut stream, _) = listener.accept().await?;
        let bytes = frame(&mut stream)
            .await?
            .ok_or("missing original index request")?;
        let wire::Request::IndexStart {
            device,
            inode,
            file_id,
            filename,
        } = wire::Request::decode(&bytes)?
        else {
            return Err("expected original INDEX_START".into());
        };
        assert_eq!((device, inode), (0, 0));
        assert!(expected.contains(&file_id));
        assert!(seen.insert(file_id));
        assert!(!filename.is_empty());
        let mut response = [0; 4];
        let used = wire::Response::IndexStarted.encode(&mut response)?;
        stream.write_all(&response[..used]).await?;
        assert!(frame(&mut stream).await?.is_none());
    }
    assert_eq!(&seen, expected);
    Ok(())
}
async fn puts(listener: &Listener, expected: &HashSet<[u8; 64]>, tasks: usize) -> Result<usize> {
    let mut indexed = HashSet::new();
    let mut count = 0;
    for task in 0..tasks {
        let (mut stream, _) = listener.accept().await?;
        let start = count;
        while let Some(bytes) = frame(&mut stream).await? {
            let datastore::Request::Put(data) = datastore::Request::decode(&bytes)? else {
                return Err("expected actual PUT".into());
            };
            if task != 0 {
                assert_eq!(data.kind, 9);
            } else if data.kind == 6 {
                assert_eq!(data.value.len(), 72);
                let id: [u8; 64] = data.value[..64].try_into()?;
                assert!(expected.contains(&id));
                assert_eq!(&data.value[64..], &[0; 8]);
                assert!(indexed.insert(id));
            } else {
                assert!(matches!(data.kind, 1 | 2));
            }
            assert!(!data.value.is_empty());
            let mut response = [0; 32];
            let used = datastore::Response::Status(datastore::Status {
                code: 1,
                min_expiration: AbsoluteTime::NEVER,
                message: None,
            })
            .encode(&mut response)?;
            stream.write_all(&response[..used]).await?;
            count += 1;
        }
        assert!(count > start);
    }
    assert_eq!(&indexed, expected);
    Ok(count)
}
async fn quiet(listener: &Listener) -> Result {
    assert!(
        timeout(Duration::from_millis(40), listener.accept())
            .await
            .is_err()
    );
    Ok(())
}

struct SingleFile {
    owner: Owner,
    fs: Listener,
    datastore: Listener,
    state: PathBuf,
    _temporary: Temporary,
}

impl SingleFile {
    async fn new(stop: Stop) -> Result<Self> {
        let temporary = Temporary::new()?;
        let parent = Directory::open(&temporary.0)?;
        drop(parent.create_private_directory("source".as_ref())?);
        let source = temporary.0.join("source");
        fs::write(source.join("one.txt"), b"original indexed source")?;
        let fs_path = temporary.0.join("fs.sock");
        let ds_path = temporary.0.join("ds.sock");
        let fs = Listener::bind(&fs_path).await?;
        let datastore = Listener::bind(&ds_path).await?;
        let clock = Arc::new(SystemClock);
        let owner = Owner::open(
            &source,
            EndpointSource::unix_with_clock(fs_path, clock.clone()),
            EndpointSource::unix_with_clock(ds_path, clock),
            options(),
            limits(),
            stop,
        )?;
        Ok(Self {
            owner,
            fs,
            datastore,
            state: source.join(".auto-share-rust"),
            _temporary: temporary,
        })
    }

    async fn expect_no_submission(&self) -> Result {
        tokio::try_join!(quiet(&self.fs), quiet(&self.datastore))?;
        Ok(())
    }
}

#[test]
fn replaced_live_catalog_refuses_new_intent_without_overwriting_the_foreign_image() -> Result {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut case = SingleFile::new(Stop::default()).await?;
            let state = &case.state;
            let image = state.join("catalog.image");
            let bytes = fs::read(&image)?;
            fs::rename(&image, state.join("held-image"))?;
            let mut foreign =
                Directory::open(state)?.create_private_file("catalog.image".as_ref())?;
            foreign.write_all(&bytes)?;
            foreign.sync_all()?;
            let failed = timeout(WAIT, case.owner.run(|_| {}))
                .await?
                .err()
                .ok_or("replaced catalog admitted new intent")?;
            assert!(failed.cause.is_some());
            assert_eq!(case.owner.catalog_directory_sync(), None);
            assert_eq!((failed.report.prepared, failed.report.published), (0, 0));
            assert_eq!(fs::read(&image)?, bytes);
            assert_eq!(fs::read(state.join("held-image"))?, bytes);
            assert!(!state.join("catalog.next").exists());
            case.expect_no_submission().await
        })
}

#[test]
fn changed_catalog_after_preparation_refuses_original_task_admission() -> Result {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut case = SingleFile::new(Stop::default()).await?;
            let state = &case.state;
            let replacement = b"independent change";
            let mut mutation = None;
            let failed = timeout(
                WAIT,
                case.owner.run(|event| {
                    if mutation.is_none() && matches!(event, Event::Prepared { .. }) {
                        mutation = Some((|| -> io::Result<()> {
                            let mut file = Directory::open(state)?
                                .open_file_for_update("catalog.image".as_ref())?;
                            file.set_len(0)?;
                            file.write_all(replacement)?;
                            file.sync_all()
                        })());
                    }
                }),
            )
            .await?
            .err()
            .ok_or("changed catalog admitted a prepared publication")?;
            mutation.ok_or("prepared catalog was not exercised")??;
            assert!(failed.cause.is_some());
            assert_eq!((failed.report.prepared, failed.report.published), (1, 0));
            assert_eq!(case.owner.catalog_directory_sync(), None);
            assert_eq!(fs::read(state.join("catalog.image"))?, replacement);
            assert!(!state.join("catalog.next").exists());
            case.expect_no_submission().await
        })
}

// Unix permits renaming a directory while the parked tasks hold its children open.
#[cfg(unix)]
#[test]
fn replaced_prepared_group_cannot_submit_index_or_put() -> Result {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let stop = Stop::default();
            let mut case = SingleFile::new(stop.clone()).await?;
            let state = &case.state;
            let mut replacement = None;
            let run = timeout(
                WAIT,
                case.owner.run(|event| {
                    if let Event::Prepared { version, .. } = event {
                        let name = format!("version-{version:016x}");
                        let swapped = (|| -> io::Result<PathBuf> {
                            fs::rename(state.join(&name), state.join("displaced-group"))?;
                            drop(Directory::open(state)?.create_private_directory(name.as_ref())?);
                            Ok(state.join(name))
                        })();
                        if swapped.is_err() {
                            stop.request();
                        }
                        replacement = Some(swapped);
                    }
                }),
            )
            .await?;
            let selected = replacement.ok_or("original group was never prepared")??;
            let failed = run.err().ok_or("replaced group was accepted")?;
            assert!(matches!(
                failed.cause,
                Some(gnunet_fs_host::auto_share::Error::Binding(
                    "original version directory changed"
                ))
            ));
            assert_eq!((failed.report.prepared, failed.report.published), (1, 0));
            assert!(fs::read_dir(selected)?.next().is_none());
            assert!(state.join("displaced-group/content/records.wal").is_file());
            case.expect_no_submission().await
        })
}

#[test]
fn prepared_nested_tree_reopens_publishes_original_objects_and_never_replays_complete_work()
-> Result {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let temporary = Temporary::new()?;
            let parent = Directory::open(&temporary.0)?;
            drop(parent.create_private_directory("source".as_ref())?);
            let source = temporary.0.join("source");
            #[cfg(windows)]
            fs::write(
                source.join(".AUTO-SHARE"),
                b"private native state must not be published",
            )?;
            fs::create_dir_all(source.join("album/deeper"))?;
            let first = b"first actual original indexed file";
            let second = b"second actual original indexed file";
            fs::write(source.join("album/one.txt"), first)?;
            fs::write(source.join("album/deeper/snow-雪.bin"), second)?;
            let expected = HashSet::from([
                gnunet_crypto::hash512(first),
                gnunet_crypto::hash512(second),
            ]);
            let fs_path = temporary.0.join("fs.sock");
            let ds_path = temporary.0.join("ds.sock");
            let fs_listener = Listener::bind(&fs_path).await?;
            let ds_listener = Listener::bind(&ds_path).await?;
            let clock = Arc::new(SystemClock);
            let fs = EndpointSource::unix_with_clock(fs_path, clock.clone());
            let ds = EndpointSource::unix_with_clock(ds_path, clock);
            let options = Options {
                disable_extractor: false,
                ..options()
            };
            let mut original_limits = limits();
            let extraction_limit = 2;
            original_limits.preparation.metadata.max_metadata_items = extraction_limit;
            let mut annotations = ManualMetadata::default();
            annotations.push(b"title:Original album")?;
            annotations.push(b"comment:Prepared before restart")?;
            annotations.push(b"description:Publish from the saved plan")?;
            let stop = Stop::default();
            let mut owner = Owner::open_with_metadata(
                Location::Inline(&source),
                fs.duplicate()?,
                ds.duplicate()?,
                options,
                original_limits,
                stop.clone(),
                MetadataSettings::default().with_manual(annotations),
            )?;
            let mut group = None;
            let prepared = timeout(
                WAIT,
                owner.run(|event| match event {
                    Event::Prepared { version, tasks, .. } => {
                        group = Some((version, tasks));
                        stop.request()
                    }
                    Event::Failed { .. } | Event::Blocked { .. } => stop.request(),
                    _ => {}
                }),
            )
            .await
            .map_err(|error| format!("initial tree preparation: {error}"))??;
            assert_eq!(
                (
                    prepared.prepared,
                    prepared.published,
                    prepared.failures,
                    prepared.blocked
                ),
                (1, 0, 0, 0)
            );
            let (version, task_count) = group.ok_or("missing prepared version")?;
            assert!(
                task_count > 1,
                "the fixture must include prepared KSK tasks"
            );
            let source_barrier = Directory::open(&source)?.sync()?;
            let state = source.join(".auto-share-rust");
            let state_barrier = Directory::open(&state)?.sync()?;
            assert_eq!(
                owner.catalog_directory_sync(),
                Some(source_barrier.combine(state_barrier))
            );
            quiet(&fs_listener).await?;
            quiet(&ds_listener).await?;
            drop(owner);

            let mut grew_after_extraction = false;
            for entry in fs::read_dir(state.join(format!("version-{version:016x}")))? {
                let entry = entry?;
                if !entry
                    .file_name()
                    .as_encoded_bytes()
                    .starts_with(b"metadata-")
                {
                    continue;
                }
                let bytes = fs::read(entry.path())?;
                let Decoded::Present(archive) =
                    metadata::decode_uncompressed(&bytes, Default::default(), Mode::Strict)?
                else {
                    return Err("missing v2 metadata".into());
                };
                grew_after_extraction |= archive.items().count() > extraction_limit;
            }
            assert!(grew_after_extraction);

            let stop = Stop::default();
            // These limits govern future preparations. Reopening the old
            // group must use the plan and URI limits from its own manifests.
            let mut restart = original_limits;
            restart.publication.plan.max_puts = 1;
            restart.publication.plan.ublock.uri.max_keywords = 1;
            restart.publication.plan.ublock.uri.max_input_bytes = 64;
            let mut owner = Owner::open(
                &source,
                fs.duplicate()?,
                ds.duplicate()?,
                options,
                restart,
                stop.clone(),
            )?;
            assert_eq!(owner.catalog_directory_sync(), None);
            let work = owner.run(|event| match event {
                Event::Published { .. } | Event::Failed { .. } | Event::Blocked { .. } => {
                    stop.request()
                }
                _ => {}
            });
            let peers = async {
                tokio::try_join!(
                    indexes(&fs_listener, &expected),
                    puts(&ds_listener, &expected, task_count)
                )
            };
            let (published, (_, count)) = timeout(WAIT, async {
                tokio::try_join!(
                    async {
                        let report = work.await?;
                        if report.failures != 0 || report.blocked != 0 {
                            return Err(
                                format!("reopened tree failed to publish: {report:?}").into()
                            );
                        }
                        Ok::<_, Box<dyn std::error::Error>>(report)
                    },
                    peers
                )
            })
            .await
            .map_err(|error| format!("reopened tree publication: {error}"))??;
            assert_eq!(
                (
                    published.prepared,
                    published.published,
                    published.failures,
                    published.blocked
                ),
                (0, 1, 0, 0)
            );
            assert!(count > expected.len());
            drop(owner);

            let stop = Stop::default();
            let mut owner = Owner::open(
                &source,
                fs.duplicate()?,
                ds.duplicate()?,
                options,
                limits(),
                stop.clone(),
            )?;
            let restored = timeout(
                WAIT,
                owner.run(|event| match event {
                    Event::Scanned { .. } | Event::Failed { .. } | Event::Blocked { .. } => {
                        stop.request()
                    }
                    _ => {}
                }),
            )
            .await??;
            assert_eq!(
                (
                    restored.prepared,
                    restored.published,
                    restored.failures,
                    restored.blocked
                ),
                (0, 0, 0, 0)
            );
            assert!(restored.scans > 0);
            quiet(&fs_listener).await?;
            quiet(&ds_listener).await?;
            Ok(())
        })
}
