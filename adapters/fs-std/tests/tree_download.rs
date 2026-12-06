//! Recursive extraction over authenticated blocks and private native lookups.
//! A missing endpoint detects unexpected cache or inline misses.
#![cfg(all(any(unix, windows), feature = "service"))]
use gnunet_fs::{
    Content, Namespace, Uri,
    content::{BLOCK_BYTES, EncodedNode},
    directory as dir,
    metadata::{self as md, Compression, Format, Item},
};
use gnunet_fs_codec::Compressor;
use gnunet_fs_host::{
    BlockSink, Buffers, Control, IncompleteOutput, Insert, Limits, OWNER_MARKER_NAME, OutputDir,
    Repository,
    ipc::EndpointSource,
    network::{
        DownloadContent, DownloadOptions, DownloadRequest, range,
        tree_download::{IndexedDestination, TreeDownloadOptions},
    },
};
use gnunet_types::AbsoluteTime;
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::time::{Instant, timeout};
#[path = "support/local_peer.rs"]
mod local_peer;
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
struct Temporary(PathBuf);
impl Temporary {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "gnunet-fs-tree-download-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}
fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}
fn options(source: &EndpointSource) -> Result<TreeDownloadOptions, gnunet_types::Error> {
    Ok(TreeDownloadOptions::new(DownloadOptions {
        anonymity: 0,
        local_only: true,
        ..DownloadOptions::new(AbsoluteTime::from_micros(
            source.clock().sample()?.now.as_micros() + 2_000_000,
        ))
    }))
}
fn metadata(items: &[Item<'_>]) -> TestResult<Vec<u8>> {
    let mut order = vec![0; items.len()];
    let mut plain = vec![0; 32 * 1024];
    let mut coded = vec![0; 32 * 1024];
    let plan = md::plan(
        items,
        &mut order,
        &mut plain,
        &mut coded,
        &mut Compressor::new(),
        md::Limits::default(),
        md::Options {
            compression: Compression::Never,
            ..md::Options::default()
        },
    )?;
    let mut bytes = vec![0; plan.report().wire_bytes];
    plan.write(&mut bytes)?;
    Ok(bytes)
}
fn entry_metadata(name: &[u8], directory: bool, hint: Option<&[u8]>) -> TestResult<Vec<u8>> {
    let mut items = vec![Item {
        kind: 180,
        format: Format::CString,
        data: name,
        plugin: Some(b"tree-download-test\0"),
        mime: Some(b"text/plain\0"),
    }];
    if directory {
        items.push(dir::MIME_ITEM);
    }
    if let Some(data) = hint {
        items.push(full_data(data));
    }
    metadata(&items)
}
fn full_data(data: &[u8]) -> Item<'_> {
    Item {
        kind: 174,
        format: Format::Binary,
        data,
        plugin: None,
        mime: None,
    }
}
fn directory_bytes(entries: &[(Content, Vec<u8>)]) -> TestResult<Vec<u8>> {
    let entries: Vec<_> = entries
        .iter()
        .map(|(content, metadata)| (content.uri(), metadata.as_slice()))
        .collect();
    directory_with_uris(&entries)
}
fn directory_with_uris(entries: &[(Uri<'_>, &[u8])]) -> TestResult<Vec<u8>> {
    let root_bytes = metadata(&[dir::MIME_ITEM])?;
    let root = dir::PreparedMetadata::validate(
        &root_bytes,
        &mut [],
        &mut md::NoCodec,
        md::Limits::default(),
    )?;
    let mut prefixes: Vec<_> = entries
        .iter()
        .map(|(uri, _)| Ok(vec![0; dir::PreparedEntry::prefix_bytes(*uri)?]))
        .collect::<Result<_, dir::Error>>()?;
    let mut records = Vec::new();
    for ((uri, bytes), prefix) in entries.iter().zip(&mut prefixes) {
        let metadata = dir::PreparedMetadata::validate(
            bytes,
            &mut [],
            &mut md::NoCodec,
            md::Limits::default(),
        )?;
        records.push(dir::PreparedEntry::prepare(*uri, metadata, prefix)?);
    }
    let mut placements = vec![dir::Placement::default(); records.len()];
    let plan = dir::plan(
        root,
        &records,
        &mut placements,
        dir::BuildOptions::default(),
    )?;
    let mut bytes = vec![0; usize::try_from(plan.report().wire_bytes)?];
    plan.write(&mut bytes)?;
    Ok(bytes)
}
fn publish(buffers: &mut Buffers, bytes: &[u8], sink: &mut impl BlockSink) -> TestResult<Content> {
    Ok(buffers
        .publish(
            &mut io::Cursor::new(bytes),
            bytes.len() as u64,
            sink,
            Limits::default(),
            |_| Control::Continue,
        )?
        .content)
}
struct Discard;
impl BlockSink for Discard {
    fn insert_block(&mut self, _node: EncodedNode<'_>) -> gnunet_fs_host::Result<Insert> {
        Ok(Insert::Created(gnunet_fs_host::Retention::Volatile))
    }
}

#[test]
fn indexed_recursion_reuses_complete_indices_at_official_paths() -> TestResult {
    let temporary = Temporary::new()?;
    let mut buffers = Buffers::new();
    let data = b"authenticated nested file bytes";
    let file = publish(&mut buffers, data, &mut Discard)?;
    let nested_bytes =
        directory_bytes(&[(file, entry_metadata(b"file.bin\0", false, Some(data))?)])?;
    let nested = publish(&mut buffers, &nested_bytes, &mut Discard)?;
    // Force a multi-block index while keeping the actual extraction small.
    let padding = vec![0; gnunet_fs::content::BLOCK_BYTES / 2];
    let root_bytes = directory_bytes(&[
        (nested, entry_metadata(b"nested/\0", true, Some(&padding))?),
        (
            nested,
            entry_metadata(b"already.gnd\0", true, Some(&padding))?,
        ),
        (
            nested,
            entry_metadata(b"marked.gnd/\0", true, Some(&padding))?,
        ),
    ])?;
    assert!(root_bytes.len() > gnunet_fs::content::BLOCK_BYTES);
    let root = publish(&mut buffers, &root_bytes, &mut Discard)?;
    runtime()?.block_on(async {
        for (index, extraction) in [("outer.gnd", "outer"), ("inner/.gnd", "inner")] {
            let extraction = temporary.0.join(extraction);
            let index = temporary.0.join(index);
            fs::create_dir(&extraction)?;
            fs::write(&index, &root_bytes)?;
            for name in ["nested", "already", "marked.gnd"] {
                fs::write(extraction.join(format!("{name}.gnd")), &nested_bytes)?;
            }
            let destination =
                IndexedDestination::for_path(&index)?.ok_or("expected indexed destination")?;
            let source = EndpointSource::unix(temporary.0.join("no-fs-service.sock"));
            let policy = options(&source)?;
            let done = timeout(
                Duration::from_secs(3),
                OutputDir::download_tree_indexed_resumable(
                    &destination,
                    DownloadRequest::new(source, root, policy),
                    &mut buffers,
                    IncompleteOutput::Keep,
                    |_| Control::Continue,
                ),
            )
            .await??;
            assert_eq!(done.progress.directories_verified, 4);
            assert_eq!(done.progress.files_committed, 3);
            assert_eq!(fs::read(&index)?, root_bytes);
            for name in ["nested", "already", "marked.gnd"] {
                assert_eq!(
                    fs::read(extraction.join(format!("{name}.gnd")))?,
                    nested_bytes
                );
                assert_eq!(fs::read(extraction.join(name).join("file.bin"))?, data);
            }
        }
        Ok(())
    })
}

#[test]
fn indexed_recursion_refuses_a_file_that_collides_with_a_child_index() -> TestResult {
    let temporary = Temporary::new()?;
    let mut buffers = Buffers::new();
    let index = temporary.0.join("tree.gnd");
    let nested = publish(&mut buffers, &directory_bytes(&[])?, &mut Discard)?;
    let data = b"a file must not take the child directory index name";
    let file = publish(&mut buffers, data, &mut Discard)?;
    let root_bytes = directory_bytes(&[
        (nested, entry_metadata(b"nested/\0", true, None)?),
        (file, entry_metadata(b"nested.gnd\0", false, Some(data))?),
    ])?;
    let root = publish(&mut buffers, &root_bytes, &mut Discard)?;
    fs::write(&index, &root_bytes)?;
    runtime()?.block_on(async {
        let destination =
            IndexedDestination::for_path(&index)?.ok_or("expected indexed destination")?;
        let source = EndpointSource::unix(temporary.0.join("no-fs-service.sock"));
        let policy = options(&source)?;
        let failure = timeout(
            Duration::from_secs(3),
            OutputDir::download_tree_indexed_resumable(
                &destination,
                DownloadRequest::new(source, root, policy),
                &mut buffers,
                IncompleteOutput::Keep,
                |_| Control::Continue,
            ),
        )
        .await?
        .err()
        .ok_or("conflicting child index was accepted")?;
        assert!(
            std::iter::successors(Some(&failure as &dyn std::error::Error), |error| error
                .source(),)
            .filter_map(|error| error.downcast_ref::<io::Error>())
            .any(|error| error.kind() == io::ErrorKind::AlreadyExists),
            "{failure:?}"
        );
        assert_eq!(fs::read(&index)?, root_bytes);
        assert!(!temporary.0.join("tree/nested.gnd").exists());
        assert!(!temporary.0.join("tree/nested").exists());
        Ok(())
    })
}

#[test]
fn indexed_recursion_names_members_from_metadata_and_canonical_uri() -> TestResult {
    fn text(kind: u32, data: &[u8]) -> Item<'_> {
        Item {
            kind,
            format: Format::CString,
            data,
            plugin: None,
            mime: None,
        }
    }
    fn hint(data: &[u8]) -> Item<'_> {
        Item {
            format: Format::Binary,
            ..text(174, data)
        }
    }

    let temporary = Temporary::new()?;
    let mut buffers = Buffers::new();
    let index = temporary.0.join("tree.gnd");
    let extracted = temporary.0.join("tree");
    let titled_bytes = b"title";
    let only_mime_bytes = b"mime";
    let only_uri_bytes = b"URI";
    let titled = publish(&mut buffers, titled_bytes, &mut Discard)?;
    let only_mime = publish(&mut buffers, only_mime_bytes, &mut Discard)?;
    let only_uri = publish(&mut buffers, only_uri_bytes, &mut Discard)?;
    let nested_bytes = directory_bytes(&[])?;
    let nested = publish(&mut buffers, &nested_bytes, &mut Discard)?;
    let root_bytes = directory_bytes(&[
        (
            titled,
            metadata(&[
                text(46, b"Longer description has lower priority\0"),
                text(4, b"Short\0"),
                text(4, b"Selected title\0"),
                text(1, b"image/jpeg\0"),
                hint(titled_bytes),
            ])?,
        ),
        (
            only_mime,
            metadata(&[text(1, b"application/pdf\0"), hint(only_mime_bytes)])?,
        ),
        (
            only_uri,
            metadata(&[text(1, b"Application/PDF\0"), hint(only_uri_bytes)])?,
        ),
        (nested, metadata(&[dir::MIME_ITEM, hint(&nested_bytes)])?),
    ])?;
    let body = |content: Content| -> TestResult<String> {
        let uri = content.uri();
        let mut bytes = vec![0; uri.encoded_len()?];
        uri.encode(&mut bytes)?;
        Ok(String::from_utf8(bytes)?
            .strip_prefix("gnunet://fs/chk/")
            .ok_or("expected CHK URI")?
            .to_owned())
    };
    let root = publish(&mut buffers, &root_bytes, &mut Discard)?;
    fs::write(&index, &root_bytes)?;
    let invalid_index = temporary.0.join("invalid.gnd");
    let invalid_bytes = directory_bytes(&[(
        titled,
        metadata(&[text(4, b"nested/output\0"), hint(titled_bytes)])?,
    )])?;
    let invalid_root = publish(&mut buffers, &invalid_bytes, &mut Discard)?;
    fs::write(&invalid_index, &invalid_bytes)?;
    runtime()?.block_on(async {
        let destination =
            IndexedDestination::for_path(&index)?.ok_or("expected indexed destination")?;
        let source = EndpointSource::unix(temporary.0.join("no-fs-service.sock"));
        let policy = options(&source)?;
        let done = timeout(
            Duration::from_secs(3),
            OutputDir::download_tree_indexed_resumable(
                &destination,
                DownloadRequest::new(source, root, policy),
                &mut buffers,
                IncompleteOutput::Keep,
                |_| Control::Continue,
            ),
        )
        .await??;
        assert_eq!(done.progress.directories_verified, 2);
        assert_eq!(done.progress.files_committed, 3);
        assert_eq!(
            fs::read(extracted.join("Selected title.jpg"))?,
            titled_bytes
        );
        assert_eq!(
            fs::read(extracted.join(format!("{}.pdf", body(only_mime)?)))?,
            only_mime_bytes
        );
        assert_eq!(fs::read(extracted.join(body(only_uri)?))?, only_uri_bytes);
        let nested = body(nested)?;
        assert_eq!(
            fs::read(extracted.join(format!("{nested}.gnd")))?,
            nested_bytes
        );
        assert!(extracted.join(nested).is_dir());

        let invalid_destination =
            IndexedDestination::for_path(&invalid_index)?.ok_or("expected indexed destination")?;
        let source = EndpointSource::unix(temporary.0.join("no-fs-service.sock"));
        let policy = options(&source)?;
        let failure = OutputDir::download_tree_indexed_resumable(
            &invalid_destination,
            DownloadRequest::new(source, invalid_root, policy),
            &mut buffers,
            IncompleteOutput::Delete,
            |_| Control::Continue,
        )
        .await
        .err()
        .ok_or("suggested metadata path was accepted")?;
        assert_eq!(failure.progress.files_committed, 0);
        assert!(
            std::iter::successors(Some(failure.as_ref() as &dyn std::error::Error), |error| {
                error.source()
            },)
            .filter_map(|error| error.downcast_ref::<io::Error>())
            .any(|error| error.kind() == io::ErrorKind::InvalidInput),
            "{failure:?}"
        );
        assert!(!temporary.0.join("invalid/nested").exists());
        assert_eq!(fs::read(&invalid_index)?, invalid_bytes);
        Ok(())
    })
}

#[cfg(unix)]
#[test]
fn recursive_files_overlap_without_occupying_other_admitted_destinations() -> TestResult {
    use gnunet_fs::content::BLOCK_BYTES;
    use gnunet_fs_host::BlockSource;
    use gnunet_wire::official::fs::{BlockType, ClientPut, Request, Response};
    use std::num::NonZeroU32;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{UnixListener, UnixStream},
    };

    async fn query(stream: &mut UnixStream) -> TestResult<[u8; 64]> {
        let size = stream.read_u16().await?;
        let mut frame = vec![0; usize::from(size)];
        frame
            .get_mut(..2)
            .ok_or("short search frame")?
            .copy_from_slice(&size.to_be_bytes());
        stream.read_exact(&mut frame[2..]).await?;
        let Request::Search(search) = Request::decode(&frame)? else {
            return Err("expected a file block lookup".into());
        };
        assert_eq!(search.block_type, BlockType::DBLOCK);
        Ok(search.query)
    }

    async fn send(stream: &mut UnixStream, content: Content, cache: &mut Repository) -> TestResult {
        let mut block = vec![0; BLOCK_BYTES + gnunet_fs::content::TAG_BYTES];
        let size = cache.read_block(gnunet_fs::content::NodeRef::root(content), &mut block)?;
        let response = Response::Put(ClientPut {
            block_type: BlockType::DBLOCK,
            expiration: AbsoluteTime::from_micros(1),
            last_transmission: AbsoluteTime::from_micros(0),
            num_transmissions: 0,
            respect_offered: 0,
            block: &block[..size],
        });
        let mut frame = vec![0; response.encoded_len()?];
        response.encode(&mut frame)?;
        stream.write_all(&frame).await?;
        Ok(())
    }

    let temporary = Temporary::new()?;
    let mut cache = Repository::open(temporary.0.join("cache"))?;
    let mut buffers = Buffers::new();
    let first = publish(&mut buffers, b"first", &mut cache)?;
    let second = publish(&mut buffers, b"second", &mut cache)?;
    let third = publish(&mut buffers, b"third", &mut cache)?;
    let reserved = format!("0{:07}", std::process::id() % 10_000_000);
    let record_name = format!("{reserved}\0");
    let a = directory_bytes(&[
        (first, entry_metadata(b"first.bin\0", false, None)?),
        (second, entry_metadata(record_name.as_bytes(), false, None)?),
    ])?;
    let b = directory_bytes(&[(third, entry_metadata(b"third.bin\0", false, None)?)])?;
    let left = publish(&mut buffers, &a, &mut cache)?;
    let right = publish(&mut buffers, &b, &mut cache)?;
    let root = directory_bytes(&[
        (left, entry_metadata(b"a/\0", true, None)?),
        (right, entry_metadata(b"b/\0", true, None)?),
    ])?;
    let root = publish(&mut buffers, &root, &mut cache)?;
    assert!(
        [root, left, right]
            .into_iter()
            .all(|content| content.size < BLOCK_BYTES as u64)
    );
    let mut output = OutputDir::open(&temporary.0)?;
    let tree = temporary.0.join("tree");
    runtime()?.block_on(async {
        let socket = temporary.0.join("fs.sock");
        let listener = UnixListener::bind(&socket)?;
        let source = EndpointSource::unix(socket.clone());
        let mut policy = options(&source)?;
        policy.limits.file_parallelism = NonZeroU32::MIN.saturating_add(2);
        policy.transfer.request_parallelism = policy.limits.file_parallelism;
        let server = async {
            let (mut directory, _) = listener.accept().await?;
            assert_eq!(query(&mut directory).await?, root.query);
            send(&mut directory, root, &mut cache).await?;
            let mut directories = vec![left, right];
            while !directories.is_empty() {
                let (mut stream, _) = listener.accept().await?;
                let received = query(&mut stream).await?;
                let index = directories
                    .iter()
                    .position(|entry| entry.query == received)
                    .ok_or("expected another directory before files")?;
                send(&mut stream, directories.swap_remove(index), &mut cache).await?;
            }
            let mut files = vec![first, second, third];
            let mut ready = Vec::new();
            while !files.is_empty() {
                let (mut stream, _) = listener.accept().await?;
                let received = query(&mut stream).await?;
                let index = files
                    .iter()
                    .position(|entry| entry.query == received)
                    .ok_or("expected a distinct verified file")?;
                ready.push((stream, files.swap_remove(index)));
            }
            assert_eq!(fs::read_dir(tree.join("a"))?.count(), 0);
            assert_eq!(fs::read_dir(tree.join("b"))?.count(), 0);
            for (mut stream, content) in ready.into_iter().rev() {
                send(&mut stream, content, &mut cache).await?;
            }
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let work = output.download_tree(
            "tree",
            DownloadRequest::new(source, root, policy),
            &mut buffers,
            None,
            |_| Control::Continue,
        );
        let (finished, served) =
            timeout(Duration::from_secs(3), async { tokio::join!(work, server) }).await?;
        served?;
        let finished = finished?;
        assert_eq!(finished.progress.files_committed, 3);
        assert_eq!(finished.walk.done, 6);
        assert_eq!(fs::read(tree.join("a/first.bin"))?, b"first");
        assert_eq!(fs::read(tree.join("a").join(&reserved))?, b"second");
        assert_eq!(fs::read(tree.join("b/third.bin"))?, b"third");
        assert_eq!(fs::read_dir(tree.join("a"))?.count(), 2);
        assert_eq!(fs::read_dir(tree.join("b"))?.count(), 1);
        assert!(
            !fs::read_dir(&temporary.0)?
                .filter_map(Result::ok)
                .any(|entry| entry
                    .file_name()
                    .as_encoded_bytes()
                    .starts_with(b".gnunet-fs-"))
        );
        // Reopen without a transfer deadline, reauthenticate directories and reuse completed files.
        let source = EndpointSource::unix(socket);
        let mut resume = options(&source)?;
        resume.transfer.deadline = AbsoluteTime::NEVER;
        resume.limits.file_parallelism = policy.limits.file_parallelism;
        let server = async {
            let mut directories = vec![root, left, right];
            while !directories.is_empty() {
                let (mut stream, _) = listener.accept().await?;
                let received = query(&mut stream).await?;
                let index = directories
                    .iter()
                    .position(|entry| entry.query == received)
                    .ok_or("completed file was requested again")?;
                send(&mut stream, directories.swap_remove(index), &mut cache).await?;
            }
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let work = output.download_tree_resumable(
            "tree",
            DownloadRequest::new(source, root, resume),
            &mut buffers,
            gnunet_fs_host::IncompleteOutput::Keep,
            |_| Control::Continue,
        );
        let (resumed, served) =
            timeout(Duration::from_secs(3), async { tokio::join!(work, server) }).await?;
        served?;
        let resumed = resumed?;
        assert_eq!(resumed.walk.done, 6);
        assert_eq!(resumed.progress.files_committed, 3);
        assert_eq!(resumed.progress.directories_created, 0);
        Ok(())
    })
}

#[test]
fn cached_multi_path_content_and_official_directory_names_accept_verified_inline_and_fallback()
-> TestResult {
    let temporary = Temporary::new()?;
    let mut cache = Repository::open(temporary.0.join("cache"))?;
    let mut buffers = Buffers::new();
    let shared_bytes = b"shared";
    let shared = publish(&mut buffers, shared_bytes, &mut cache)?;
    let inline_bytes = b"authenticated inline content absent from repository";
    let inline = publish(&mut buffers, inline_bytes, &mut Discard)?;
    let nested_bytes = directory_bytes(&[
        (shared, entry_metadata(b"first.bin\0", false, None)?),
        (shared, entry_metadata(b"second.bin\0", false, None)?),
    ])?;
    let nested = publish(&mut buffers, &nested_bytes, &mut cache)?;
    let empty_bytes = directory_bytes(&[])?;
    let empty = publish(&mut buffers, &empty_bytes, &mut cache)?;
    let root_bytes = directory_bytes(&[
        (nested, entry_metadata(b"nested/\0", true, None)?),
        (empty, entry_metadata(b"empty/\0", true, None)?),
        // Same length as the true file: hash authentication must reject this hint.
        (
            shared,
            entry_metadata(b"fallback.bin\0", false, Some(b"broken"))?,
        ),
        (
            inline,
            entry_metadata(b"inline.bin\0", false, Some(inline_bytes))?,
        ),
    ])?;
    let root = publish(&mut buffers, &root_bytes, &mut Discard)?;
    let root_hint = DownloadContent::from_metadata(root, [full_data(&root_bytes)]);
    let mut output = OutputDir::open(&temporary.0)?;
    runtime()?.block_on(async {
        let source = EndpointSource::unix(temporary.0.join("no-fs-service.sock"));
        let policy = options(&source)?;
        let done = timeout(
            Duration::from_secs(3),
            output.download_tree(
                "tree",
                DownloadRequest::new(source, root_hint, policy),
                &mut buffers,
                Some(&mut cache),
                |_| Control::Continue,
            ),
        )
        .await??;
        assert!(done.progress.root_created);
        assert_eq!(done.progress.directories_created, 3);
        assert_eq!(done.progress.directories_verified, 3);
        assert_eq!(done.progress.files_committed, 4);
        assert_eq!(
            done.progress.file_bytes,
            (shared_bytes.len() * 3 + inline_bytes.len()) as u128
        );
        assert_eq!(done.walk.tasks, 7);
        assert_eq!(done.walk.done, 7);
        assert_eq!(done.walk.shared, 0); // Distinct names each have a committed file.
        let tree = temporary.0.join("tree");
        for name in ["nested/first.bin", "nested/second.bin", "fallback.bin"] {
            assert_eq!(fs::read(tree.join(name))?, shared_bytes);
        }
        assert_eq!(fs::read(tree.join("inline.bin"))?, inline_bytes);
        assert!(tree.join("empty").is_dir());
        assert_eq!(fs::read_dir(tree.join("empty"))?.count(), 0);
        assert_eq!(fs::read_dir(tree.join("nested"))?.count(), 2);
        assert_eq!(fs::read_dir(&tree)?.count(), 4);

        // A full optional-hint budget must leave the same tree retrievable.
        assert_eq!(publish(&mut buffers, inline_bytes, &mut cache)?, inline);
        assert_eq!(publish(&mut buffers, &root_bytes, &mut cache)?, root);
        let source = EndpointSource::unix(temporary.0.join("no-fs-service.sock"));
        let mut policy = options(&source)?;
        policy.limits.max_total_inline_bytes = 0;
        let cached = timeout(
            Duration::from_secs(3),
            output.download_tree(
                "cache-only-tree",
                DownloadRequest::new(source, root, policy),
                &mut buffers,
                Some(&mut cache),
                |_| Control::Continue,
            ),
        )
        .await??;
        assert_eq!(cached.progress.files_committed, 4);
        assert_eq!(
            fs::read(temporary.0.join("cache-only-tree/inline.bin"))?,
            inline_bytes
        );
        Ok::<_, Box<dyn std::error::Error>>(())
    })
}

#[test]
fn whole_file_and_selected_range_authenticate_inline_content_before_delivery() -> TestResult {
    let temporary = Temporary::new()?;
    let source = || EndpointSource::unix(temporary.0.join("no-fs-service.sock"));
    let mut cache = Repository::open(temporary.0.join("cache"))?;
    let mut buffers = Buffers::new();
    let mut plaintext = vec![0x11; BLOCK_BYTES];
    plaintext.extend([0x22; 17]);
    let content = publish(&mut buffers, &plaintext, &mut Discard)?;
    let input = DownloadContent::from_metadata(content, [full_data(&plaintext)]);
    let mut bad_bytes = plaintext.clone();
    bad_bytes[0] ^= 1;
    let bogus = DownloadContent::from_metadata(content, [full_data(&bad_bytes)]);

    runtime()?.block_on(async {
        let download = options(&source())?.transfer;
        let mut output = Vec::new();
        let whole = buffers
            .download(
                DownloadRequest::new(source(), input, download),
                &mut output,
                None,
                |_| Control::Continue,
            )
            .await?;
        assert_eq!(output, plaintext);
        assert_eq!(whole.progress.blocks, 3);

        let options = range::Options {
            download,
            native_deadline: Instant::now() + Duration::from_secs(2),
        };
        let start = BLOCK_BYTES as u64 + 3;
        let selection = start..start + 7;
        let mut rejected = Vec::new();
        let refusal = buffers
            .download_range(
                DownloadRequest::new(
                    source(),
                    &range::Request::new(bogus, selection.clone()),
                    range::Options {
                        native_deadline: Instant::now() + Duration::from_millis(30),
                        ..options
                    },
                ),
                &mut rejected,
                None,
                |_| Control::Continue,
            )
            .await;
        assert!(refusal.is_err());
        assert!(rejected.is_empty());
        for input in [input, bogus] {
            let mut output = Vec::new();
            let read = buffers
                .download_range(
                    DownloadRequest::new(
                        source(),
                        &range::Request::new(input, selection.clone()),
                        options,
                    ),
                    &mut output,
                    Some(&mut cache),
                    |_| Control::Continue,
                )
                .await?;
            // Corruption is outside the requested range: it still invalidates
            // the inline hint, so this second run must use the original cache.
            assert_eq!(output, [0x22; 7]);
            assert_eq!(read.authenticated.blocks, 2);
            assert!(matches!(read.completion, range::Completion::Verified(proof)
                if proof.range() == selection));
        }
        Ok(())
    })
}

#[test]
fn recursive_sks_uses_inline_content_and_resumes_from_the_original_signed_selection() -> TestResult
{
    use gnunet_crypto::{EddsaPublicKey, gns::EdkeySecret};
    use gnunet_fs::ublock;
    use gnunet_fs_host::durable::{Disposition, Task, TaskControl, store};
    use gnunet_wire::official::fs::{
        BlockType, ClientPut, Request, Response, SEARCH_LOOPBACK_ONLY,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn serve(listener: &local_peer::Listener, query: [u8; 64], wire: &[u8]) -> TestResult {
        let (mut stream, _) = listener.accept().await?;
        let size = stream.read_u16().await?;
        let mut frame = vec![0; usize::from(size)];
        frame
            .get_mut(..2)
            .ok_or("short FS frame")?
            .copy_from_slice(&size.to_be_bytes());
        stream.read_exact(&mut frame[2..]).await?;
        assert!(matches!(Request::decode(&frame)?, Request::Search(request)
            if request.query == query && request.block_type == BlockType::UBLOCK
                && request.options == SEARCH_LOOPBACK_ONLY));
        let response = Response::Put(ClientPut {
            block_type: BlockType::UBLOCK,
            expiration: AbsoluteTime::NEVER,
            last_transmission: AbsoluteTime::UNIX_EPOCH,
            num_transmissions: 0,
            respect_offered: 0,
            block: wire,
        });
        let mut reply = vec![0; response.encoded_len()?];
        response.encode(&mut reply)?;
        stream.write_all(&reply).await?;
        assert_eq!(stream.read(&mut [0]).await?, 0);
        Ok(())
    }

    let temporary = local_peer::Temporary::new()?;
    let mut buffers = Buffers::new();
    let mut cache = Repository::open(temporary.0.join("cache"))?;
    let plaintext = b"the selected namespace advertisement is the only source";
    let content = publish(&mut buffers, plaintext, &mut Discard)?;
    let key = EdkeySecret::from_seed([0x6e; 32]);
    let label = b"download";
    let namespace = Namespace::new(EddsaPublicKey::from_bytes(key.public_key()), label)?;
    let member = entry_metadata(b"owned-name.bin\0", false, None)?;
    let directory = directory_with_uris(&[(Uri::Namespace(namespace), &member)])?;
    let root = publish(&mut buffers, &directory, &mut cache)?;
    let mut immediate_cache = Repository::open(temporary.0.join("immediate-cache"))?;
    assert_eq!(
        publish(&mut buffers, &directory, &mut immediate_cache)?,
        root
    );
    let mut order = [0];
    let mut scratch = [0; 512];
    let items = [full_data(plaintext)];
    let metadata = md::plan_uncompressed(
        &items,
        &mut order,
        &mut scratch,
        md::Limits::default(),
        md::Options::default(),
    )?;
    let publisher = ublock::Publisher::namespace(&key, label, ublock::Limits::default())?;
    let query = *publisher.context().query();
    let mut wire = [0; 4096];
    let advertisement = publisher.seal(b"", content.uri(), Some(&metadata), &mut wire)?;
    let wire = advertisement.bytes();
    let mut output = OutputDir::open(&temporary.0)?;

    runtime()?.block_on(async {
        let socket = temporary.0.join("fs.sock");
        let listener = local_peer::Listener::bind(&socket).await?;
        let source = || EndpointSource::unix(socket.clone());
        let mut policy = options(&source())?;
        policy.limits.max_total_inline_bytes = plaintext.len();
        let immediate = output.download_tree(
            "immediate",
            DownloadRequest::new(source(), root, policy),
            &mut buffers,
            Some(&mut immediate_cache),
            |_| Control::Continue,
        );
        let (done, served) = timeout(Duration::from_secs(3), async {
            tokio::join!(immediate, serve(&listener, query, wire))
        })
        .await?;
        served?;
        assert_eq!(done?.progress.files_committed, 1);
        assert_eq!(
            fs::read(temporary.0.join("immediate/owned-name.bin"))?,
            plaintext
        );

        // Pause after the namespace selection record is durable, before any
        // child output. The root is the only object preloaded in the cache.
        let task_path = temporary.0.join("task");
        let limits = store::Limits::default();
        let mut task = Task::create(
            &task_path,
            &mut output,
            "durable",
            root.uri(),
            policy,
            limits,
        )?;
        let mut after_root = None;
        let first = task.run(
            source(),
            &mut buffers,
            &mut cache,
            options(&source())?.transfer.deadline,
            |progress| {
                if progress.output.directories_verified == 1
                    && progress.state_records > *after_root.get_or_insert(progress.state_records)
                {
                    TaskControl::Pause
                } else {
                    TaskControl::Continue
                }
            },
        );
        let (paused, served) = timeout(Duration::from_secs(3), async {
            tokio::join!(first, serve(&listener, query, wire))
        })
        .await?;
        served?;
        assert_eq!(paused?.disposition, Disposition::Paused);
        let file = temporary.0.join("durable/owned-name.bin");
        assert!(!file.exists());
        drop(task);
        drop(listener);

        let mut task = Task::open(task_path, limits)?;
        task.attach(&mut output)?;
        let offline = EndpointSource::unix(temporary.0.join("no-service.sock"));
        let deadline = options(&offline)?.transfer.deadline;
        let finished = task
            .run(offline, &mut buffers, &mut cache, deadline, |_| {
                TaskControl::Continue
            })
            .await?;
        assert_eq!(finished.disposition, Disposition::Complete);
        assert_eq!(fs::read(file)?, plaintext);
        Ok(())
    })
}

#[test]
fn authenticated_directory_with_invalid_late_record_never_publishes_queued_child_files()
-> TestResult {
    let temporary = Temporary::new()?;
    let mut cache = Repository::open(temporary.0.join("cache"))?;
    let mut buffers = Buffers::new();
    let child = publish(&mut buffers, b"must remain only in the cache", &mut cache)?;
    let mut malformed =
        directory_bytes(&[(child, entry_metadata(b"not-published.bin\0", false, None)?)])?;
    malformed.extend_from_slice(b"not-a-terminated-entry-uri");
    // Authentication of the complete CHK succeeds; strict directory syntax fails
    // only after delivering the valid, authenticated first membership record.
    let malformed = publish(&mut buffers, &malformed, &mut cache)?;
    let root_bytes = directory_bytes(&[(malformed, entry_metadata(b"bad/\0", true, None)?)])?;
    let root = publish(&mut buffers, &root_bytes, &mut cache)?;
    let mut output = OutputDir::open(&temporary.0)?;
    runtime()?.block_on(async {
        let source = EndpointSource::unix(temporary.0.join("no-fs-service.sock"));
        let policy = options(&source)?;
        let failed = timeout(
            Duration::from_secs(3),
            output.download_tree(
                "tree",
                DownloadRequest::new(source, root, policy),
                &mut buffers,
                Some(&mut cache),
                |_| Control::Continue,
            ),
        )
        .await?
        .err()
        .ok_or("invalid directory syntax was accepted")?;
        assert_eq!(failed.path, Path::new("tree/bad"));
        assert!(failed.progress.root_created);
        assert_eq!(failed.progress.directories_created, 2);
        assert_eq!(failed.progress.directories_verified, 1);
        assert_eq!(failed.progress.files_committed, 0);
        assert_eq!(failed.progress.file_bytes, 0);
        let walk = failed.walk.ok_or("original walk history was discarded")?;
        assert_eq!(walk.tasks, 3);
        assert_eq!(walk.done, 1);
        assert!(failed.namespace_cleanup.is_none());
        assert!(failed.interruption.is_none());
        let bad = temporary.0.join("tree/bad");
        assert!(bad.is_dir()); // Authenticated parent name; not a verified child directory.
        assert_eq!(fs::read_dir(&bad)?.count(), 0);
        assert!(!bad.join("not-published.bin").exists());
        Ok::<_, Box<dyn std::error::Error>>(())
    })
}

#[test]
fn cancellation_preserves_independent_temporary_cleanup_failure() -> TestResult {
    let temporary = Temporary::new()?;
    let mut cache = Repository::open(temporary.0.join("cache"))?;
    let mut buffers = Buffers::new();
    let plaintext = b"inline cancellation with independent original temporary cleanup";
    let child = publish(&mut buffers, plaintext, &mut Discard)?;
    let root_bytes = directory_bytes(&[(
        child,
        entry_metadata(b"file.bin\0", false, Some(plaintext))?,
    )])?;
    let root = publish(&mut buffers, &root_bytes, &mut cache)?;
    let mut output = OutputDir::open(&temporary.0)?;
    let tree = temporary.0.join("tree");
    runtime()?.block_on(async {
        let source = EndpointSource::unix(temporary.0.join("no-fs-service.sock"));
        let mut policy = options(&source)?;
        policy.transfer.deadline = AbsoluteTime::NEVER;
        let mut foreign_path = None;
        let mut fixture_error = None;
        let failed = timeout(
            Duration::from_secs(3),
            output.download_tree(
                "tree",
                DownloadRequest::new(source, root, policy),
                &mut buffers,
                Some(&mut cache),
                |_| {
                    if foreign_path.is_none()
                        && let Ok(entries) = fs::read_dir(&tree)
                        && let Some(entry) = entries.filter_map(Result::ok).find(|entry| {
                            entry.file_name() != OWNER_MARKER_NAME
                                && entry.file_name() != "file.bin"
                                && entry.file_type().is_ok_and(|kind| kind.is_file())
                        })
                    {
                        let path = entry.path();
                        // Model an independent actor replacing an active private
                        // name. Original output cleanup must retain that actor's
                        // inode and report its own cleanup failure.
                        if let Err(error) = fs::rename(&path, tree.join("held-owned-inode")) {
                            fixture_error = Some(error);
                            return Control::Cancel;
                        }
                        if let Err(error) = fs::write(&path, b"foreign sentinel") {
                            fixture_error = Some(error);
                            return Control::Cancel;
                        }
                        foreign_path = Some(path);
                        return Control::Cancel;
                    }
                    Control::Continue
                },
            ),
        )
        .await?
        .err()
        .ok_or("fixture cancellation did not interrupt extraction")?;
        if let Some(error) = fixture_error {
            return Err(error.into());
        }
        let foreign_path =
            foreign_path.ok_or("control never observed an actual owned temporary")?;
        assert!(
            matches!(&failed.cause,
                gnunet_fs_host::Error::CleanupFailed { cause, .. }
                    if matches!(cause.as_ref(), gnunet_fs_host::Error::Cancelled)
            ),
            "tree extraction discarded the original independent cleanup failure: {}",
            failed.cause
        );
        assert!(matches!(
            &failed.interruption,
            Some(gnunet_fs_host::Error::Cancelled)
        ));
        assert_eq!(failed.progress.files_committed, 0);
        assert_eq!(failed.progress.file_bytes, 0);
        assert_eq!(failed.progress.directories_verified, 1);
        assert!(!tree.join("file.bin").exists());
        assert_eq!(fs::read(foreign_path)?, b"foreign sentinel");
        Ok::<_, Box<dyn std::error::Error>>(())
    })
}

#[tokio::test(start_paused = true)]
async fn expired_enclosing_transfer_refuses_tree_before_creating_output() -> TestResult {
    let temporary = Temporary::new()?;
    let mut cache = Repository::open(temporary.0.join("cache"))?;
    let mut buffers = Buffers::new();
    let root = publish(&mut buffers, &directory_bytes(&[])?, &mut cache)?;
    let mut output = OutputDir::open(&temporary.0)?;
    let source = EndpointSource::unix(temporary.0.join("unused.sock"));
    let mut policy = options(&source)?;
    policy.transfer.deadline = AbsoluteTime::NEVER;
    policy.transfer.native_deadline = Some(tokio::time::Instant::now());
    let error = output
        .download_tree(
            "expired",
            DownloadRequest::new(source, root, policy),
            &mut buffers,
            Some(&mut cache),
            |_| Control::Continue,
        )
        .await
        .err()
        .ok_or("expired outer transfer was admitted")?;
    assert!(matches!(
        error.cause,
        gnunet_fs_host::Error::Transfer(ref error)
            if matches!(error.as_ref(), gnunet_fs_host::network::Error::Deadline { .. })
    ));
    assert!(!error.progress.root_created);
    assert!(error.walk.is_none());
    assert!(!temporary.0.join("expired").exists());
    Ok(())
}
