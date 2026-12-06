//! Actual offline file/directory/type6 preparation and authenticated re-reading.
use super::*;
use crate::input_tree::InputDir;
use crate::publication::plan::{Artifact, Limits, Plan};
use crate::{Buffers, Control, Repository};
use gnunet_fs::{Uri, content::BLOCK_BYTES, directory as dir};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
struct Temporary(PathBuf);
impl Temporary {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "gnunet-prepared-tree-{}-{n}-{}",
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
fn fixture(path: &Path) -> io::Result<()> {
    fs::create_dir(path)?;
    fs::create_dir(path.join("empty"))?;
    fs::create_dir(path.join("nested"))?;
    fs::write(path.join("a"), b"same repeated plaintext")?;
    fs::write(path.join("b"), b"same repeated plaintext")?;
    fs::write(
        path.join("nested").join("large"),
        vec![0x5a; 2 * BLOCK_BYTES + 3],
    )?;
    Ok(())
}

#[cfg(feature = "extraction")]
#[test]
fn automatic_tree_scan_applies_the_individual_file_limit_before_encoding() -> TestResult {
    use crate::publication::{self, auto_prepare as prepare};

    let temp = Temporary::new()?;
    let source = temp.0.join("source");
    fs::create_dir(&source)?;
    fs::write(source.join("oversize.txt"), b"abc")?;
    let mut limits = publication::Limits::default();
    limits.plan.file.max_file_bytes = 2;
    let mut scan_complete = false;
    let result = prepare::simulate(
        &source,
        &mut Buffers::new(),
        limits,
        prepare::Policy::default(),
        Default::default(),
        Some(&mut |event| {
            scan_complete |= matches!(event, Event::ScanComplete);
            Control::Continue
        }),
        |_| Control::Continue,
    );
    assert!(matches!(
        result,
        Err(prepare::Failure::Plan(crate::publication::plan::Error::MetadataSource(error)))
            if matches!(error.downcast_ref(), Some(crate::extraction::Error::Limit))
    ));
    assert!(!scan_complete);
    Ok(())
}

#[cfg(feature = "extraction")]
#[test]
fn synchronized_metadata_follows_content_postorder_and_retains_only_the_selected_root() -> TestResult
{
    use crate::{
        extraction::{ManualMetadata, MetadataSettings},
        network::BlockOptions,
        publication::{self, auto_prepare as prepare},
    };
    use gnunet_native::filesystem::Directory;
    use gnunet_types::AbsoluteTime;

    let temp = Temporary::new()?;
    let source = temp.0.join("source");
    fixture(&source)?;
    drop(Directory::open(&temp.0)?.create_private_directory("publication".as_ref())?);
    let group = temp.0.join("publication");
    let mut manual = ManualMetadata::default();
    manual.push(b"title:Namespace root annotation")?;
    let root_keywords = prepare::RootKeywords::default();
    let request = prepare::Request::new(
        BlockOptions {
            expiration: AbsoluteTime::NEVER,
            anonymity: 1,
            priority: 0,
            replication: 0,
        },
        publication::Limits::default(),
        prepare::Policy {
            indexed: false,
            metadata: crate::extraction::Policy {
                extract: false,
                ..Default::default()
            },
            ..Default::default()
        },
        prepare::Annotations {
            metadata: MetadataSettings::default().with_manual(manual),
            root_keywords: &root_keywords,
            observer: None,
            root_metadata: prepare::RootMetadata::RetainWire,
        },
        prepare::Placement::Content,
    )?;
    let prepared = prepare::prepare(&group, &source, &mut Buffers::new(), request, |_| {
        Control::Continue
    })?;
    let Artifact::Tree(tree) = &prepared.content.manifest().plan.artifact else {
        return Err("a directory must produce a tree plan".into());
    };
    assert_eq!(prepared.metadata.len(), tree.objects.len());
    for (ordinal, (artifact, object)) in prepared.metadata.iter().zip(&tree.objects).enumerate() {
        assert_eq!(artifact.name, PathBuf::from(format!("metadata-{ordinal}")));
        assert_eq!(
            crate::input_tree::protocol_path(&artifact.relative)?,
            object.path
        );
        let Uri::Content(target) = Uri::parse(&artifact.target, Default::default())? else {
            return Err("unsigned metadata artifact must target a CHK".into());
        };
        assert_eq!(target, object.content);
        let wire = fs::read(group.join(&artifact.name))?;
        assert_eq!(wire.len(), artifact.wire_bytes());
        assert_eq!(gnunet_crypto::hash512(&wire), artifact.digest());
        let md = gnunet_fs::metadata::decode_uncompressed(
            &wire,
            Default::default(),
            gnunet_fs::metadata::Mode::Strict,
        )?;
        let gnunet_fs::metadata::Decoded::Present(md) = md else {
            return Err("metadata artifact must be present".into());
        };
        let root = object.path.is_empty();
        let name = artifact
            .relative
            .file_name()
            .or_else(|| source.file_name())
            .ok_or("missing original name")?;
        assert_eq!(
            dir::member_filename(md.items()),
            Some(name.as_encoded_bytes())
        );
        assert!(
            dir::hints(md.items()).next().is_none(),
            "FULL_DATA belongs only to directory member records"
        );
        assert_eq!(
            md.items()
                .any(|item| item.text() == Some(b"Namespace root annotation")),
            root
        );
        if root {
            assert_eq!(prepared.root_metadata.as_deref(), Some(wire.as_slice()));
            assert_eq!(prepared.content_uri, artifact.target);
        }
    }
    Ok(())
}

#[cfg(feature = "extraction")]
#[test]
fn directory_keywords_and_metadata_survive_simulation_and_reopening() -> TestResult {
    use crate::{
        extraction,
        network::BlockOptions,
        publication::{self, auto_prepare as prepare},
    };
    use gnunet_native::filesystem::Directory;
    let temp = Temporary::new()?;
    let source = temp.0.join("collection");
    fs::create_dir(&source)?;
    let album = source.join("album");
    fs::create_dir(&album)?;
    for (filename, title) in [
        ("one.html", "Shared phrase"),
        ("two.html", "Shared phrase"),
        ("three.html", "Solo phrase"),
    ] {
        fs::write(
            album.join(filename),
            format!("<html><title>{title}</title>{filename}</html>"),
        )?;
    }
    let group = temp.0.join("publication");
    drop(Directory::open(&temp.0)?.create_private_directory("publication".as_ref())?);
    let limits = publication::Limits::default();
    let policy = prepare::Policy {
        indexed: false,
        ..Default::default()
    };
    let mut scanned = Vec::new();
    let mut scan_complete = false;
    let mut measure = |event: Event<'_>| {
        match event {
            Event::Scanning { relative, .. } => {
                assert!(!scan_complete);
                scanned.push(relative.to_owned());
            }
            Event::ScanComplete => {
                assert!(!scan_complete);
                scan_complete = true;
            }
            Event::Encoding { .. } | Event::Extracted(_) | Event::MetadataComplete => {
                assert!(scan_complete)
            }
        }
        Control::Continue
    };
    let measured = prepare::simulate(
        &source,
        &mut Buffers::new(),
        limits,
        policy,
        Default::default(),
        Some(&mut measure),
        |_| Control::Continue,
    )?;
    assert!(scan_complete);
    assert_eq!(scanned.len(), measured.len());
    let request = prepare::Request::new(
        BlockOptions {
            expiration: gnunet_types::AbsoluteTime::NEVER,
            anonymity: 1,
            priority: 0,
            replication: 0,
        },
        limits,
        policy,
        prepare::Annotations::metadata_only(Default::default()),
        prepare::Placement::Content,
    )?;
    let prepared = prepare::prepare(&group, &source, &mut Buffers::new(), request, |_| {
        Control::Continue
    })?;
    let Artifact::Tree(tree) = &prepared.content.manifest().plan.artifact else {
        return Err("missing tree".into());
    };
    assert_eq!(measured.len(), tree.objects.len());
    for (measured, object) in measured.iter().zip(&tree.objects) {
        assert_eq!(measured.content, object.content);
    }
    let mut included_phrase = std::collections::HashMap::new();
    for keyword in prepared.keywords {
        let task = keyword.task.activate()?;
        let Artifact::Keywords {
            keywords,
            target_uri,
            ..
        } = &task.manifest().plan.artifact
        else {
            return Err("missing keyword journal artifact".into());
        };
        included_phrase.insert(
            target_uri.clone(),
            keywords.iter().any(|term| term.label == b"shared phrase"),
        );
    }
    let mut matched = 0;
    for artifact in &prepared.metadata {
        let album = artifact.relative == Path::new("album");
        let track = matches!(
            artifact.relative.file_name().and_then(|name| name.to_str()),
            Some("one.html" | "two.html")
        );
        let wire = fs::read(group.join(&artifact.name))?;
        let metadata = extraction::decoded(&wire, Default::default())?;
        assert_eq!(
            metadata
                .items()
                .any(|item| item.kind == 4 && item.text() == Some(b"Shared phrase")),
            album || track
        );
        assert_eq!(included_phrase.get(&artifact.target), Some(&album));
        matched += usize::from(album || track);
    }
    assert_eq!(matched, 3);
    drop(prepared.content);
    fs::remove_dir_all(&source)?;
    let resumed = publication::Task::open(group.join("content"), limits.storage)?;
    let mut repository = Repository::open(group.join("content/objects"))?;
    resumed
        .manifest()
        .plan
        .verify(&mut repository, &mut Buffers::new(), limits.plan, |_| {
            Control::Continue
        })?;
    Ok(())
}

#[test]
fn anonymous_directory_recovery_matches_parent_and_content_multiplicity() -> TestResult {
    struct Anonymous;
    impl MetadataProvider for Anonymous {
        fn prepare(
            &mut self,
            _: &fs::File,
            _: &Path,
            directory: bool,
            base: &[u8],
            limit: usize,
        ) -> Result<Vec<u8>, Error> {
            if directory {
                Ok(crate::tree::metadata(&[dir::MIME_ITEM], limit)?
                    .as_ref()
                    .to_vec())
            } else {
                super::super::owned(base)
            }
        }
    }
    let temp = Temporary::new()?;
    let source = temp.0.join("source");
    fs::create_dir(&source)?;
    for name in ["a", "b", "named"] {
        fs::create_dir(source.join(name))?;
    }
    fs::write(source.join("named/file"), b"content")?;
    let mut repo = Repository::open(temp.0.join("objects"))?;
    let mut buffers = Buffers::new();
    let limits = Limits::default();
    let (tree, puts) = prepare_tree_with_metadata(
        &mut repo,
        Source::Full(&InputDir::open(&source)?),
        &mut buffers,
        limits,
        &mut Anonymous,
        |_| Control::Continue,
    )?;
    fs::remove_dir_all(&source)?;
    let mut plan = Plan {
        artifact: Artifact::Tree(tree),
        puts,
    };
    plan.verify(&mut repo, &mut buffers, limits, |_| Control::Continue)?;
    let Artifact::Tree(tree) = &mut plan.artifact else {
        return Err("missing tree".into());
    };
    tree.objects
        .iter_mut()
        .find(|object| object.path == b"a")
        .ok_or("missing anonymous child")?
        .path = b"named/a".to_vec();
    assert!(matches!(
        plan.verify(&mut repo, &mut buffers, limits, |_| Control::Continue),
        Err(Error::Binding)
    ));
    Ok(())
}

#[cfg(feature = "extraction")]
#[test]
fn changed_metadata_archive_refuses_keyword_preparation() -> TestResult {
    use crate::{
        network::BlockOptions,
        publication::{self, auto_prepare as prepare},
    };
    use gnunet_native::filesystem::Directory;
    use gnunet_types::AbsoluteTime;

    let temp = Temporary::new()?;
    let source = temp.0.join("source");
    fs::create_dir(&source)?;
    fs::write(source.join("leaf"), b"content")?;
    drop(Directory::open(&temp.0)?.create_private_directory("publication".as_ref())?);
    let group = temp.0.join("publication");
    let archive = group.join("metadata-0");
    let mut changed = None;
    let mut observer = |event: Event<'_>| {
        if matches!(event, Event::MetadataComplete) {
            changed = Some((|| -> io::Result<()> {
                let mut wire = fs::read(&archive)?;
                let last = wire.last_mut().ok_or(io::ErrorKind::InvalidData)?;
                *last ^= 1;
                fs::write(&archive, wire)
            })());
        }
        Control::Continue
    };
    let mut root_keywords = prepare::RootKeywords::default();
    root_keywords.push(b"explicit root keyword", false)?;
    let request = prepare::Request::new(
        BlockOptions {
            expiration: AbsoluteTime::NEVER,
            anonymity: 1,
            priority: 0,
            replication: 0,
        },
        publication::Limits::default(),
        prepare::Policy {
            indexed: false,
            metadata: crate::extraction::Policy {
                extract: false,
                ..Default::default()
            },
            ..Default::default()
        },
        prepare::Annotations {
            metadata: Default::default(),
            root_keywords: &root_keywords,
            observer: Some(&mut observer),
            root_metadata: prepare::RootMetadata::ArtifactOnly,
        },
        prepare::Placement::Content,
    )?;
    let result = prepare::prepare(&group, &source, &mut Buffers::new(), request, |_| {
        Control::Continue
    });
    changed.ok_or("missing postorder archive")??;
    assert!(matches!(
        result,
        Err(prepare::Failure::Plan(Error::Binding))
    ));
    assert!(!group.join("keyword-0").try_exists()?);
    Ok(())
}

#[cfg(feature = "extraction")]
#[test]
fn signed_publication_checks_anonymity_and_advertises_the_signed_content() -> TestResult {
    use crate::{
        network::BlockOptions,
        publication::{self, auto_prepare as prepare},
    };
    use gnunet_native::filesystem::Directory;
    use gnunet_types::AbsoluteTime;

    let temp = Temporary::new()?;
    let source = temp.0.join("source");
    fs::write(&source, b"signed publication")?;
    let group = temp.0.join("publication");
    drop(Directory::open(&temp.0)?.create_private_directory("publication".as_ref())?);
    let key = gnunet_crypto::EddsaPrivateKey::from_seed([17; 32]);
    let expiration = AbsoluteTime::from_micros(1_000_000_000);
    let mut sign = |content| {
        gnunet_fs::Location::sign(content, &key, expiration)
            .map(Some)
            .map_err(Error::from)
    };
    let mut blocks = BlockOptions {
        expiration,
        anonymity: 1,
        priority: 0,
        replication: 0,
    };
    let limits = publication::Limits::default();
    assert!(matches!(
        prepare::Request::new(
            blocks,
            limits,
            prepare::Policy::default(),
            prepare::Annotations::metadata_only(Default::default()),
            prepare::Placement::Signed(&mut sign),
        ),
        Err(prepare::Failure::Policy)
    ));
    blocks.anonymity = 0;
    let request = prepare::Request::new(
        blocks,
        limits,
        prepare::Policy {
            indexed: false,
            ..Default::default()
        },
        prepare::Annotations::metadata_only(Default::default()),
        prepare::Placement::Signed(&mut sign),
    )?;
    let prepared = prepare::prepare(&group, &source, &mut Buffers::new(), request, |_| {
        Control::Continue
    })?;
    let Artifact::File(content) = prepared.content.manifest().plan.artifact else {
        return Err("missing prepared file".into());
    };
    let Uri::Location(location) = Uri::parse(&prepared.content_uri, limits.plan.ublock.uri)? else {
        return Err("missing signed location".into());
    };
    assert_eq!(location.content(), content);
    assert_eq!(location.peer(), key.public_key());
    assert_eq!(&prepared.metadata[0].target, &prepared.content_uri);
    Ok(())
}

#[test]
fn located_tree_embeds_each_authenticated_child_uri_and_preserves_chk_fallback() -> TestResult {
    let temp = Temporary::new()?;
    let source = temp.0.join("source");
    fixture(&source)?;
    let input = InputDir::open(&source)?;
    let mut repo = Repository::open(temp.0.join("objects"))?;
    let key = gnunet_crypto::EddsaPrivateKey::from_seed([17; 32]);
    let expiration = gnunet_types::AbsoluteTime::from_micros(1_000_000_000);
    let mut ordinal = 0;
    let mut signer = |content| {
        let sign = ordinal != 1;
        ordinal += 1;
        if sign {
            gnunet_fs::Location::sign(content, &key, expiration)
                .map(Some)
                .map_err(Error::from)
        } else {
            Ok(None)
        }
    };
    let mut locations = Locations::new(&mut signer);
    let limits = Limits::default();
    let mut buffers = Buffers::new();
    let (tree, puts) = prepare_tree_observed(
        &mut repo,
        Source::Full(&input),
        Encoding {
            buffers: &mut buffers,
            limits,
            metadata: &mut OriginalMetadata,
            observer: None,
        },
        Some(&mut locations),
        |_| Control::Continue,
    )?;
    assert_eq!(locations.values.len() + 1, tree.objects.len());
    assert_eq!(
        locations
            .values
            .last()
            .ok_or("missing signed root")?
            .1
            .content(),
        tree.root
    );
    drop(input);
    fs::remove_dir_all(&source)?;
    let mut inline_buffers = Buffers::new();
    for parent in tree.objects.iter().filter(|object| object.directory) {
        buffers.visit_directory(
            &mut repo,
            parent.content,
            limits.file,
            dir::Limits::default(),
            |entry| {
                let entry = entry.entry();
                let name = dir::filename(entry.metadata.items()).ok_or(crate::Error::Corrupt)?;
                let mut path = parent.path.clone();
                if !path.is_empty() {
                    path.push(b'/');
                }
                path.extend_from_slice(name);
                let (ordinal, child) = tree
                    .objects
                    .iter()
                    .enumerate()
                    .find(|(_, child)| child.path == path)
                    .ok_or(crate::Error::Corrupt)?;
                let uri = entry.uri()?;
                match uri {
                    Uri::Location(location) => {
                        assert_eq!(location.content(), child.content);
                        assert_eq!(location.peer(), key.public_key());
                        assert_ne!(ordinal, 1);
                    }
                    Uri::Content(content) => {
                        assert_eq!(ordinal, 1);
                        assert_eq!(content, child.content);
                    }
                    _ => return Err(crate::Error::Corrupt),
                }
                let hint = dir::hints(entry.metadata.items()).next();
                if child.path == b"nested/large" {
                    assert!(hint.is_none());
                } else {
                    let hint = hint.ok_or(crate::Error::Corrupt)?;
                    let layout = gnunet_fs::content::Layout::new(child.content.size);
                    inline_buffers.reserve_layout(layout)?;
                    let verified = dir::verify_inline(
                        hint,
                        uri,
                        dir::InlineBuffers {
                            keys: &mut inline_buffers.keys,
                            encoded: &mut inline_buffers.block,
                        },
                        layout.encoded_tree_bytes(),
                    )?;
                    assert_eq!(verified.content(), child.content);
                    if child.path == b"a" || child.path == b"b" {
                        assert_eq!(verified.bytes(), b"same repeated plaintext");
                    }
                }
                Ok(())
            },
        )?;
    }
    let plan = Plan {
        artifact: Artifact::Tree(tree),
        puts,
    };
    assert_eq!(
        plan.verify(&mut repo, &mut buffers, limits, |_| Control::Continue)?
            .puts(),
        plan.puts.len()
    );
    Ok(())
}

#[test]
fn full_tree_reauthenticates_after_the_original_source_is_removed_and_rejects_a_renamed_manifest_child()
-> TestResult {
    let temp = Temporary::new()?;
    let source = temp.0.join("source");
    fixture(&source)?;
    let input = InputDir::open(&source)?;
    let expected_large = (2 * BLOCK_BYTES + 3) as u64;
    let expected_total = expected_large + 2 * b"same repeated plaintext".len() as u64;
    let mut scanned = false;
    let mut aggregate = Vec::new();
    let mut leaf_completed = false;
    let leaf = Path::new("nested").join("large");
    let mut report = |event: Event<'_>| {
        if let Event::Encoding {
            relative,
            completed,
            total,
            ..
        } = event
        {
            if relative.as_os_str().is_empty() && total == expected_total {
                aggregate.push(completed);
            }
            if relative == leaf.as_path() && completed == expected_large && total == expected_large
            {
                leaf_completed = true;
            }
        } else if matches!(event, Event::ScanComplete) {
            scanned = true;
        }
        Control::Continue
    };
    let measured = measure_tree_observed(
        Source::Indexed {
            input: &input,
            named_root: &source,
        },
        Encoding {
            buffers: &mut Buffers::new(),
            limits: Limits::default(),
            metadata: &mut OriginalMetadata,
            observer: Some(&mut report),
        },
        |_| Control::Continue,
    )?;
    assert!(scanned && leaf_completed);
    assert_eq!(aggregate.last(), Some(&expected_total));
    assert!(aggregate.windows(2).all(|values| values[0] < values[1]));
    let mut repo = Repository::open(temp.0.join("objects"))?;
    let (tree, puts) = prepare_tree(
        &mut repo,
        Source::Full(&input),
        &mut Buffers::new(),
        Limits::default(),
        |_| Control::Continue,
    )?;
    assert_eq!(tree.objects.len(), 6);
    assert_eq!(measured.len(), tree.objects.len());
    for (expected, measured) in tree.objects.iter().zip(measured) {
        assert_eq!(
            crate::input_tree::protocol_path(&measured.relative)?,
            expected.path
        );
        assert_eq!(measured.content, expected.content);
    }
    assert!(tree.sources.is_empty());
    assert!(tree.objects.last().is_some_and(|object| object.directory
        && object.path.is_empty()
        && object.content == tree.root));
    let a = tree
        .objects
        .iter()
        .find(|object| object.path == b"a")
        .ok_or("missing a object")?;
    let b = tree
        .objects
        .iter()
        .find(|object| object.path == b"b")
        .ok_or("missing b object")?;
    assert_eq!(a.content, b.content);
    assert_eq!(a.put_count, 1);
    assert_eq!(b.put_count, 1);
    assert_ne!(a.first_put, b.first_put);
    assert_eq!(puts[a.first_put], puts[b.first_put]);
    let root = tree.root;
    let mut seen = Vec::new();
    let verified = Buffers::new().visit_directory(
        &mut repo,
        root,
        Limits::default().file,
        dir::Limits::default(),
        |entry| {
            let raw = entry.entry();
            let name = dir::filename(raw.metadata.items()).ok_or(crate::Error::Corrupt)?;
            let Uri::Content(content) = raw.uri()? else {
                return Err(crate::Error::Corrupt);
            };
            seen.push((name.to_vec(), content));
            Ok(())
        },
    )?;
    assert_eq!(verified.content(), root);
    assert_eq!(seen.len(), 4);
    drop(input);
    fs::remove_dir_all(&source)?;
    let mut plan = Plan {
        artifact: Artifact::Tree(tree),
        puts,
    };
    let checked = plan.verify(&mut repo, &mut Buffers::new(), Limits::default(), |_| {
        Control::Continue
    })?;
    assert_eq!(checked.puts(), plan.puts.len());
    assert_eq!(checked.bytes(), plan.stored_bytes()?);
    let Artifact::Tree(tree) = &mut plan.artifact else {
        return Err("missing actual tree".into());
    };
    tree.objects
        .iter_mut()
        .find(|object| object.path == b"a")
        .ok_or("missing a object")?
        .path = b"renamed".to_vec();
    assert!(
        plan.verify(&mut repo, &mut Buffers::new(), Limits::default(), |_| {
            Control::Continue
        })
        .is_err()
    );
    Ok(())
}
#[test]
fn indexed_tree_rejects_a_name_for_a_different_directory() -> TestResult {
    use crate::{TreeError, input_tree::SourceError};

    let temp = Temporary::new()?;
    let opened = temp.0.join("opened");
    let other = temp.0.join("other");
    fs::create_dir(&opened)?;
    fs::create_dir(&other)?;
    fs::write(opened.join("original"), b"source data")?;
    let input = InputDir::open(&opened)?;
    let mut repo = Repository::open(temp.0.join("objects"))?;
    let mut buffers = Buffers::new();
    let limits = Limits::default();
    let source = Source::Indexed {
        input: &input,
        named_root: &other,
    };
    let refused = prepare_tree(&mut repo, source, &mut buffers, limits, |_| {
        Control::Continue
    });
    assert!(matches!(refused, Err(Error::Tree(cause))
        if matches!(*cause, TreeError::Source(SourceError::Changed))));
    let refused = measure_tree(source, &mut buffers, limits, |_| Control::Continue);
    assert!(matches!(refused, Err(Error::Tree(cause))
        if matches!(*cause, TreeError::Source(SourceError::Changed))));

    let (tree, _) = prepare_tree(
        &mut repo,
        Source::Full(&input),
        &mut buffers,
        limits,
        |_| Control::Continue,
    )?;
    assert!(tree.sources.is_empty());
    assert_eq!(tree.objects.len(), 2);
    assert_eq!(tree.objects[0].path, b"original");
    Ok(())
}

#[test]
fn indexed_tree_keeps_three_original_source_bindings_and_full_directories_then_refuses_a_changed_source()
-> TestResult {
    let temp = Temporary::new()?;
    let source = temp.0.join("source");
    fixture(&source)?;
    let input = InputDir::open(&source)?;
    let mut repo = Repository::open(temp.0.join("objects"))?;
    let (tree, puts) = prepare_tree(
        &mut repo,
        Source::Indexed {
            input: &input,
            named_root: &source,
        },
        &mut Buffers::new(),
        Limits::default(),
        |_| Control::Continue,
    )?;
    assert_eq!(tree.sources.len(), 3);
    assert_eq!(tree.objects.len(), 6);
    for object in &tree.objects {
        let rows = &puts[object.first_put..object.first_put + object.put_count];
        if object.directory {
            assert!(object.indexed.is_none());
            assert!(rows.iter().all(|put| matches!(put.kind, 1 | 2)));
        } else {
            assert!(object.indexed.is_some());
            assert!(rows.iter().any(|put| put.kind == 6));
            for leaf in rows.iter().filter(|put| put.kind == 6) {
                assert_eq!(leaf.payload.bytes, 72);
            }
        }
    }
    let a = tree
        .objects
        .iter()
        .find(|object| object.path == b"a")
        .ok_or("missing a object")?;
    let b = tree
        .objects
        .iter()
        .find(|object| object.path == b"b")
        .ok_or("missing b object")?;
    let a_source = &tree.sources[a.indexed.ok_or("missing indexed source")?];
    let b_source = &tree.sources[b.indexed.ok_or("missing indexed source")?];
    assert_eq!(a_source.file_id, b_source.file_id);
    assert_ne!(a_source.path, b_source.path);
    let plan = Plan {
        artifact: Artifact::Tree(tree),
        puts,
    };
    let checked = plan.verify(&mut repo, &mut Buffers::new(), Limits::default(), |_| {
        Control::Continue
    })?;
    assert_eq!(checked.puts(), plan.puts.len());
    fs::write(source.join("a"), b"changed native source!!")?;
    assert!(
        plan.verify(&mut repo, &mut Buffers::new(), Limits::default(), |_| {
            Control::Continue
        })
        .is_err()
    );
    Ok(())
}
