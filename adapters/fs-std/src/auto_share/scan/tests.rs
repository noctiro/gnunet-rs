use super::{ScanError, ScanLimits, SourceError, Stop, Watch, single, tree};
use crate::{
    Buffers, Control, FileIdentity,
    extraction::{self, InspectionInput, MetadataSettings},
    input_tree::FrameSource,
    network::BlockOptions,
    publication::{self, auto_prepare, plan},
};
use gnunet_native::filesystem::Directory;
use gnunet_types::AbsoluteTime;
use std::{fs, io, path::PathBuf, time::SystemTime};

struct Scratch(PathBuf);

impl Scratch {
    fn create(test: &str) -> io::Result<Self> {
        let tmp = std::env::temp_dir();
        let name = format!("gnunet-auto-share-{test}-{}", std::process::id());
        Directory::open(&tmp)?.create_private_directory(name.as_ref())?;
        Ok(Self(tmp.join(name)))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn directory_tree_refuses_replacement_after_parent_listing() -> Result<(), ScanError> {
    let scratch = Scratch::create("scan-replacement").map_err(SourceError::from)?;
    let selected = scratch.0.join("selected");
    fs::create_dir_all(selected.join("original")).map_err(SourceError::from)?;
    let parent = Directory::open(&scratch.0).map_err(SourceError::from)?;
    let limits = ScanLimits::default();
    let listing = FrameSource::scan(
        parent.into_file(),
        limits.children,
        limits.name_bytes,
        limits.names_bytes,
    )?;
    let listed = listing.names[0].stamp;
    let child = listing.open(0)?;
    fs::rename(selected.join("original"), selected.join("replacement"))
        .map_err(SourceError::from)?;
    child
        .set_modified(SystemTime::UNIX_EPOCH)
        .map_err(SourceError::from)?;

    assert!(matches!(
        tree(child, listed, limits, &Stop::default(), None),
        Err(ScanError::Changed)
    ));
    Ok(())
}

#[test]
fn nested_state_identity_cannot_enter_the_publication_tree()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::create("state-alias")?;
    let state = scratch.0.join("nested/alternate-name");
    fs::create_dir_all(&state)?;
    let watch = Watch {
        root: scratch.0.clone(),
        root_id: FileIdentity::of(Directory::open(&scratch.0)?.as_file())?,
        state_id: FileIdentity::of(Directory::open(&state)?.as_file())?,
    };
    let limits = ScanLimits::default();
    let stop = Stop::default();
    assert!(matches!(
        super::observe(&watch, limits, &stop),
        Err(ScanError::StateOverlap)
    ));
    assert!(matches!(
        single(&watch, b"nested", limits, &stop),
        Err(ScanError::StateOverlap)
    ));
    Ok(())
}

#[test]
fn reserved_root_names_are_excluded_before_opening() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::create("reserved-root")?;
    let state = scratch.0.join(".auto-share-rust");
    fs::create_dir(&state)?;
    let selected = scratch.0.join("selected");
    fs::create_dir(&selected)?;
    fs::write(selected.join(".auto-share-content"), b"publish this file")?;
    std::os::unix::fs::symlink("does-not-exist", scratch.0.join(".auto-share-unreadable"))?;
    let watch = Watch {
        root: scratch.0.clone(),
        root_id: FileIdentity::of(Directory::open(&scratch.0)?.as_file())?,
        state_id: FileIdentity::of(Directory::open(&state)?.as_file())?,
    };
    let limits = ScanLimits::default();
    let stop = Stop::default();
    let snapshot = super::observe(&watch, limits, &stop)?;
    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(snapshot.entries[0].name, b"selected");
    assert_eq!(snapshot.objects, 2);
    assert!(matches!(
        single(&watch, b".auto-share-unreadable", limits, &stop),
        Err(ScanError::Source(SourceError::Unsupported))
    ));
    assert!(matches!(
        super::observe(
            &watch,
            ScanLimits {
                objects: 3,
                ..limits
            },
            &stop
        ),
        Err(ScanError::Limit)
    ));
    Ok(())
}

#[test]
fn top_level_names_move_to_the_snapshot_with_one_charge() -> Result<(), Box<dyn std::error::Error>>
{
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let scratch = Scratch::create("name-budget")?;
    let watched = scratch.0.join("watched");
    fs::create_dir(&watched)?;
    fs::write(watched.join("first"), b"test")?;
    let mut second = b"second-\xff".as_slice();
    if let Err(error) = fs::write(watched.join(OsStr::from_bytes(second)), b"test") {
        if error.raw_os_error() != Some(nix::libc::EILSEQ) {
            return Err(error.into());
        }
        second = "second-中".as_bytes();
        fs::write(watched.join(OsStr::from_bytes(second)), b"test")?;
    }
    let names = [b"first".as_slice(), second];
    let watch = Watch {
        root_id: FileIdentity::of(Directory::open(&watched)?.as_file())?,
        root: watched,
        state_id: FileIdentity::of(Directory::open(&scratch.0)?.as_file())?,
    };
    let mut limits = ScanLimits {
        names_bytes: names.iter().map(|name| name.len()).sum(),
        ..ScanLimits::default()
    };
    let stop = Stop::default();
    let snapshot = super::observe(&watch, limits, &stop)?;
    assert!(
        snapshot
            .entries
            .iter()
            .map(|entry| entry.name.as_slice())
            .eq(names)
    );
    limits.names_bytes -= 1;
    assert!(matches!(
        super::observe(&watch, limits, &stop),
        Err(ScanError::Source(SourceError::Limit))
    ));
    Ok(())
}

#[test]
fn selected_source_refuses_replaced_watched_root() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::create("selected-source")?;
    let watched = scratch.0.join("watched");
    let saved = scratch.0.join("retained");
    let foreign = scratch.0.join("foreign");
    let output = scratch.0.join("output");
    fs::create_dir_all(watched.join("selected/original"))?;
    fs::create_dir_all(foreign.join("selected/replacement"))?;
    fs::create_dir(&output)?;

    let watch = Watch {
        root: watched.clone(),
        root_id: FileIdentity::of(Directory::open(&watched)?.as_file())?,
        state_id: FileIdentity::of(Directory::open(&output)?.as_file())?,
    };
    let selected = single(&watch, b"selected", ScanLimits::default(), &Stop::default())?;
    fs::rename(&watched, &saved)?;
    fs::rename(&foreign, &watched)?;

    let mut seen = Vec::new();
    extraction::inspect_trimmed_bound(
        InspectionInput::Selected(&selected.source),
        extraction::Limits::default(),
        extraction::Policy::default(),
        MetadataSettings::default(),
        |_| Control::Continue,
        |object, _| {
            seen.push(object.relative);
            Ok(())
        },
        |_| Ok(()),
    )?;
    assert_eq!(seen, [PathBuf::new(), PathBuf::from("original")]);

    let request = auto_prepare::Request::new(
        BlockOptions {
            expiration: AbsoluteTime::from_micros(1),
            priority: 1,
            anonymity: 1,
            replication: 1,
        },
        publication::Limits::default(),
        auto_prepare::Policy::default(),
        auto_prepare::Annotations::metadata_only(MetadataSettings::default()),
        auto_prepare::Placement::Content,
    )?;
    let result = auto_prepare::prepare_owned(
        auto_prepare::Destination::new(&output, &Directory::open(&output)?),
        selected.source,
        &mut Buffers::new(),
        request,
        |_| Control::Continue,
    );
    assert!(matches!(
        result,
        Err(auto_prepare::Failure::Plan(plan::Error::MetadataSource(error)))
            if matches!(error.downcast_ref(), Some(extraction::Error::Source(SourceError::Changed)))
    ));
    assert!(fs::read_dir(&output)?.next().is_none());

    fs::rename(&watched, &foreign)?;
    fs::rename(&saved, &watched)?;
    let restored = single(&watch, b"selected", ScanLimits::default(), &Stop::default())?;
    assert_eq!(restored.entry, selected.entry);
    Ok(())
}
