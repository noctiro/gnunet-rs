//! Run the installed helper and decode the frames received by a scanner.

use gnunet_fs::metadata::{self, Decoded, Limits, Mode};
use gnunet_wire::official::{Frame, message_type as ty};
use std::{
    error::Error,
    fs,
    path::Path,
    process::{Command, Output},
};

fn helper() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gnunet-helper-fs-publish"));
    command.env_remove("GNUNET_FS_EXTRACTOR_LIBRARY");
    command
}

fn frames(output: &Output) -> Result<Vec<Frame<'_>>, Box<dyn Error>> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut bytes = output.stdout.as_slice();
    let mut frames = Vec::new();
    while !bytes.is_empty() {
        let (frame, next) = Frame::decode_prefix(bytes)?;
        frames.push(frame);
        bytes = next;
    }
    Ok(frames)
}

fn nul_path(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    let value = path.as_os_str();
    #[cfg(unix)]
    let bytes = std::os::unix::ffi::OsStrExt::as_bytes(value);
    #[cfg(not(unix))]
    let bytes = value
        .to_str()
        .ok_or("fixture path is not UTF-8")?
        .as_bytes();
    let mut c = bytes.to_vec();
    c.push(0);
    Ok(c)
}

#[test]
fn scanner_receives_nested_paths_then_reverse_dfs_metadata() -> Result<(), Box<dyn Error>> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let root = directory.path();
    let nested = root.join("nested");
    fs::create_dir(&nested)?;
    let empty = root.join("empty");
    fs::create_dir(&empty)?;
    let files = [
        root.join("name with spaces.txt"),
        nested.join("one.txt"),
        nested.join("two.txt"),
    ];
    for file in &files {
        fs::write(file, b"test fixture")?;
    }

    let output = helper().arg(root).arg("-").output()?;
    let frames = frames(&output)?;
    let mut frames = frames.as_slice();
    let mut announced = Vec::new();
    let mut directories = Vec::new();
    let mut depth = 0_usize;
    loop {
        let (frame, rest) = frames.split_first().ok_or("missing COUNTING_DONE")?;
        frames = rest;
        match frame.header().message_type() {
            ty::FS_PUBLISH_HELPER_PROGRESS_DIRECTORY if frame.payload() == b"..\0" => {
                depth = depth.checked_sub(1).ok_or("unexpected directory leave")?;
            }
            ty::FS_PUBLISH_HELPER_PROGRESS_DIRECTORY => {
                directories.push(frame.payload());
                depth += 1;
            }
            ty::FS_PUBLISH_HELPER_PROGRESS_FILE => {
                assert!(depth > 0);
                announced.push(frame.payload());
            }
            ty::FS_PUBLISH_HELPER_COUNTING_DONE => {
                assert_eq!(depth, 0);
                assert!(frame.payload().is_empty());
                break;
            }
            _ => return Err("unexpected counting frame".into()),
        }
    }
    assert_eq!(
        directories,
        [nul_path(root)?, nul_path(&empty)?, nul_path(&nested)?]
    );
    assert_eq!(announced.len(), files.len());
    for path in files {
        assert!(announced.contains(&nul_path(&path)?.as_slice()));
    }
    let empty_v2 = [0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0];
    for path in announced.into_iter().rev() {
        let (frame, rest) = frames.split_first().ok_or("missing metadata frame")?;
        frames = rest;
        assert_eq!(
            frame.header().message_type(),
            ty::FS_PUBLISH_HELPER_META_DATA
        );
        assert_eq!(
            frame.payload().strip_prefix(path),
            Some(empty_v2.as_slice())
        );
    }
    let [finished] = frames else {
        return Err("expected exactly one final frame".into());
    };
    assert_eq!(
        finished.header().message_type(),
        ty::FS_PUBLISH_HELPER_FINISHED
    );
    assert!(finished.payload().is_empty());
    Ok(())
}

#[test]
fn default_scan_serializes_native_metadata() -> Result<(), Box<dyn Error>> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let path = directory.path().join("publication.html");
    fs::write(&path, b"<html><title>Publish helper fixture</title></html>")?;
    let output = helper().arg(&path).output()?;
    let frames = frames(&output)?;
    let [progress, counted, data, finished] = frames.as_slice() else {
        return Err("expected all four steps of a one-file scan".into());
    };
    assert_eq!(
        progress.header().message_type(),
        ty::FS_PUBLISH_HELPER_PROGRESS_FILE
    );
    assert_eq!(progress.payload(), nul_path(&path)?);
    assert_eq!(
        counted.header().message_type(),
        ty::FS_PUBLISH_HELPER_COUNTING_DONE
    );
    assert_eq!(
        data.header().message_type(),
        ty::FS_PUBLISH_HELPER_META_DATA
    );
    assert_eq!(
        finished.header().message_type(),
        ty::FS_PUBLISH_HELPER_FINISHED
    );
    let metadata = data
        .payload()
        .strip_prefix(progress.payload())
        .ok_or("missing metadata path")?;
    let mut scratch = [0; 4096];
    let Decoded::Present(container) = metadata::decode(
        metadata,
        &mut scratch,
        &mut gnunet_fs_codec::Inflate::new(),
        Limits::default(),
        Mode::Strict,
    )?
    else {
        return Err("expected present official v2 metadata".into());
    };
    assert!(
        container
            .items()
            .any(|record| record.kind == 4 && record.text() == Some(b"Publish helper fixture"))
    );
    Ok(())
}

#[test]
fn explicit_plugins_require_a_selected_library() -> Result<(), Box<dyn Error>> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let output = helper().arg(directory.path()).arg("pdf").output()?;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("GNUNET_FS_EXTRACTOR_LIBRARY"));
    Ok(())
}

#[test]
fn closed_scanner_pipe_stops_the_helper() -> Result<(), Box<dyn Error>> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let path = directory.path().join("source.txt");
    fs::write(&path, b"unread fixture")?;
    let (reader, writer) = std::io::pipe()?;
    drop(reader);
    let output = helper().arg(path).stdout(writer).output()?;
    assert_eq!(output.status.code(), Some(2));
    Ok(())
}

#[test]
fn missing_input_emits_a_recoverable_skip() -> Result<(), Box<dyn Error>> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let path = directory.path().join("missing.txt");
    let output = helper().arg(&path).arg("-").output()?;
    let frames = frames(&output)?;
    let [skip, counted, finished] = frames.as_slice() else {
        return Err("expected a skip and two phase markers".into());
    };
    assert_eq!(
        skip.header().message_type(),
        ty::FS_PUBLISH_HELPER_SKIP_FILE
    );
    assert_eq!(skip.payload(), nul_path(&path)?);
    assert_eq!(
        counted.header().message_type(),
        ty::FS_PUBLISH_HELPER_COUNTING_DONE
    );
    assert!(counted.payload().is_empty());
    assert_eq!(
        finished.header().message_type(),
        ty::FS_PUBLISH_HELPER_FINISHED
    );
    assert!(finished.payload().is_empty());
    Ok(())
}
