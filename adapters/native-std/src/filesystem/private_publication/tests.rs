#![expect(
    clippy::panic_in_result_fn,
    reason = "assert native publication outcomes, held identities and the original file contents"
)]
use super::*;
use std::{fs, io::Write, os::unix::fs::symlink, path::PathBuf, sync::Barrier, thread};

type TestResult = Result<(), Box<dyn Error>>;

struct Scratch(PathBuf, Directory);

impl Scratch {
    fn new(name: &str) -> io::Result<Self> {
        let path = std::env::temp_dir().canonicalize()?;
        let name = format!("native-private-{name}-{}", std::process::id());
        let original = Directory::open(&path)?.create_private_directory(OsStr::new(&name))?;
        Ok(Self(path.join(name), original))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn unsupported_kernel_preserves_a_dangling_symlink_and_publishes_the_original_file() -> TestResult {
    let scratch = Scratch::new("file")?;
    let parent = &scratch.1;
    let name = OsStr::new("peer.new");
    let target = OsStr::new("peer.key");
    let mut file = parent.create_private_file(name)?;
    file.write_all(b"original")?;
    file.sync_all()?;
    let verify = || {
        if parent.same_file(name, &file)? {
            Ok(())
        } else {
            Err(io::Error::other("wrong staging file"))
        }
    };
    let access = PrivatePublication::new(parent)?;
    let competing = ExclusiveFile::try_lock(parent.open_namespace_lock()?)?;
    assert!(matches!(
        access.rename_with(name, target, verify, |_, _, _| Ok(false)),
        Err(RenameFailure::Refused(error)) if error.kind() == io::ErrorKind::WouldBlock
    ));
    drop(competing);
    symlink("missing", scratch.0.join(target))?;
    assert!(matches!(
        access.rename_with(name, target, verify, |_, _, _| Ok(false)),
        Err(RenameFailure::Refused(error)) if error.kind() == io::ErrorKind::AlreadyExists
    ));
    assert!(parent.same_file(name, &file)?);
    assert!(scratch.0.join(target).is_symlink());
    fs::remove_file(scratch.0.join(target))?;
    access.rename_with(name, target, verify, |_, _, _| Ok(false))?;
    assert!(parent.same_file(target, &file)?);
    assert_eq!(fs::read(scratch.0.join(target))?, b"original");
    assert!(
        matches!(parent.entry_info(name), Err(error) if error.kind() == io::ErrorKind::NotFound)
    );
    Ok(())
}

#[test]
fn cooperating_fallback_creators_cannot_replace_even_an_empty_directory() -> TestResult {
    let scratch = Scratch::new("directory")?;
    let parent = &scratch.1;
    let left = OsStr::new("left");
    let right = OsStr::new("right");
    let target = OsStr::new("store");
    let left_directory = parent.create_private_directory(left)?;
    let right_directory = parent.create_private_directory(right)?;
    let access = PrivatePublication::new(parent)?;
    let start = Barrier::new(2);
    let (a, b) = thread::scope(|scope| {
        let publish = |name, original| {
            start.wait();
            access.rename_with(
                name,
                target,
                || {
                    if parent.same_directory(name, original)? {
                        Ok(())
                    } else {
                        Err(io::Error::other("wrong staging directory"))
                    }
                },
                |_, _, _| Ok(false),
            )
        };
        let original = &left_directory;
        let a = scope.spawn(move || publish(left, original));
        let b = publish(right, &right_directory);
        a.join().map(|a| (a, b))
    })
    .map_err(|_| "fallback publisher panicked")?;
    let (winner, loser, remaining_name, remaining) = match (a, b) {
        (Ok(()), Err(RenameFailure::Refused(loser))) => {
            (&left_directory, loser, right, &right_directory)
        }
        (Err(RenameFailure::Refused(loser)), Ok(())) => {
            (&right_directory, loser, left, &left_directory)
        }
        other => return Err(format!("expected one publication and one refusal: {other:?}").into()),
    };
    assert!(matches!(
        loser.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::AlreadyExists
    ));
    assert!(matches!(
        access.rename_with(remaining_name, target, || Ok(()), |_, _, _| Ok(false)),
        Err(RenameFailure::Refused(error)) if error.kind() == io::ErrorKind::AlreadyExists
    ));
    assert!(parent.same_directory(target, winner)?);
    assert!(parent.same_directory(remaining_name, remaining)?);
    Ok(())
}
