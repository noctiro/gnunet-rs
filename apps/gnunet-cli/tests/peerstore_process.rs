//! The selected CLI must reject a pipe before starting its IPC timer.
#![cfg(all(unix, feature = "peerstore"))]

use std::{
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[test]
fn store_rejects_a_fifo_without_a_writer() -> Result<(), Box<dyn std::error::Error>> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let fifo = directory.path().join("fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR)?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_gnunet-cli"))
        .args(["peerstore", "store"])
        .arg(directory.path().join("unused"))
        .args(["test", &"0".repeat(64), "key"])
        .arg(fifo)
        .args(["--timeout-ms", "10"])
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait()?.is_none() {
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err("PEERSTORE waited for a FIFO writer".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output()?;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr)?.contains("VALUE_FILE must be a regular file"));
    Ok(())
}
