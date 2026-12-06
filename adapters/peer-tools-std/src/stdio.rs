//! Count bytes accepted by stdout until their explicit flush succeeds.
use crate::lifecycle::Cleanup;
use std::io::{self, Write};

pub(super) struct Output {
    owner: io::Stdout,
    unflushed: usize,
    cleanup: Cleanup,
}
impl Output {
    pub fn new(cleanup: Cleanup) -> Self {
        Self {
            owner: io::stdout(),
            unflushed: 0,
            cleanup,
        }
    }
    pub fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.unflushed
            .checked_add(bytes.len())
            .ok_or_else(|| io::Error::other("public output byte count overflow"))?;
        let written = self.owner.write(bytes)?;
        self.unflushed += written;
        Ok(written)
    }
    pub fn flush(&mut self) -> io::Result<()> {
        self.owner.flush()?;
        self.unflushed = 0;
        Ok(())
    }
}
impl Drop for Output {
    fn drop(&mut self) {
        if self.unflushed != 0 {
            self.cleanup.output(self.unflushed);
        }
    }
}
