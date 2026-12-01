#![expect(
    clippy::panic_in_result_fn,
    reason = "Assert the actual bytes retained by the test writer"
)]
use super::*;

#[derive(Default)]
struct ShortWriter {
    bytes: Vec<u8>,
    calls: usize,
    interrupt_at: Option<usize>,
}

impl Write for ShortWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.write_vectored(&[IoSlice::new(bytes)])
    }

    fn write_vectored(&mut self, slices: &[IoSlice<'_>]) -> io::Result<usize> {
        self.calls += 1;
        if self.interrupt_at == Some(self.calls) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let mut written = 0;
        for bytes in slices {
            let n = bytes.len().min(7 - written);
            self.bytes.extend_from_slice(&bytes[..n]);
            written += n;
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn short_journal_writes_resume_across_slices_but_never_retry_interruptions()
-> Result<(), Box<dyn std::error::Error>> {
    let payload = [b"first".as_slice(), b"second".as_slice()];
    let transaction = Transaction::new(Kind::Store, 1, payload)?;
    let mut expected = vec![0, 0, 0, 11, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0];
    expected.extend_from_slice(b"firstsecond");
    let hash = Sha512::digest(&expected);
    expected.extend_from_slice(&hash);

    let mut short = ShortWriter::default();
    transaction.write(&mut short)?;
    assert_eq!(short.bytes, expected);

    let mut interrupted = ShortWriter {
        interrupt_at: Some(3),
        ..ShortWriter::default()
    };
    assert_eq!(
        transaction.write(&mut interrupted).err().map(|e| e.kind()),
        Some(io::ErrorKind::Interrupted)
    );
    assert_eq!(interrupted.calls, 3);
    assert_eq!(interrupted.bytes, expected[..14]);
    Ok(())
}
