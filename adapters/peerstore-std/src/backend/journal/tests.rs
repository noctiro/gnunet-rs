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
    // SHA-512 of the on-disk prefix followed by the two payload slices.
    expected.extend_from_slice(&[
        0xc8, 0x02, 0xdd, 0x08, 0xf3, 0x53, 0x19, 0x28, 0xfe, 0xcf, 0x85, 0x14, 0xd1, 0xaa, 0xce,
        0xac, 0x61, 0x79, 0xd0, 0xb9, 0x0a, 0xdd, 0x8c, 0x57, 0x71, 0xc6, 0xe0, 0xd7, 0x3e, 0x24,
        0x3b, 0x86, 0x68, 0x62, 0x06, 0xdc, 0x8a, 0xd8, 0xb4, 0x52, 0x08, 0x9f, 0x0f, 0x29, 0xe4,
        0x80, 0x6e, 0xbe, 0x15, 0xfb, 0xd0, 0x8f, 0xaa, 0x73, 0x91, 0x33, 0x4c, 0xde, 0x53, 0xc6,
        0x2d, 0x5d, 0x22, 0x67,
    ]);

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

#[test]
fn replay_replaces_snapshot_rows_and_later_rows_in_uid_order()
-> Result<(), Box<dyn std::error::Error>> {
    use gnunet_peerstore::{Envelope, Filter, Record};

    let mut wal = header(3).to_vec();
    let record = |wal: &mut Vec<u8>, kind, sequence, peer, expiry, options, value: &[u8]| {
        let frame = Envelope {
            rid: 0,
            reserved: 0,
            options,
            record: Record {
                peer: [peer; 32],
                subsystem: Some(b"dht"),
                key: Some(b"hello"),
                expiry,
                value,
            },
        }
        .prepare_store()?
        .encode_owned()?;
        Transaction::new(kind, sequence, [frame.bytes(), &[]])?.write(wal)?;
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    record(&mut wal, Kind::Snapshot, 1, 1, 100, 1, b"first")?;
    record(&mut wal, Kind::Snapshot, 2, 1, 100, 0, b"second")?;
    record(&mut wal, Kind::Snapshot, 3, 2, 10, 0, b"expired")?;
    record(&mut wal, Kind::Store, 4, 3, 100, 0, b"other")?;
    record(&mut wal, Kind::Store, 5, 1, 100, 1, b"snapshot replaced")?;
    Transaction::new(Kind::Expire, 6, [&11u64.to_be_bytes(), &[]])?.write(&mut wal)?;
    record(&mut wal, Kind::Store, 7, 3, 100, 1, b"tail replaced")?;
    let end = wal.len() as u64;
    let (replay, catalog) = replay::read(&mut wal.as_slice(), Recovery::new(4, 1024), end)?;
    assert_eq!((replay.sequence, replay.end), (7, end));
    assert!(catalog.rows().iter().map(Stored::sequence).eq([5, 7]));

    let filter = |peer| Filter {
        peer: Some([peer; 32]),
        subsystem: Some(b"dht"),
        key: Some(b"hello"),
    };
    assert_eq!(
        catalog.next(filter(1), 0).map(|row| row.record.value),
        Some(b"snapshot replaced".as_slice())
    );
    assert!(catalog.next(filter(2), 0).is_none());
    assert_eq!(
        catalog.next(filter(3), 0).map(|row| row.record.value),
        Some(b"tail replaced".as_slice())
    );
    Ok(())
}
