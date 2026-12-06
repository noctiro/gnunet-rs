//! Embedded PEERSTORE journal and the TRANSPORT address-source adapter.
use gnunet_hello::{AbsoluteTime, Limits, NormalizedMessage, SignatureProfile, WorkspaceError};
use gnunet_peerstore::Row;
use gnunet_transport::PeerId;
use gnunet_transport_ipc_host::{
    AddressStore, AddressWrite,
    discovery::{AddressSource, DiscoveryCursor, Visit, VisitControl},
};
use gnunet_types::Error;
use gnunet_wire::official::{
    Frame, MAX_MESSAGE_SIZE,
    peerstore::{
        HELLO_KEY, HELLO_SUBSYSTEM, Record as WireRecord, TRANSPORT_URL_KEY,
        TRANSPORT_URL_SUBSYSTEM,
    },
};
use std::num::NonZeroUsize;
#[cfg(test)]
use std::{fs, path::PathBuf};

mod journal;

pub use journal::{
    HelloProfiles, Journal, JournalFailure, ManagedAddress, ManagedQuota,
    Transaction as JournalTransaction,
};

#[cfg(test)]
struct Record {
    peer: PeerId,
    subsystem: Vec<u8>,
    key: Vec<u8>,
    value: Vec<u8>,
    expiry: u64,
}

fn cstring(bytes: &[u8]) -> Result<&[u8], Error> {
    let text = bytes.strip_suffix(&[0]).ok_or(Error::Malformed)?;
    if text.contains(&0) {
        return Err(Error::Malformed);
    }
    Ok(text)
}

impl AddressStore for Journal {
    fn cache_address(&mut self, write: AddressWrite) {
        if store_address(self, write.peer(), write.value(), write.expiration()).is_err() {
            self.record_cache_failure();
        }
    }
}

fn store_address(
    journal: &mut Journal,
    peer: PeerId,
    value: &[u8],
    expiration: AbsoluteTime,
) -> Result<(), Error> {
    gnunet_peerstore::Storage::store(
        journal,
        WireRecord {
            peer: peer.0,
            subsystem: Some(TRANSPORT_URL_SUBSYSTEM),
            key: Some(TRANSPORT_URL_KEY),
            value,
            expiry: expiration.as_micros(),
        },
        false,
    )
    .map(|_| ())
}

const DISCOVERY_HELLO: Limits = Limits {
    maximum_input_bytes: MAX_MESSAGE_SIZE,
    maximum_address_bytes: 8192,
    maximum_addresses: 128,
};
// The journal bounds the cheap peer/expiry search. Bound matching records
// separately so invalid HELLOs cannot consume an entire turn of verification.
const DISCOVERY_RECORDS_PER_VISIT: usize = 16;

struct DiscoveryScan<'a> {
    remaining: usize,
    visitor: &'a mut dyn FnMut(&[u8]) -> Result<VisitControl, Error>,
    normalized: Vec<u8>,
}

impl DiscoveryScan<'_> {
    fn hello(
        &mut self,
        row: Row<'_>,
        profile: SignatureProfile,
        now: AbsoluteTime,
        first: usize,
    ) -> Result<Option<usize>, Error> {
        let value = row.record.value;
        if value.len() > DISCOVERY_HELLO.maximum_input_bytes {
            return Ok(None);
        }
        // A PEERSTORE value can carry trailing bytes outside the declared frame.
        let Ok((frame, _)) = Frame::decode_prefix(value) else {
            return Ok(None);
        };
        let parsed = match NormalizedMessage::from_frame(frame, None, DISCOVERY_HELLO) {
            Ok(parsed) => parsed,
            Err(WorkspaceError::Input(_)) => return Ok(None),
            Err(WorkspaceError::Allocation) => return Err(Error::Capacity),
        };
        let hello = parsed.hello();
        if hello.peer().as_bytes() != &row.record.peer || hello.verify_at(profile, now).is_err() {
            return Ok(None);
        }
        // HELLO verification supplies discovery hints. Communicator and peer
        // authentication still own the address validation.
        for (ordinal, addr) in hello.addresses().enumerate().skip(first) {
            if self.remaining == 0 {
                return Ok(Some(ordinal));
            }
            self.normalized.clear();
            self.normalized
                .try_reserve(addr.scheme().len() + 1 + addr.body().len())
                .map_err(|_| Error::Capacity)?;
            self.normalized.extend_from_slice(addr.scheme());
            self.normalized.push(b'-');
            self.normalized.extend_from_slice(addr.body());
            self.remaining -= 1;
            if (self.visitor)(&self.normalized)? == VisitControl::Pause {
                return Ok(Some(ordinal));
            }
        }
        Ok(None)
    }
}

// Position with offset zero resumes after the row. A nonzero offset names the
// original row and the one-based ordinal of the next candidate in that row.
fn resume_in(row: Row<'_>, ordinal: usize) -> Visit {
    Visit {
        cursor: DiscoveryCursor::from_position(row.sequence, ordinal as u64 + 1),
        finished: false,
    }
}

impl AddressSource for Journal {
    fn visit(
        &mut self,
        peer: PeerId,
        utc: u64,
        start: DiscoveryCursor,
        quantum: NonZeroUsize,
        visitor: &mut dyn FnMut(&[u8]) -> Result<VisitControl, Error>,
    ) -> Result<Visit, Error> {
        let (sequence, offset) = start.position();
        let (after, ordinal) = if offset == 0 {
            (sequence, 0)
        } else {
            (
                sequence.checked_sub(1).ok_or(Error::InvalidInput)?,
                usize::try_from(offset - 1).map_err(|_| Error::InvalidInput)?,
            )
        };
        let mut scan = DiscoveryScan {
            remaining: quantum.get(),
            visitor,
            normalized: Vec::new(),
        };
        let profile = self.hello_profiles().discovery;
        let now = AbsoluteTime::from_micros(utc);
        let mut records = 0;
        for row in self.committed_after(after) {
            let record = row.record;
            if record.peer != peer.0 || record.expiry <= utc {
                continue;
            }
            let first = if row.sequence == sequence { ordinal } else { 0 };
            let is_url = record.subsystem == Some(TRANSPORT_URL_SUBSYSTEM)
                && record.key == Some(TRANSPORT_URL_KEY);
            let is_hello =
                record.subsystem == Some(HELLO_SUBSYSTEM) && record.key == Some(HELLO_KEY);
            if !is_url && !is_hello {
                continue;
            }
            if scan.remaining == 0 || records == DISCOVERY_RECORDS_PER_VISIT {
                return Ok(resume_in(row, first));
            }
            records += 1;
            if is_url {
                if let Ok(address) = cstring(record.value)
                    && first == 0
                {
                    scan.remaining -= 1;
                    if (scan.visitor)(address)? == VisitControl::Pause {
                        return Ok(resume_in(row, 0));
                    }
                }
            } else if let Some(next) = scan.hello(row, profile, now, first)? {
                return Ok(resume_in(row, next));
            }
        }
        Ok(Visit {
            cursor: DiscoveryCursor::from_position(self.sequence(), 0),
            finished: true,
        })
    }
}

#[cfg(test)]
mod discovery_tests {
    use super::*;
    use gnunet_eddsa::EddsaPrivateKey;
    use gnunet_hello::HelloBuilder;
    use gnunet_peerstore::Storage;
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _removed = fs::remove_dir_all(&self.0);
        }
    }
    fn directory() -> Result<Cleanup, Error> {
        let mut random = [0; 16];
        gnunet_native::entropy::fill(&mut random).map_err(|_| Error::Entropy)?;
        let p = std::env::temp_dir().join(format!(
            "gnunet-rs-discovery-{:032x}",
            u128::from_ne_bytes(random)
        ));
        fs::create_dir(&p).map_err(|_| Error::Storage)?;
        Ok(Cleanup(p))
    }
    fn record(peer: PeerId, subsystem: &[u8], key: &[u8], value: Vec<u8>, expiry: u64) -> Record {
        Record {
            peer,
            subsystem: subsystem.to_vec(),
            key: key.to_vec(),
            value,
            expiry,
        }
    }
    fn hello_message(key: &EddsaPrivateKey) -> Result<Vec<u8>, Error> {
        let mut scratch = [0; 1024];
        let mut builder = HelloBuilder::new(&mut scratch, DISCOVERY_HELLO);
        builder.add_address(b"tcp://127.0.0.1:42")?;
        builder.add_address(b"udp://127.0.0.1:43")?;
        let hello = builder.sign(
            key,
            AbsoluteTime::from_micros(999),
            SignatureProfile::Gnunet029,
        )?;
        let mut bytes = vec![0; hello.message_len()?];
        hello.encode_message(&mut bytes)?;
        Ok(bytes)
    }
    #[test]
    fn actual_journal_lookup_filters_original_peer_and_resumes_past_unsupported_candidates()
    -> Result<(), Error> {
        let d = directory()?;
        let mut j = Journal::open(d.0.join("db"))?;
        let peer = PeerId([9; 32]);
        j.store(
            record(
                PeerId([8; 32]),
                b"transport",
                b"transport-communicator-url",
                b"tcp-foreign\0".to_vec(),
                999,
            ),
            false,
        )?;
        j.store(
            record(
                peer,
                b"transport",
                b"transport-communicator-url",
                b"tcp-expired\0".to_vec(),
                100,
            ),
            false,
        )?;
        j.store(
            record(
                peer,
                b"transport",
                b"transport-communicator-url",
                b"udp-first\0".to_vec(),
                999,
            ),
            false,
        )?;
        j.store(
            record(
                peer,
                b"transport",
                b"transport-communicator-url",
                b"tcp-second\0".to_vec(),
                999,
            ),
            false,
        )?;
        let mut seen = Vec::new();
        let one = j.visit(
            peer,
            100,
            DiscoveryCursor::START,
            NonZeroUsize::MIN,
            &mut |a| {
                seen.push(a.to_vec());
                Ok(VisitControl::Continue)
            },
        )?;
        assert_eq!(seen, [b"udp-first".to_vec()]);
        assert!(!one.finished);
        let two = j.visit(peer, 100, one.cursor, NonZeroUsize::MIN, &mut |a| {
            seen.push(a.to_vec());
            Ok(VisitControl::Continue)
        })?;
        assert_eq!(seen, [b"udp-first".to_vec(), b"tcp-second".to_vec()]);
        assert!(two.finished);
        Ok(())
    }
    #[test]
    fn hello_records_check_declared_frames_and_keep_addresses_as_hints() -> Result<(), Error> {
        let d = directory()?;
        let mut j = Journal::open(d.0.join("db"))?;
        let key = EddsaPrivateKey::from_seed([9; 32]);
        let peer = PeerId(*key.public_key().as_bytes());
        j.store(
            record(
                peer,
                b"peerstore",
                b"peerstore-peer-hello-uri",
                vec![0, 255],
                999,
            ),
            false,
        )?;
        let bytes = hello_message(&key)?;
        j.store(
            record(
                PeerId([2; 32]),
                b"peerstore",
                b"peerstore-peer-hello-uri",
                bytes.clone(),
                999,
            ),
            false,
        )?;
        let mut invalid = bytes.clone();
        invalid[8] ^= 1;
        j.store(
            record(
                peer,
                b"peerstore",
                b"peerstore-peer-hello-uri",
                invalid,
                999,
            ),
            false,
        )?;
        let mut truncated = bytes.clone();
        truncated.truncate(truncated.len() - 1);
        j.store(
            record(peer, HELLO_SUBSYSTEM, HELLO_KEY, truncated, 999),
            false,
        )?;
        let mut prefixed = bytes;
        prefixed.extend_from_slice(b"trailing PEERSTORE bytes");
        j.store(
            record(peer, HELLO_SUBSYSTEM, HELLO_KEY, prefixed, 999),
            false,
        )?;
        let mut seen = Vec::new();
        let result = j.visit(
            peer,
            100,
            DiscoveryCursor::START,
            NonZeroUsize::new(8).ok_or(Error::InvalidInput)?,
            &mut |a| {
                seen.push(a.to_vec());
                Ok(VisitControl::Continue)
            },
        )?;
        assert!(result.finished);
        seen.sort();
        assert_eq!(
            seen,
            [b"tcp-127.0.0.1:42".to_vec(), b"udp-127.0.0.1:43".to_vec()]
        );
        Ok(())
    }
    #[test]
    fn pause_does_not_consume_original_source_position() -> Result<(), Error> {
        let d = directory()?;
        let mut j = Journal::open(d.0.join("db"))?;
        let peer = PeerId([9; 32]);
        store_address(
            &mut j,
            peer,
            b"tcp-original\0",
            AbsoluteTime::from_micros(999),
        )?;
        let one = j.visit(
            peer,
            100,
            DiscoveryCursor::START,
            NonZeroUsize::MIN,
            &mut |_| Ok(VisitControl::Pause),
        )?;
        assert!(!one.finished);
        let mut seen = Vec::new();
        let two = j.visit(peer, 100, one.cursor, NonZeroUsize::MIN, &mut |a| {
            seen.push(a.to_vec());
            Ok(VisitControl::Continue)
        })?;
        assert!(two.finished);
        assert_eq!(seen, [b"tcp-original".to_vec()]);
        Ok(())
    }

    #[test]
    fn expiration_of_visited_and_paused_rows_does_not_skip_their_successor() -> Result<(), Error> {
        let d = directory()?;
        let mut j = Journal::open(d.0.join("db"))?;
        let peer = PeerId([9; 32]);
        store_address(
            &mut j,
            peer,
            b"tcp-visited\0",
            AbsoluteTime::from_micros(199),
        )?;
        store_address(
            &mut j,
            peer,
            b"tcp-paused\0",
            AbsoluteTime::from_micros(199),
        )?;
        store_address(
            &mut j,
            peer,
            b"tcp-survivor\0",
            AbsoluteTime::from_micros(999),
        )?;
        let one = j.visit(
            peer,
            100,
            DiscoveryCursor::START,
            NonZeroUsize::MIN,
            &mut |address| {
                assert_eq!(address, b"tcp-visited");
                Ok(VisitControl::Continue)
            },
        )?;
        assert!(!one.finished);
        assert_eq!(j.expire(200)?, 2);
        let mut seen = Vec::new();
        let two = j.visit(peer, 200, one.cursor, NonZeroUsize::MIN, &mut |address| {
            seen.push(address.to_vec());
            Ok(VisitControl::Continue)
        })?;
        assert!(two.finished);
        assert_eq!(seen, [b"tcp-survivor".to_vec()]);
        Ok(())
    }

    #[test]
    fn partial_hello_resumes_its_original_address_after_prior_row_replacement() -> Result<(), Error>
    {
        let d = directory()?;
        let mut j = Journal::open(d.0.join("db"))?;
        let key = EddsaPrivateKey::from_seed([9; 32]);
        let peer = PeerId(*key.public_key().as_bytes());
        store_address(
            &mut j,
            peer,
            b"tcp-replaced\0",
            AbsoluteTime::from_micros(999),
        )?;
        j.store(
            record(peer, HELLO_SUBSYSTEM, HELLO_KEY, hello_message(&key)?, 999),
            false,
        )?;
        let mut seen = Vec::new();
        let first = j.visit(
            peer,
            100,
            DiscoveryCursor::START,
            NonZeroUsize::new(2).ok_or(Error::InvalidInput)?,
            &mut |address| {
                seen.push(address.to_vec());
                Ok(VisitControl::Continue)
            },
        )?;
        assert!(!first.finished);
        assert_eq!(
            seen,
            [b"tcp-replaced".to_vec(), b"udp-127.0.0.1:43".to_vec()]
        );
        let paused = j.visit(peer, 100, first.cursor, NonZeroUsize::MIN, &mut |address| {
            assert_eq!(address, b"tcp-127.0.0.1:42");
            Ok(VisitControl::Pause)
        })?;
        assert_eq!(paused, first);
        j.store(
            record(
                peer,
                TRANSPORT_URL_SUBSYSTEM,
                TRANSPORT_URL_KEY,
                b"tcp-replacement\0".to_vec(),
                999,
            ),
            true,
        )?;
        seen.clear();
        let resumed = j.visit(
            peer,
            100,
            paused.cursor,
            NonZeroUsize::new(2).ok_or(Error::InvalidInput)?,
            &mut |address| {
                seen.push(address.to_vec());
                Ok(VisitControl::Continue)
            },
        )?;
        assert!(resumed.finished);
        assert_eq!(
            seen,
            [b"tcp-127.0.0.1:42".to_vec(), b"tcp-replacement".to_vec()]
        );
        Ok(())
    }

    #[test]
    fn malformed_hello_rows_yield_after_one_record_slice() -> Result<(), Error> {
        let d = directory()?;
        let mut j = Journal::open(d.0.join("db"))?;
        let peer = PeerId([9; 32]);
        for _ in 0..DISCOVERY_RECORDS_PER_VISIT {
            j.store(
                record(peer, HELLO_SUBSYSTEM, HELLO_KEY, vec![0], 999),
                false,
            )?;
        }
        store_address(
            &mut j,
            peer,
            b"tcp-candidate\0",
            AbsoluteTime::from_micros(999),
        )?;
        let mut seen = Vec::new();
        let mut visitor = |address: &[u8]| {
            seen.push(address.to_vec());
            Ok(VisitControl::Continue)
        };
        let first = j.visit(
            peer,
            100,
            DiscoveryCursor::START,
            NonZeroUsize::MIN,
            &mut visitor,
        )?;
        assert!(!first.finished);
        let resumed = j.visit(peer, 100, first.cursor, NonZeroUsize::MIN, &mut visitor)?;
        assert!(resumed.finished);
        assert_eq!(seen, [b"tcp-candidate".to_vec()]);
        Ok(())
    }
}
