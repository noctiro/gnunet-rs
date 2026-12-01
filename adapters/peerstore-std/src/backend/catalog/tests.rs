#![expect(
    clippy::panic_in_result_fn,
    reason = "Assert the durable bytes and selector response"
)]
use super::*;
use gnunet_peerstore::{Instance, Iteration, Limits, Monitor, OutputFrame, Response, Service};

#[test]
fn exact_peer_queries_preserve_uid_order_across_replacement_and_expiry() -> Result<(), Error> {
    let first_uid = u64::from(u32::MAX) + 1;
    let row = Record {
        peer: [0; 32],
        expiry: 20,
        subsystem: Some(b"s"),
        key: Some(b"k"),
        value: b"original",
    };
    let other_key = Record {
        key: Some(b"other"),
        expiry: 50,
        ..row
    };
    let replacement = Record {
        value: b"latest",
        expiry: 60,
        ..row
    };
    let mut catalog = Catalog::new(48, 4096);
    for peer in 1..=32 {
        let unrelated = Record {
            peer: [peer; 32],
            expiry: if matches!(peer, 10 | 23) { 200 } else { 100 },
            ..row
        };
        catalog
            .prepare(
                first_uid + u64::from(peer),
                Input::Record(unrelated, Mode::Multiple),
            )?
            .commit(|_, _| Ok(()))?;
    }
    let original = first_uid + 33;
    for (sequence, record) in [
        (original, row),
        (original + 1, other_key),
        (original + 2, row),
    ] {
        catalog
            .prepare(sequence, Input::Record(record, Mode::Multiple))?
            .commit(|_, _| Ok(()))?;
    }
    let selector = Filter {
        peer: Some(row.peer),
        subsystem: row.subsystem,
        key: row.key,
    };
    let sequence =
        |catalog: &Catalog, filter, after| catalog.next(filter, after).map(|row| row.sequence);
    assert_eq!(sequence(&catalog, selector, 0), Some(original));
    assert_eq!(sequence(&catalog, selector, original), Some(original + 2));
    assert_eq!(sequence(&catalog, selector, original + 2), None);
    assert!(catalog.contains(row));

    let new = original + 3;
    assert_eq!(
        catalog
            .prepare(new, Input::Record(replacement, Mode::Replace))?
            .commit(|_, _| Err(Error::Storage)),
        Err(Error::Storage)
    );
    assert_eq!(sequence(&catalog, selector, 0), Some(original));
    catalog
        .prepare(new, Input::Record(replacement, Mode::Replace))?
        .commit(|_, _| Ok(()))?;
    assert_eq!(sequence(&catalog, selector, 0), Some(new));
    assert!(!catalog.contains(row));
    assert!(catalog.contains(other_key));

    assert_eq!(catalog.expire(61), 2);
    assert_eq!(sequence(&catalog, selector, 0), None);
    let all = Filter {
        peer: None,
        ..selector
    };
    assert_eq!(sequence(&catalog, all, 0), Some(first_uid + 1));
    assert_eq!(catalog.expire(101), 30);
    assert_eq!(sequence(&catalog, all, 0), Some(first_uid + 10));
    assert_eq!(
        sequence(&catalog, all, first_uid + 10),
        Some(first_uid + 23)
    );
    for (peer, expected) in [
        (10, Some(first_uid + 10)),
        (11, None),
        (23, Some(first_uid + 23)),
    ] {
        assert_eq!(
            sequence(
                &catalog,
                Filter {
                    peer: Some([peer; 32]),
                    ..selector
                },
                0,
            ),
            expected
        );
    }
    assert_eq!(catalog.expire(201), 2);
    assert!(catalog.rows().is_empty());
    catalog
        .prepare(new + 1, Input::Record(row, Mode::Multiple))?
        .commit(|_, _| Ok(()))?;
    assert_eq!(sequence(&catalog, selector, new), Some(new + 1));
    Ok(())
}

#[test]
fn padded_ipc_store_is_normalized_before_the_durable_quota_is_charged() -> Result<(), Error> {
    let record = Record {
        peer: [9; 32],
        expiry: 42,
        subsystem: Some(b"s"),
        key: Some(b"k"),
        value: b"\x80\0",
    };
    let envelope = Envelope {
        rid: 0x1234,
        options: 7,
        reserved: 9,
        record,
    };
    let mut input = [0; RECORD_PREFIX + 8];
    input[..RECORD_PREFIX].copy_from_slice(&envelope.store_prefix()?);
    let length = u16::try_from(input.len()).map_err(|_| Error::TooLarge)?;
    input[..2].copy_from_slice(&length.to_be_bytes());
    input[56..58].copy_from_slice(&4_u16.to_be_bytes());
    input[RECORD_PREFIX..].copy_from_slice(b"s\0x\0k\0\x80\0");

    let mut instance = Instance::new();
    let mut service = Service::new_growing(&mut instance, 2, 1, 32, Limits::default())?;
    let client = service.attach()?;
    let watcher = service.attach()?;
    let filter = Filter {
        peer: None,
        subsystem: Some(b"s"),
        key: Some(b"k"),
    };
    service.receive_control(
        watcher,
        Request::MonitorStart(Monitor {
            rid: 7,
            filter,
            iterate_first: false,
        }),
    )?;
    assert!(service.progress()?);
    let sync = service.output(watcher)?.ok_or(Error::NotReady)?.output;
    service.queued(sync)?;
    service.exposed(sync)?;
    service.written(sync)?;
    let (effect, original) = service.begin_store_frame(client, &mut input.as_slice().into())?;
    assert_eq!(original.envelope()?, envelope);

    let mut durable = [0; RECORD_PREFIX + 6];
    let canonical = Envelope {
        rid: 0,
        options: 0,
        reserved: 0,
        record,
    };
    Request::Store(canonical).encode(&mut durable)?;
    let mut catalog = Catalog::new(1, durable.len());
    catalog
        .prepare(1, Input::Frame(&original))?
        .commit(|_, stored| {
            let body = stored.journal_record()?;
            assert_eq!(body.parts().concat(), durable);
            Ok(())
        })?;
    let row = catalog.next(filter, 0).ok_or(Error::NotReady)?;
    assert_eq!((row.sequence, row.record), (1, record));
    service.complete_store_frame(effect, &original, Ok(1))?;
    let output = service.output(watcher)?.ok_or(Error::NotReady)?;
    let mut notice = [0; RECORD_PREFIX + 6];
    let mut expected = [0; RECORD_PREFIX + 6];
    Response::Record(canonical).encode(&mut expected)?;
    assert_eq!(output.frame.encode(&mut notice)?, expected.len());
    assert_eq!(notice, expected);
    Ok(())
}

#[test]
fn partially_written_scan_retains_the_original_row_after_replacement()
-> Result<(), Box<dyn std::error::Error>> {
    use gnunet_service_runtime::{
        connection::Connection,
        framing::{Accounting, Budget, Class, Framed, Limits as FramingLimits},
    };
    use std::{future::poll_fn, time::Duration};
    use tokio::{
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
    };

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(3), async {
                let old = Record {
                    peer: [9; 32],
                    expiry: 42,
                    subsystem: Some(b"s"),
                    key: Some(b"k"),
                    value: &[0xa5; 96],
                };
                let filter = Filter {
                    peer: Some(old.peer),
                    subsystem: old.subsystem,
                    key: old.key,
                };
                let mut catalog = Catalog::new(1, 256);
                catalog
                    .prepare(1, Input::Record(old, Mode::Multiple))?
                    .commit(|_, _| Ok(()))?;
                let mut instance = Instance::new();
                let mut service = Service::new_growing(&mut instance, 1, 1, 32, Limits::default())?;
                let client = service.attach()?;
                let rid = 0xaabb_ccdd;
                service.receive_control(
                    client,
                    Request::IterateStart(Iteration {
                        rid,
                        filter,
                        reserved: 0,
                    }),
                )?;
                let scan = service.scan_request().ok_or(Error::NotReady)?.scan;
                service.scan_started(scan)?;
                {
                    let receipt = catalog.scan(filter, scan.after())?.ok_or(Error::NotReady)?;
                    service.complete_scan_frame(scan, Ok(Some(&receipt)))?;
                }

                let listener = TcpListener::bind("127.0.0.1:0").await?;
                let mut receiver = TcpStream::connect(listener.local_addr()?).await?;
                let (sender, _) = listener.accept().await?;
                let mut io = Framed::new(
                    Connection::from_tcp(sender),
                    FramingLimits {
                        frame_bytes: 256,
                        ordinary: Budget {
                            frames: 1,
                            bytes: 256,
                        },
                        reserved: Budget::default(),
                        accounting: Accounting::Retained,
                        io_slice_bytes: 37,
                    },
                )?;
                let prepared = service.output_frame(client)?.ok_or(Error::NotReady)?;
                let OutputFrame::Segmented { prefix, tail } = prepared.frame else {
                    return Err("scan did not share the catalog record".into());
                };
                let output = prepared.output;
                io.send_queue().enqueue_shared_parts(
                    prefix,
                    tail.clone(),
                    output,
                    Class::Ordinary,
                )?;
                service.queued(output)?;
                let first = poll_fn(|cx| io.poll_write(cx)).await?;
                assert_eq!(first.origin, output);
                assert!(!first.complete);
                service.exposed(output)?;

                let replacement = Record {
                    value: b"new",
                    ..old
                };
                catalog
                    .prepare(2, Input::Record(replacement, Mode::Replace))?
                    .commit(|_, _| Ok(()))?;
                assert_eq!(
                    catalog.next(filter, 0).map(|row| row.record),
                    Some(replacement)
                );
                while io.queued_frames() != 0 {
                    let progress = poll_fn(|cx| io.poll_write(cx)).await?;
                    assert_eq!(progress.origin, output);
                    service.exposed(progress.origin)?;
                    if progress.complete {
                        service.written(progress.origin)?;
                    }
                }
                let expected = Response::Record(Envelope {
                    rid,
                    options: 0,
                    reserved: 0,
                    record: old,
                });
                let mut wire = vec![0; expected.encoded_len()?];
                receiver.read_exact(&mut wire).await?;
                assert_eq!(Response::decode(&wire)?, expected);
                assert!(service.output(client)?.is_none());
                Ok(())
            })
            .await?
        })
}
