use super::*;
#[derive(Clone, Copy)]
struct Entry {
    seq: u64,
    peer: [u8; 32],
    expiry: u64,
    value: [u8; 8],
    len: usize,
}
impl Entry {
    fn record(&self) -> Record<'_> {
        Record {
            peer: self.peer,
            expiry: self.expiry,
            subsystem: Some(b"t"),
            key: Some(b"k"),
            value: &self.value[..self.len],
        }
    }
}
struct Memory {
    rows: [Option<Entry>; 4],
    next: u64,
}
impl Storage for Memory {
    fn store(&mut self, r: Record<'_>, replace: bool) -> Result<u64, Error> {
        if r.value.len() > 8 || r.subsystem != Some(b"t") || r.key != Some(b"k") {
            return Err(Error::InvalidInput);
        }
        if replace {
            self.rows = [None; 4]
        }
        let slot = self
            .rows
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        let seq = self.next.checked_add(1).ok_or(Error::Overflow)?;
        let mut value = [0; 8];
        value[..r.value.len()].copy_from_slice(r.value);
        self.rows[slot] = Some(Entry {
            seq,
            peer: r.peer,
            expiry: r.expiry,
            value,
            len: r.value.len(),
        });
        self.next = seq;
        Ok(seq)
    }
    fn next(&self, filter: Filter<'_>, after: u64) -> Result<Option<Row<'_>>, Error> {
        Ok(self
            .rows
            .iter()
            .flatten()
            .filter(|r| r.seq > after && filter.matches(r.record()))
            .min_by_key(|r| r.seq)
            .map(|r| Row {
                sequence: r.seq,
                record: r.record(),
            }))
    }
    fn expire(&mut self, now: u64) -> Result<u64, Error> {
        let mut n = 0;
        for row in &mut self.rows {
            if row.is_some_and(|r| r.expiry < now) {
                *row = None;
                n += 1
            }
        }
        Ok(n)
    }
}
fn record(value: &[u8]) -> Record<'_> {
    Record {
        peer: [9; 32],
        expiry: u64::MAX,
        subsystem: Some(b"t"),
        key: Some(b"k"),
        value,
    }
}
fn consume<'id>(
    service: &mut Service<'id, '_, '_>,
    client: Client<'id>,
    check: impl FnOnce(Response<'_>),
) -> Result<(), Error> {
    let prepared = service.output(client)?.ok_or(Error::NotReady)?;
    let output = prepared.output;
    let mut bytes = [0; 256];
    let len = prepared.frame.encode(&mut bytes)?;
    check(Response::decode(&bytes[..len])?);
    service.queued(output)?;
    service.exposed(output)?;
    service.written(output)
}

fn monitor_start(iterate_first: bool) -> Monitor<'static> {
    Monitor {
        rid: 7,
        filter: Filter {
            peer: Some([9; 32]),
            subsystem: Some(b"t"),
            key: Some(b"k"),
        },
        iterate_first,
    }
}

fn store_and_ack<'id>(
    service: &mut Service<'id, '_, '_>,
    writer: Client<'id>,
    storage: &mut Memory,
    rid: u32,
    value: &[u8],
) -> Result<(), Error> {
    service.receive(
        writer,
        Request::Store(Envelope {
            rid,
            options: 0,
            reserved: 0,
            record: record(value),
        }),
        storage,
    )?;
    consume(service, writer, |response| {
        assert_eq!(response, Response::StoreResult { rid, result: 1 });
    })
}

fn consume_monitor_record<'id>(
    service: &mut Service<'id, '_, '_>,
    monitor: Client<'id>,
    value: &[u8],
) -> Result<(), Error> {
    consume(service, monitor, |response| {
        assert_eq!(
            response,
            Response::Record(record_envelope(0, record(value)))
        );
    })
}

#[test]
fn official_credit_cancel_original_scan_and_lost_store_are_distinct() -> Result<(), Error> {
    let stop = Request::IterateStop { rid: 0x1234_5678 };
    let mut bytes = [0; 8];
    stop.encode(&mut bytes)?;
    assert_eq!(bytes, [0, 8, 3, 61, 0x12, 0x34, 0x56, 0x78]);
    assert_eq!(Request::decode(&bytes)?, stop);
    let request = Request::Store(Envelope {
        rid: 0x12345678,
        options: 1,
        reserved: 0,
        record: record(b"a"),
    });
    assert_eq!(request.encoded_len()?, 65);
    let mut short = [0xa5; 64];
    assert_eq!(request.encode(&mut short), Err(Error::Capacity));
    assert_eq!(short, [0xa5; 64]);
    let mut full = [0; 65];
    request.encode(&mut full)?;
    assert_eq!(Request::decode(&full)?, request);
    assert_eq!(&full[44..48], &0x12345678_u32.to_be_bytes());
    let mut instance = Instance::new();
    #[cfg(not(feature = "alloc"))]
    let mut filter_bytes = [[0; 32]; 4];
    #[cfg(not(feature = "alloc"))]
    let mut operations = filter_bytes.each_mut().map(|b| OperationSlot::new(b));
    #[cfg(not(feature = "alloc"))]
    let mut frames = [[0; 256]; 2];
    #[cfg(not(feature = "alloc"))]
    let mut clients = frames.each_mut().map(|b| ClientSlot::new(b));
    #[cfg(feature = "alloc")]
    let mut operations = [const { OperationSlot::lazy(32) }; 4];
    #[cfg(feature = "alloc")]
    let mut clients = [const { ClientSlot::lazy(256) }; 2];
    let mut service = Service::new(
        &mut instance,
        &mut clients,
        &mut operations,
        Limits {
            record_bytes: 256,
            ..Limits::default()
        },
    )?;
    let writer = service.attach()?;
    let watcher = service.attach()?;
    let mut storage = Memory {
        rows: [None; 4],
        next: 0,
    };
    let filter = Filter {
        peer: Some([9; 32]),
        subsystem: Some(b"t"),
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
    consume(&mut service, watcher, |r| {
        assert_eq!(r, Response::MonitorSync)
    })?;
    service.receive(
        writer,
        Request::Store(Envelope {
            rid: 1,
            options: 0,
            reserved: 0,
            record: record(b"a"),
        }),
        &mut storage,
    )?;
    consume(&mut service, writer, |r| {
        assert_eq!(r, Response::StoreResult { rid: 1, result: 1 })
    })?;
    consume(&mut service, watcher, |r| {
        assert!(matches!(r, Response::Record(_)));
        if let Response::Record(e) = r {
            assert_eq!(e.rid, 0);
            assert_eq!(e.record.value, b"a")
        }
    })?;
    service.receive(
        writer,
        Request::Store(Envelope {
            rid: 2,
            options: 0,
            reserved: 0,
            record: record(b"b"),
        }),
        &mut storage,
    )?;
    consume(&mut service, writer, |r| {
        assert_eq!(r, Response::StoreResult { rid: 2, result: 1 })
    })?;
    assert!(service.output(watcher)?.is_none());
    service.receive_control(watcher, Request::MonitorNext { limit: 1 })?;
    assert!(!service.pump(&storage)?);
    assert!(service.output(watcher)?.is_none());
    service.receive_control(
        writer,
        Request::IterateStart(Iteration {
            rid: 0x1122_3344,
            filter,
            reserved: 0,
        }),
    )?;
    let request = service.scan_request().ok_or(Error::NotReady)?;
    let old = request.scan;
    let row = storage.next(request.filter, old.after())?;
    service.scan_started(old)?;
    service.receive_control(writer, Request::IterateStop { rid: 0x1122_3344 })?;
    service.receive_control(
        writer,
        Request::IterateStart(Iteration {
            rid: 0x1122_3344,
            filter,
            reserved: 0,
        }),
    )?;
    assert_eq!(
        service.complete_scan(old, Ok(row)),
        Err(Error::StaleGeneration)
    );
    assert!(service.pump(&storage)?);
    consume(&mut service, writer, |r| {
        assert!(matches!(r, Response::Record(_)));
        if let Response::Record(e) = r {
            assert_eq!(e.rid, 0x1122_3344);
            assert_eq!(e.record.value, b"a")
        }
    })?;
    service.receive_control(
        writer,
        Request::IterateNext {
            rid: 0x1122_3344,
            limit: 256,
        },
    )?;
    assert!(service.pump(&storage)?);
    consume(&mut service, writer, |r| {
        assert!(matches!(r, Response::Record(_)));
        if let Response::Record(e) = r {
            assert_eq!(e.record.value, b"b")
        }
    })?;
    assert!(service.pump(&storage)?);
    consume(&mut service, writer, |r| {
        assert_eq!(
            r,
            Response::IterateEnd {
                rid: 0x1122_3344,
                result: 1
            }
        )
    })?;
    service.receive(
        writer,
        Request::Store(Envelope {
            rid: 3,
            options: 0,
            reserved: 0,
            record: record(b"c"),
        }),
        &mut storage,
    )?;
    consume(&mut service, writer, |r| {
        assert_eq!(r, Response::StoreResult { rid: 3, result: 1 })
    })?;
    let pending = service.output(watcher)?.ok_or(Error::NotReady)?.output;
    service.queued(pending)?;
    service.exposed(pending)?;
    let loss = service.detach(watcher)?;
    assert_eq!(loss.pending, Some(pending));
    assert!(loss.exposed);
    let fresh = service.attach()?;
    assert_ne!(fresh, watcher);
    assert_eq!(service.written(pending), Err(Error::StaleGeneration));
    assert!(service.output(fresh)?.is_none());
    let effect = service.begin_store(
        writer,
        Envelope {
            rid: 0x500,
            options: 0,
            reserved: 0,
            record: record(b"d"),
        },
    )?;
    assert_eq!(
        service.complete_store(effect, record(b"x"), Ok(4)),
        Err(Error::Conflict)
    );
    assert_eq!(
        service.complete_store(effect, record(b"d"), Err(Error::OutcomeUnknown)),
        Err(Error::OutcomeUnknown)
    );
    assert_eq!(
        service.store_unsubmitted(effect),
        Err(Error::OutcomeUnknown)
    );
    let loss = service.detach(writer)?;
    assert_eq!(loss.pending_store, Some(effect));
    assert_eq!(loss.unknown_store, Some(0x500));
    assert_eq!(storage.next, 3);
    Ok(())
}

#[test]
fn live_credit_accepts_a_burst_in_order_behind_the_original_output() -> Result<(), Error> {
    fn exercise(mut service: Service<'_, '_, '_>) -> Result<(), Error> {
        let writer = service.attach()?;
        let monitor = service.attach()?;
        let mut storage = Memory {
            rows: [None; 4],
            next: 0,
        };
        service.receive_control(monitor, Request::MonitorStart(monitor_start(false)))?;
        service.receive_control(monitor, Request::MonitorNext { limit: 2 })?;

        // The first live notification arrives before its initial SYNC crosses IPC.
        store_and_ack(&mut service, writer, &mut storage, 1, b"a")?;
        service.progress()?;
        consume(&mut service, monitor, |response| {
            assert_eq!(response, Response::MonitorSync);
        })?;

        let prepared = service.output(monitor)?.ok_or(Error::NotReady)?;
        let first = prepared.output;
        let mut bytes = [0; 256];
        let len = prepared.frame.encode(&mut bytes)?;
        assert_eq!(
            Response::decode(&bytes[..len])?,
            Response::Record(record_envelope(0, record(b"a")))
        );
        service.queued(first)?;
        service.exposed(first)?;
        store_and_ack(&mut service, writer, &mut storage, 2, b"b")?;
        store_and_ack(&mut service, writer, &mut storage, 3, b"c")?;
        store_and_ack(&mut service, writer, &mut storage, 4, b"skip")?;

        assert_eq!(service.fault(), None);
        assert_eq!(
            service.output(monitor)?.ok_or(Error::NotReady)?.output,
            first
        );
        assert_eq!(
            service.take_ready_output()?,
            None,
            "the first write still owns the source"
        );
        service.written(first)?;
        assert_eq!(service.take_ready_output()?, Some(monitor));
        assert_eq!(service.written(first), Err(Error::StaleGeneration));
        consume_monitor_record(&mut service, monitor, b"b")?;
        assert_eq!(service.take_ready_output()?, Some(monitor));
        consume_monitor_record(&mut service, monitor, b"c")?;
        assert!(service.output(monitor)?.is_none());
        assert_eq!(service.take_ready_output()?, None);
        assert_eq!(
            storage.next, 4,
            "no-credit notification was skipped, not the commit"
        );
        Ok(())
    }

    let limits = Limits {
        record_bytes: 256,
        monitor_queue: MonitorQueueLimits {
            records: 2,
            bytes: 512,
        },
    };
    let mut instance = Instance::new();
    let mut writer_bytes = [0; 256];
    let mut monitor_bytes = [0; 256];
    let mut backlog_bytes = [[0; 256]; 2];
    let mut backlog = backlog_bytes
        .each_mut()
        .map(|bytes| MonitorSlot::new(bytes));
    let mut clients = [
        ClientSlot::new(&mut writer_bytes),
        ClientSlot::with_monitor_queue(&mut monitor_bytes, &mut backlog),
    ];
    let mut filter = [0; 32];
    let mut operations = [OperationSlot::new(&mut filter)];
    exercise(Service::new(
        &mut instance,
        &mut clients,
        &mut operations,
        limits,
    )?)?;
    #[cfg(feature = "alloc")]
    {
        let mut instance = Instance::new();
        exercise(Service::new_growing(&mut instance, 2, 1, 32, limits)?)?;
    }
    Ok(())
}

#[cfg(feature = "alloc")]
#[test]
fn blocked_monitor_promotion_keeps_the_original_fifo_and_budget() -> Result<(), Error> {
    let first = record_envelope(0, record(b"first"));
    let second = record_envelope(0, record(b"second"));
    let length = |record| Response::Record(record).encoded_len();
    let limits = MonitorQueueLimits {
        records: 2,
        bytes: length(first)? + length(second)?,
    };
    let mut queue = MonitorQueue::growing();
    for envelope in [first, second] {
        queue.push(&mut Notice::new(envelope.record)?, limits, limits.bytes)?;
    }

    let mut active = RecordBytes::lazy(limits.bytes);
    let occupied = record_envelope(0, record(b"occupied"));
    active.retain_record(&occupied.prepare_record()?)?;
    assert!(matches!(queue.promote(&mut active), Err(Error::Conflict)));
    assert_eq!(
        Response::decode(active.as_slice())?,
        Response::Record(occupied)
    );

    active.clear();
    assert!(matches!(queue.promote(&mut active)?, ReplyBody::Record));
    assert_eq!(
        Response::decode(active.as_slice())?,
        Response::Record(first)
    );
    queue.push(&mut Notice::new(first.record)?, limits, limits.bytes)?;
    for expected in [second, first] {
        active.clear();
        assert!(matches!(queue.promote(&mut active)?, ReplyBody::Record));
        assert_eq!(
            Response::decode(active.as_slice())?,
            Response::Record(expected)
        );
    }
    assert!(queue.is_empty());
    Ok(())
}

#[cfg(feature = "alloc")]
#[test]
fn a_full_monitor_backlog_faults_only_its_own_source() -> Result<(), Error> {
    let encoded_bytes = Response::Record(record_envelope(0, record(b"b"))).encoded_len()?;
    for monitor_queue in [
        MonitorQueueLimits {
            records: 1,
            bytes: 512,
        },
        MonitorQueueLimits {
            records: 3,
            bytes: encoded_bytes,
        },
    ] {
        let mut instance = Instance::new();
        let mut service = Service::new_growing(
            &mut instance,
            3,
            2,
            32,
            Limits {
                record_bytes: 256,
                monitor_queue,
            },
        )?;
        let writer = service.attach()?;
        let slow = service.attach()?;
        let healthy = service.attach()?;
        let mut storage = Memory {
            rows: [None; 4],
            next: 0,
        };
        for monitor in [slow, healthy] {
            service.receive_control(monitor, Request::MonitorStart(monitor_start(false)))?;
            assert!(service.progress()?);
            consume(&mut service, monitor, |response| {
                assert_eq!(response, Response::MonitorSync)
            })?;
            service.receive_control(monitor, Request::MonitorNext { limit: 3 })?;
        }
        for (rid, value) in [(1, b"a"), (2, b"b")] {
            store_and_ack(&mut service, writer, &mut storage, rid, value)?;
            consume_monitor_record(&mut service, healthy, value)?;
            assert_eq!(service.fault(), None);
        }
        let old = service.output(slow)?.ok_or(Error::NotReady)?.output;
        service.queued(old)?;
        service.exposed(old)?;
        store_and_ack(&mut service, writer, &mut storage, 3, b"c")?;
        consume_monitor_record(&mut service, healthy, b"c")?;
        assert_eq!(service.fault(), Some((slow, Error::Capacity)));
        let loss = service.detach(slow)?;
        assert_eq!(loss.pending, Some(old));
        assert!(loss.exposed);
        let replacement = service.attach()?;
        assert_eq!(replacement.slot_offset(), slow.slot_offset());
        assert_eq!(service.written(old), Err(Error::StaleGeneration));
        service.receive_control(replacement, Request::MonitorStart(monitor_start(false)))?;
        assert!(service.progress()?);
        consume(&mut service, replacement, |response| {
            assert_eq!(response, Response::MonitorSync)
        })?;
        assert!(service.output(replacement)?.is_none());

        store_and_ack(&mut service, writer, &mut storage, 4, b"d")?;
        consume_monitor_record(&mut service, replacement, b"d")?;
        consume_monitor_record(&mut service, healthy, b"d")?;
        assert_eq!(storage.next, 4);
        assert_eq!(service.fault(), None);
    }
    Ok(())
}

#[cfg(feature = "alloc")]
#[test]
fn a_live_notification_does_not_spend_an_admitted_snapshot_credit() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut service = Service::new_growing(&mut instance, 2, 1, 32, Limits::default())?;
    let writer = service.attach()?;
    let monitor = service.attach()?;
    let mut storage = Memory {
        rows: [None; 4],
        next: 0,
    };
    storage.store(record(b"snapshot"), false)?;
    let start = monitor_start(true);
    service.receive_control(monitor, Request::MonitorStart(start))?;
    let scan = service.scan_request().ok_or(Error::NotReady)?.scan;
    service.scan_started(scan)?;
    assert_eq!(
        service.begin_store(monitor, record_envelope(3, record(b"unadmitted"))),
        Err(Error::WouldBlock)
    );
    store_and_ack(&mut service, writer, &mut storage, 1, b"skip")?;
    assert!(service.output(monitor)?.is_none());
    assert_eq!(service.fault(), None);

    service.receive_control(monitor, Request::MonitorNext { limit: 1 })?;
    store_and_ack(&mut service, writer, &mut storage, 2, b"live")?;
    assert!(
        service.output(monitor)?.is_none(),
        "the original scan owns the next output"
    );
    let row = storage.next(start.filter, scan.after())?;
    service.complete_scan(scan, Ok(row))?;
    consume_monitor_record(&mut service, monitor, b"snapshot")?;
    consume_monitor_record(&mut service, monitor, b"live")?;
    assert!(
        service.scan_request().is_none(),
        "both original credits were spent"
    );
    assert_eq!(service.fault(), None);
    Ok(())
}

#[test]
fn a_busy_source_does_not_hide_other_scans_or_lose_its_own_cursor() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut replies = [[0; 256]; 2];
    let mut clients = replies.each_mut().map(|bytes| ClientSlot::new(bytes));
    let mut selectors = [[0; 32]; 3];
    let mut operations = selectors.each_mut().map(|bytes| OperationSlot::new(bytes));
    let mut service = Service::new(
        &mut instance,
        &mut clients,
        &mut operations,
        Limits {
            record_bytes: 256,
            ..Limits::default()
        },
    )?;
    assert_eq!(service.attach_at(1), Err(Error::Conflict));
    let busy = service.attach_at(0)?;
    let other = service.attach_at(1)?;
    let start = |rid| {
        Request::IterateStart(Iteration {
            rid,
            filter: Filter {
                peer: None,
                subsystem: Some(b"test"),
                key: None,
            },
            reserved: 0,
        })
    };
    service.receive_control(busy, start(1))?;
    let original = service.scan_request().ok_or(Error::NotReady)?.scan;
    service.scan_started(original)?;
    service.receive_control(busy, start(2))?;
    service.receive_control(other, start(3))?;
    let next = service
        .scan_request_where(|client| client != busy)
        .ok_or(Error::NotReady)?
        .scan;
    assert_eq!(next.client(), other);
    service.scan_started(next)?;

    service.complete_scan(original, Ok(None))?;
    assert_eq!(service.take_ready_output()?, Some(busy));
    assert!(
        service.scan_request().is_none(),
        "the first reply owns the source"
    );
    consume(&mut service, busy, |response| {
        assert_eq!(response, Response::IterateEnd { rid: 1, result: 1 });
    })?;
    let resumed = service.scan_request().ok_or(Error::NotReady)?.scan;
    assert_eq!(resumed.client(), busy);
    service.scan_started(resumed)?;
    service.complete_scan(resumed, Ok(None))?;
    consume(&mut service, busy, |response| {
        assert_eq!(response, Response::IterateEnd { rid: 2, result: 1 });
    })?;
    Ok(())
}

#[cfg(feature = "alloc")]
#[test]
fn admitted_scan_keeps_its_selector_after_slot_reuse() -> Result<(), Error> {
    fn exercise(mut service: Service<'_, '_, '_>) -> Result<(), Error> {
        let original = service.attach()?;
        let survivor = service.attach()?;
        let filter = Filter {
            peer: Some([7; 32]),
            subsystem: Some(b"first"),
            key: Some(b""),
        };
        let other_filter = Filter {
            peer: None,
            subsystem: Some(b"other"),
            key: None,
        };
        let request = |rid, filter| {
            Request::IterateStart(Iteration {
                rid,
                filter,
                reserved: 0,
            })
        };
        service.receive_control(original, request(1, filter))?;
        service.receive_control(survivor, request(2, other_filter))?;
        let old_scan = service.scan_request().ok_or(Error::NotReady)?.scan;
        let original_query = service.start_scan_query(old_scan)?;
        let live_scan = service.scan_request().ok_or(Error::NotReady)?.scan;
        let live_query = service.start_scan_query(live_scan)?;
        assert_eq!(old_scan.client(), original);
        assert_eq!(live_scan.client(), survivor);

        service.detach(original)?;
        let replacement = service.attach()?;
        service.receive_control(replacement, request(1, other_filter))?;
        assert_eq!(original_query.filter(), filter);
        assert_eq!(live_query.filter(), other_filter);
        assert_eq!(
            service.complete_scan(old_scan, Ok(None)),
            Err(Error::StaleGeneration)
        );
        assert!(service.output(replacement)?.is_none());
        service.complete_scan(live_scan, Ok(None))?;
        consume(&mut service, survivor, |frame| {
            assert_eq!(frame, Response::IterateEnd { rid: 2, result: 1 });
        })?;
        let new_scan = service.scan_request().ok_or(Error::NotReady)?;
        assert_eq!(new_scan.scan.client(), replacement);
        assert_eq!(new_scan.filter, other_filter);
        Ok(())
    }

    let limits = Limits {
        record_bytes: 256,
        ..Limits::default()
    };
    let mut growing = Instance::new();
    exercise(Service::new_growing(&mut growing, 2, 2, 32, limits)?)?;
    let mut fixed = Instance::new();
    let mut bytes = [[0; 32]; 2];
    let mut operations = bytes.each_mut().map(|bytes| OperationSlot::new(bytes));
    let mut clients = [const { ClientSlot::lazy(256) }; 2];
    exercise(Service::new(
        &mut fixed,
        &mut clients,
        &mut operations,
        limits,
    )?)
}

#[cfg(feature = "alloc")]
#[test]
fn refused_store_keeps_input_and_only_the_original_frame_can_settle() -> Result<(), Error> {
    use gnunet_wire::official::FrameBuffer;

    let mut instance = Instance::new();
    let mut service = Service::new_growing(&mut instance, 2, 1, 32, Limits::default())?;
    let first = service.attach()?;
    let second = service.attach()?;
    let request = Request::Store(Envelope {
        rid: 43,
        options: 0,
        reserved: 0,
        record: record(b"same record"),
    });
    let encode = || {
        let mut frame = FrameBuffer::zeroed(request.encoded_len()?, 0)?;
        request.encode(frame.bytes_mut())?;
        Ok::<_, Error>(frame)
    };
    let mut first_frame = encode()?;
    let mut second_frame = encode()?;
    let Request::Store(original) = Request::decode(first_frame.bytes())? else {
        return Err(Error::InvalidInput);
    };
    let value_address = original.record.value.as_ptr();
    let (effect, worker_frame) = service.begin_store_frame(first, &mut first_frame.input())?;
    assert!(first_frame.bytes().is_empty());
    assert_eq!(
        worker_frame.envelope()?.record.value.as_ptr(),
        value_address
    );

    let mut input = second_frame.input();
    assert!(matches!(
        service.begin_store_frame(first, &mut input),
        Err(Error::WouldBlock)
    ));
    assert_eq!(Request::decode(input.bytes())?, request);
    let (other, identical_bytes) = service.begin_store_frame(second, &mut input)?;
    assert_eq!(
        service.complete_store_frame(effect, &identical_bytes, Ok(1)),
        Err(Error::Conflict)
    );
    assert!(service.output(first)?.is_none());
    service.store_unsubmitted(other)?;
    service.complete_store_frame(effect, &worker_frame, Ok(1))?;
    consume(&mut service, first, |frame| {
        assert_eq!(frame, Response::StoreResult { rid: 43, result: 1 });
    })
}

#[cfg(feature = "alloc")]
#[test]
fn late_store_notifies_each_monitor_from_the_original_allocation() -> Result<(), Error> {
    use gnunet_wire::official::FrameBuffer;

    let mut instance = Instance::new();
    let mut service = Service::new_growing(&mut instance, 3, 2, 32, Limits::default())?;
    let writer = service.attach()?;
    let first = service.attach()?;
    let second = service.attach()?;
    let record = record(b"late commit");
    let start = Request::MonitorStart(Monitor {
        rid: 7,
        filter: Filter {
            peer: Some(record.peer),
            subsystem: record.subsystem,
            key: record.key,
        },
        iterate_first: false,
    });
    for monitor in [first, second] {
        service.receive_control(monitor, start)?;
        assert!(service.progress()?);
        consume(&mut service, monitor, |response| {
            assert_eq!(response, Response::MonitorSync)
        })?;
    }
    let request = Request::Store(Envelope {
        rid: 42,
        options: 1,
        reserved: 9,
        record,
    });
    let mut buffer = FrameBuffer::zeroed(request.encoded_len()?, 0)?;
    request.encode(buffer.bytes_mut())?;
    let (effect, original) = service.begin_store_frame(writer, &mut buffer.input())?;
    service.detach(writer)?;
    assert_eq!(
        service.complete_store_frame(effect, &original, Ok(1)),
        Err(Error::StaleGeneration)
    );
    service.externally_committed_frame(&original)?;
    let tail_ptr = original.backing().bytes()[RECORD_PREFIX..].as_ptr();
    let mut shared_prefix = None;
    for monitor in [first, second] {
        let prepared = service.output_frame(monitor)?.ok_or(Error::NotReady)?;
        let OutputFrame::Segmented { prefix, tail } = prepared.frame else {
            return Err(Error::Conflict);
        };
        assert_eq!(prepared.output.client(), monitor);
        assert_eq!(tail.bytes().as_ptr(), tail_ptr);
        let prefix_ptr = prefix.bytes().as_ptr();
        assert_eq!(*shared_prefix.get_or_insert(prefix_ptr), prefix_ptr);
    }
    drop(original);
    for monitor in [first, second] {
        consume(&mut service, monitor, |response| {
            assert_eq!(response, Response::Record(record_envelope(0, record)));
        })?;
    }
    Ok(())
}
