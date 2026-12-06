//! English stdout vectors from the normal DHT CLI callbacks.
use super::*;
use gnunet_types::AbsoluteTime;
use gnunet_wire::dht::{PATH_ELEMENT_LEN, RouteOptions};

#[test]
fn get_result_prints_the_two_routes_and_the_truncated_predecessor() -> Result<(), Cause> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let _entered = rt.enter();
    let element = |prefix: [u8; 3]| {
        let mut element = [0xff; PATH_ELEMENT_LEN];
        element[64..67].copy_from_slice(&prefix);
        element
    };
    let get = [element([0x12, 0x34, 0x56]), element([0xab, 0xcd, 0xef])].concat();
    let put = element([0xde, 0xad, 0xbe]);
    let result = ResultMessage {
        id: ipc::RequestId([0; 8]),
        block_type: 8,
        expiration: AbsoluteTime::NEVER,
        key: &[0; 64],
        options: u32::from(RouteOptions::TRUNCATED.bits() | RouteOptions::RECORD_ROUTE.bits()),
        get_path: Path::new(&get)?,
        put_path: Path::new(&put)?,
        truncated_peer: Some(&[0xff; 32]),
        payload: b"x\xff\0ignored",
    };
    let mut out = Output::new();
    out.result(result, 0, true)?;
    assert_eq!(
        out.bytes,
        b"Result 0, type 8:\nx\xff\n  GET path: 28T5-NF6Y\n  PUT path: VTPV!ZZZZ\n"
    );

    let mut out = Output::new();
    out.result(
        ResultMessage {
            block_type: u32::MAX,
            ..result
        },
        1,
        false,
    )?;
    assert_eq!(out.bytes, b"Result 1, type -1:\n");
    Ok(())
}

#[test]
fn monitor_formats_each_callback_with_its_own_prefix_and_test_data() -> Result<(), Cause> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let _entered = rt.enter();
    let key = std::array::from_fn(|i| i as u8);
    let key_text = "000G40R40M30E209185GR38E1W8124GK2GAHC5RR34D1P70X3RFJ08924CJ2A9H750MJMASC5MQ2YC1H68SK8D9P6WW3JEHV7GYKWFR";
    let mut frame = [0; 256];
    let check = |kind, frame: &[u8], expected: String| -> Result<(), Cause> {
        let mut out = Output::new();
        out.monitor(kind, frame, 7)?;
        assert_eq!(out.bytes, expected.as_bytes());
        Ok(())
    };

    let len = ipc::MonitorGet {
        options: 0,
        block_type: 8,
        hop_count: 3,
        replication: 5,
        key: &key,
    }
    .encode(&mut frame)?;
    check(
        MonitorKind::Get,
        &frame[..len],
        format!("GET #7: type 8, key `{key_text}'\n"),
    )?;
    let put = ipc::MonitorPut {
        options: 0,
        block_type: 8,
        hop_count: 3,
        replication: 5,
        expiration: AbsoluteTime::NEVER,
        key: &key,
        truncated_peer: None,
        put_path: Path::empty(),
        payload: b"data\0ignored",
    };
    let len = put.encode(&mut frame)?;
    check(
        MonitorKind::Put,
        &frame[..len],
        format!("PUT 7 (end of time): type 8, key `{key_text}', data `data'\n"),
    )?;
    let reply = ipc::MonitorResult {
        options: 0,
        block_type: u32::MAX,
        expiration: AbsoluteTime::NEVER,
        key: &key,
        truncated_peer: None,
        put_path: Path::empty(),
        get_path: Path::empty(),
        payload: b"ignored",
    };
    let len = reply.encode(&mut frame)?;
    check(
        MonitorKind::Result,
        &frame[..len],
        format!("RESPONSE #7 (end of time): type -1, key `{key_text}'\n"),
    )?;
    Ok(())
}
