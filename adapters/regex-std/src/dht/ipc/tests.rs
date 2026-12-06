use super::*;

#[test]
fn waiting_put_leaves_room_for_the_official_header_under_a_body_budget() -> Result<(), Fault> {
    let put = ipc::Put {
        block_type: BlockType::REGEX.0,
        options: 1,
        replication: 5,
        expiration: AbsoluteTime::from_micros(1234),
        key: &[3; 64],
        payload: b"state block",
    };

    assert!(matches!(
        WaitingPut::new(put, put.payload.len() - 1),
        Err(Fault::Capacity)
    ));
    let WaitingPut {
        prefix,
        expiration,
        mut payload,
    } = WaitingPut::new(put, put.payload.len())?;
    assert_eq!(expiration, put.expiration);
    let original_body = payload.bytes().as_ptr();
    payload.replace_prefix(0, prefix.bytes(), prefix.frame_len())?;
    assert_eq!(payload.bytes()[PUT_FIXED_LEN..].as_ptr(), original_body);
    assert_eq!(
        ipc::Request::decode(payload.bytes())?,
        ipc::Request::Put(put)
    );
    Ok(())
}
