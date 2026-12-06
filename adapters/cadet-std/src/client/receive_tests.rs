use super::{
    Dispatch, FrameBuffer, Ignored, Instance, ProtocolError, PureClient, PureLimits, Step, decode,
};
use gnunet_cadet::client::ChannelSlot;
use gnunet_wire::official::cadet::{CHANNEL_CREATE_LEN, CHANNEL_LEN, DATA_PREFIX, Response};

const MESSAGE: [u8; 4] = [0, 4, 0x12, 0x34];

fn data(channel: u32) -> Result<FrameBuffer, ProtocolError> {
    let mut wire = FrameBuffer::zeroed(DATA_PREFIX + MESSAGE.len(), 0)?;
    Response::Data {
        channel,
        priority: 19,
        messages: &MESSAGE,
    }
    .encode(wire.bytes_mut())?;
    Ok(wire)
}

#[test]
fn retain_only_data_admitted_by_the_original_channel() -> Result<(), ProtocolError> {
    let mut instance = Instance::new();
    let mut ports = [];
    let mut channels = [ChannelSlot::new()];
    let mut core = PureClient::new(
        &mut instance,
        &mut ports,
        &mut channels,
        PureLimits::default(),
    )?;
    let source = core.connected()?;
    let mut output = [0; CHANNEL_CREATE_LEN];
    let (channel, created) = core.prepare_channel([1; 32], [2; 64], &mut output)?;
    core.written(created.transmit())?;

    let mut late = data(0)?;
    // An ignored packet needs no delivery storage, even if retention would fail.
    assert!(matches!(
        decode(&mut core, source, late.input(), 0)?,
        Dispatch::Event(Step::Ignored { source: original, reason: Ignored::UnknownChannel })
            if original == source
    ));
    assert_eq!(&late.bytes()[DATA_PREFIX..], MESSAGE);

    let mut original = data(channel.wire_id())?;
    let pointer = original.as_ptr();
    let capacity = original.retained_bytes();
    assert!(matches!(
        decode(&mut core, source, original.input(), 0),
        Err(ProtocolError::Capacity)
    ));
    assert_eq!(original.as_ptr(), pointer);
    assert_eq!(&original.bytes()[DATA_PREFIX..], MESSAGE);
    assert!(!core.channel_info(channel)?.receive_pending);

    let Dispatch::Event(Step::Data(received)) =
        decode(&mut core, source, original.input(), capacity)?
    else {
        return Err(ProtocolError::Conflict);
    };
    assert!(original.is_empty());
    assert_eq!(received.frame().as_ptr(), pointer);
    assert_eq!(received.messages(), MESSAGE);
    assert_eq!(received.priority(), 19);
    assert_eq!(received.channel(), channel);
    assert!(core.channel_info(channel)?.receive_pending);

    let mut control = [0; CHANNEL_LEN];
    let ack = core
        .prepare_receive_done(received.delivery(), &mut control)?
        .transmit();
    let mut blocked = data(channel.wire_id())?;
    // Queued receive credit does not admit the next packet before its actual write.
    assert!(matches!(
        decode(&mut core, source, blocked.input(), 0),
        Err(ProtocolError::WouldBlock)
    ));
    assert_eq!(&blocked.bytes()[DATA_PREFIX..], MESSAGE);
    core.written(ack)?;

    let destroy = core.prepare_destroy(channel, &mut control)?.transmit();
    assert!(matches!(
        decode(&mut core, source, blocked.input(), 0)?,
        Dispatch::Event(Step::Ignored {
            reason: Ignored::ClosingChannel,
            ..
        })
    ));
    assert_eq!(core.pending_transmit(), Some(destroy));
    assert!(!core.channel_info(channel)?.receive_pending);
    assert_eq!(&blocked.bytes()[DATA_PREFIX..], MESSAGE);
    Ok(())
}
