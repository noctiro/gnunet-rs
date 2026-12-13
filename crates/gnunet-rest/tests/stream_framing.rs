//! HTTP boundaries and terminal errors from fragmented receive prefixes.

use gnunet_rest::http::{Limits, RequestFramer, RequestProgress};
use gnunet_types::Error;

const CHUNKED: &[u8] =
    b"POST /identity HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n";

#[test]
fn header_terminator_must_fit_even_when_split_across_reads() -> Result<(), Error> {
    for split in CHUNKED.len() - 3..CHUNKED.len() {
        let mut exact = RequestFramer::new(Limits {
            header_bytes: CHUNKED.len(),
            ..Limits::default()
        })?;
        assert!(matches!(
            exact.advance(&CHUNKED[..split])?,
            RequestProgress::NeedInput
        ));
        assert!(matches!(exact.advance(CHUNKED)?, RequestProgress::Head(_)));
    }
    let mut short = RequestFramer::new(Limits {
        header_bytes: CHUNKED.len() - 1,
        ..Limits::default()
    })?;
    assert!(matches!(
        short.advance(&CHUNKED[..CHUNKED.len() - 2])?,
        RequestProgress::NeedInput
    ));
    assert!(matches!(short.advance(CHUNKED), Err(Error::TooLarge)));
    Ok(())
}

#[test]
fn fragmented_chunk_lines_body_and_trailers_leave_the_next_request_unconsumed() -> Result<(), Error>
{
    let mut wire = CHUNKED.to_vec();
    wire.extend_from_slice(
        b"3;label=\"a\\\"b\"\r\nabc\r\n2\r\nde\r\n0\r\nX-Local: example\r\n\r\n",
    );
    let complete = wire.len();
    wire.extend_from_slice(b"GET /copying HTTP/1.1\r\nHost: localhost\r\n\r\n");

    let mut framer = RequestFramer::new(Limits::default())?;
    for end in 1..complete {
        let prefix = &wire[..end];
        let event = framer.advance(prefix)?;
        if end == CHUNKED.len() {
            assert!(matches!(
                event,
                RequestProgress::Head(head)
                    if head.header_len() == end && head.buffered_request().is_none()
            ));
            assert!(matches!(
                framer.advance(prefix)?,
                RequestProgress::NeedInput
            ));
        } else {
            assert!(matches!(event, RequestProgress::NeedInput), "prefix {end}");
        }
    }

    let RequestProgress::Complete(request) = framer.advance(&wire)? else {
        return Err(Error::Conflict);
    };
    assert_eq!(request.consumed(), complete);
    let mut body = [0; 5];
    assert_eq!(request.body().decode(&mut body)?, body.len());
    assert_eq!(&body, b"abcde");
    assert!(matches!(framer.advance(&wire), Err(Error::Closed)));
    Ok(())
}

#[test]
fn a_coalesced_body_still_waits_for_the_head_event() -> Result<(), Error> {
    let input =
        b"POST /identity HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\nok";
    let mut framer = RequestFramer::new(Limits::default())?;
    let RequestProgress::Head(head) = framer.advance(input)? else {
        return Err(Error::Conflict);
    };
    assert!(head.continue_expected());
    assert_eq!(head.header_len(), input.len() - 2);
    assert!(
        head.buffered_request()
            .is_some_and(|request| request.body().contiguous() == Some(b"ok"))
    );
    assert!(matches!(
        framer.advance(input)?,
        RequestProgress::Complete(request) if request.body().contiguous() == Some(b"ok")
    ));
    Ok(())
}

#[test]
fn the_original_wire_limit_and_trailer_policy_apply_to_fragmented_bodies() -> Result<(), Error> {
    let mut truncated = CHUNKED.to_vec();
    truncated.extend_from_slice(b"4\r\nabc");
    let mut capped = RequestFramer::new(Limits {
        header_bytes: CHUNKED.len(),
        wire_bytes: truncated.len(),
        ..Limits::default()
    })?;
    assert!(matches!(capped.advance(CHUNKED)?, RequestProgress::Head(_)));
    assert!(matches!(
        capped.advance(&truncated[..truncated.len() - 1])?,
        RequestProgress::NeedInput
    ));
    assert!(matches!(capped.advance(&truncated), Err(Error::TooLarge)));

    let mut with_trailer = CHUNKED.to_vec();
    with_trailer.extend_from_slice(b"0\r\nContent-Type: text/plain\r\n\r\n");
    let mut framed = RequestFramer::new(Limits::default())?;
    assert!(matches!(framed.advance(CHUNKED)?, RequestProgress::Head(_)));
    assert!(matches!(
        framed.advance(&with_trailer[..CHUNKED.len() + 12])?,
        RequestProgress::NeedInput
    ));
    assert!(matches!(
        framed.advance(&with_trailer),
        Err(Error::Malformed)
    ));
    Ok(())
}
