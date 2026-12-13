//! Pure source cases only: no codec, entropy, audio device or helper is invoked.
use super::{Error, Limits, framing, ogg};
use gnunet_types::Error as Fault;
use std::io::Cursor;
fn check(value: bool) -> Result<(), Error> {
    if value {
        Ok(())
    } else {
        Err(Fault::Malformed.into())
    }
}
#[test]
fn ogg_checksum_masks_only_existing_checksum_bytes() {
    assert_eq!(ogg::checksum(b""), 0);
    assert_eq!(ogg::checksum(b"123456789"), 0x89a1_897f);
    let page = core::array::from_fn::<_, 27, _>(|index| index as u8);
    for (length, expected) in [
        (22, 0x75fb_1035),
        (23, 0x0c61_438c),
        (24, 0x544f_1764),
        (25, 0x2484_b9db),
        (26, 0x0f9e_1b3c),
        (27, 0xc5cf_8c1b),
    ] {
        assert_eq!(ogg::checksum(&page[..length]), expected);
    }
}

#[test]
fn mux_writes_the_original_little_endian_ogg_checksum() -> Result<(), Error> {
    let mut mux = ogg::Mux::new(3, Limits::default())?;
    let page = mux.packet(&[1, 2, 3], 2, 0)?;
    assert_eq!(&page[22..26], &[0xf5, 0x92, 0x2e, 0xba]);
    Ok(())
}

#[test]
fn fragmented_pages_stop_at_each_verified_boundary() -> Result<(), Error> {
    let limits = Limits::default();
    let mut pages = ogg::Pages::new(limits)?;
    let mut mux = ogg::Mux::new(11, limits)?;
    assert_eq!(pages.feed(b"!Ogg")?, (4, ogg::Status::Resynchronized));
    assert_eq!(pages.feed(b"S")?, (1, ogg::Status::NeedInput));
    let packet = vec![42; 65_024];
    let page = mux.packet(&packet, 0, 1920)?;
    for byte in &page[4..page.len() - 1] {
        assert_eq!(pages.feed(&[*byte])?, (1, ogg::Status::NeedInput));
    }
    assert_eq!(pages.feed(b"*OggS")?, (1, ogg::Status::Ready));
    assert_eq!(pages.page()?.body(), packet);
    assert!(matches!(
        pages.feed(&[]),
        Err(Error::Protocol(Fault::NotReady))
    ));
    pages.consume()?;

    let mut empty = [0; 27];
    empty[..4].copy_from_slice(b"OggS");
    let checksum = ogg::checksum(&empty);
    empty[22..26].copy_from_slice(&checksum.to_le_bytes());
    assert_eq!(pages.feed(&empty)?, (4, ogg::Status::NeedInput));
    assert_eq!(pages.feed(&empty[4..])?, (23, ogg::Status::Ready));
    assert!(pages.page()?.laces().is_empty());
    pages.consume()?;
    pages.finish()
}

#[test]
fn declared_body_over_budget_is_rejected_before_reading_it() -> Result<(), Error> {
    let mut pages = ogg::Pages::new(Limits {
        page_bytes: 1100,
        ..Limits::default()
    })?;
    let mut header = [0; 27];
    header[..4].copy_from_slice(b"OggS");
    header[26] = 5;
    assert_eq!(pages.feed(&header)?, (4, ogg::Status::NeedInput));
    assert_eq!(pages.feed(&header[4..])?, (23, ogg::Status::NeedInput));
    assert_eq!(pages.feed(&[255; 5])?, (5, ogg::Status::NeedInput));
    assert!(matches!(
        pages.feed(&[]),
        Err(Error::Protocol(Fault::Capacity))
    ));
    Ok(())
}

#[test]
fn helper_frames_do_not_define_ogg_boundaries() -> Result<(), Error> {
    let limits = Limits::default();
    let mut mux = ogg::Mux::new(7, limits)?;
    let page = mux.packet(&[42; 255], 0, 1920)?.to_vec();
    let decoded = ogg::Page::decode(&page, limits)?;
    check(decoded.laces() == [255, 0])?;
    let mut pipe = Vec::new();
    for chunk in page.chunks(7) {
        framing::write_frame(&mut pipe, chunk, limits)?;
    }
    let mut input = framing::Input::new(Cursor::new(pipe), limits)?;
    let mut pages = ogg::Pages::new(limits)?;
    let mut seen = 0;
    while let Some(payload) = input.next_frame()? {
        let mut at = 0;
        loop {
            let (used, status) = pages.feed(&payload[at..])?;
            at += used;
            match status {
                ogg::Status::Ready => {
                    check(pages.page()?.body() == [42; 255])?;
                    seen += 1;
                    pages.consume()?;
                }
                ogg::Status::NeedInput if at == payload.len() => break,
                ogg::Status::NeedInput | ogg::Status::Resynchronized => {}
            }
            if at == payload.len() && status == ogg::Status::Ready {
                break;
            }
        }
    }
    pages.finish()?;
    check(seen == 1)
}
#[test]
fn partial_helper_header_and_partial_page_are_not_eof_success() -> Result<(), Error> {
    let limits = Limits::default();
    let mut input = framing::Input::new(Cursor::new([0, 7]), limits)?;
    check(matches!(
        input.next_frame(),
        Err(Error::Truncated {
            actual: 2,
            expected: 4,
            ..
        })
    ))?;
    let mut pages = ogg::Pages::new(limits)?;
    let _progress = pages.feed(b"Ogg")?;
    check(matches!(pages.finish(), Err(Error::Truncated { .. })))
}
#[test]
fn damaged_crc_is_a_real_error_not_a_synthetic_packet() -> Result<(), Error> {
    let limits = Limits::default();
    let mut mux = ogg::Mux::new(3, limits)?;
    let mut page = mux.packet(&[1, 2, 3], 0, 1920)?.to_vec();
    let last = page.last_mut().ok_or(Fault::Truncated)?;
    *last ^= 1;
    check(matches!(
        ogg::Page::decode(&page, limits),
        Err(Error::Checksum)
    ))
}
