//! EDNS wire fields and packet-level OPT validation.
#![expect(
    clippy::unwrap_used,
    reason = "The independent wire fixtures must decode"
)]

use gnunet_dns::{AbsoluteTime, Arena, Error, Limits, Opt, Packet, Record};

const NOW: AbsoluteTime = AbsoluteTime::from_micros(u64::MAX - 1);
const ROOT_OPT: &[u8] = b"\0\0\x29\x04\xd0\x7f\x02\x80\x41\0\x05\xfd\xe9\0\x01\xaa";

fn wire(counts: [u8; 6], records: &[&[u8]]) -> Vec<u8> {
    let mut wire = vec![0x12, 0x34, 0x81, 0x83, 0, 0];
    wire.extend_from_slice(&counts);
    for record in records {
        wire.extend_from_slice(record);
    }
    wire
}

#[test]
fn preserves_opt_control_and_extended_rcode_near_clock_limit() {
    const ANSWER: &[u8] = b"\0\0\x01\0\x01\0\0\0\x09\0\x04\xc0\0\x02\x01";
    let input = wire([0, 1, 0, 0, 0, 1], &[ANSWER, ROOT_OPT]);
    let mut bytes = [0; 16];
    let mut records = [Record::EMPTY; 2];
    let parsed = Packet::parse_with_edns(
        &input,
        NOW,
        &mut Arena::new(&mut bytes),
        &mut [],
        &mut records,
        Limits::DNS,
    )
    .unwrap();
    assert_eq!(parsed.packet().consumed, input.len());
    assert_eq!(parsed.response_code().unwrap(), 0x7f3);
    let opt = parsed.edns().unwrap().unwrap();
    assert_eq!(opt.udp_payload_size, 1232);
    assert_eq!(opt.extended_rcode, 0x7f);
    assert_eq!(opt.version, 2);
    assert_eq!(opt.flags, 0x8041);
    assert!(opt.dnssec_ok());
    assert_eq!(opt.options, b"\xfd\xe9\0\x01\xaa");

    let mut output = [0xff; 32];
    let written = opt.encode(&mut output).unwrap();
    assert_eq!(&output[..written], ROOT_OPT);
    assert!(output[written..].iter().all(|&byte| byte == 0xff));
}

#[test]
fn rejects_misplaced_nonroot_and_duplicate_opt() {
    let nonroot = [b"\x01x".as_slice(), ROOT_OPT].concat();
    for input in [
        wire([0, 1, 0, 0, 0, 0], &[ROOT_OPT]),
        wire([0, 0, 0, 1, 0, 0], &[ROOT_OPT]),
        wire([0, 0, 0, 0, 0, 1], &[&nonroot]),
        wire([0, 0, 0, 0, 0, 2], &[ROOT_OPT, ROOT_OPT]),
    ] {
        let mut bytes = [0; 16];
        let mut records = [Record::EMPTY; 2];
        let parsed = Packet::parse_with_edns(
            &input,
            NOW,
            &mut Arena::new(&mut bytes),
            &mut [],
            &mut records,
            Limits::DNS,
        )
        .unwrap();
        assert_eq!(parsed.edns(), Err(Error::Malformed));
        assert_eq!(parsed.response_code(), Err(Error::Malformed));
    }
}

#[test]
fn no_opt_uses_header_code() {
    let input = wire([0; 6], &[]);
    let parsed = Packet::parse_with_edns(
        &input,
        NOW,
        &mut Arena::new(&mut []),
        &mut [],
        &mut [],
        Limits::DNS,
    )
    .unwrap();
    assert_eq!(parsed.edns(), Ok(None));
    assert_eq!(parsed.response_code(), Ok(3));
}

#[test]
fn encoder_refusal_leaves_output_unchanged() {
    let opt = Opt {
        udp_payload_size: 1232,
        extended_rcode: 0,
        version: 0,
        flags: Opt::DNSSEC_OK,
        options: b"\xfd\xe9\0\0",
    };
    let mut short = [0xaa; Opt::HEADER_LEN + 3];
    assert_eq!(opt.encode(&mut short), Err(Error::Capacity));
    assert_eq!(short, [0xaa; Opt::HEADER_LEN + 3]);

    let options = vec![0; usize::from(u16::MAX) + 1];
    let oversized = Opt {
        options: &options,
        ..opt
    };
    assert_eq!(oversized.encode(&mut short), Err(Error::TooLarge));
    assert_eq!(short, [0xaa; Opt::HEADER_LEN + 3]);
}
