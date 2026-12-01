use super::{Fault, Header, Limits, MAX_NATIVE_NAME_BYTES, Question, Record, RecordFlags};
use gnunet_gns::{Origin, RecordType};
use gnunet_idna::{Backend, Limits as IdnaLimits, NativeProfile, Workspace};

const LIMITS: Limits = Limits {
    packet_bytes: 1232,
    records: 8,
    record_bytes: 1232,
    arena_bytes: 1232,
    work: 4096,
};
const QUESTION: &[u8] = b"\x12\x34\x01\x30\0\x01\0\0\0\0\0\x01\x05MiXeD\x03gns\0\0\x10\0\x01";
const OPT: &[u8] = b"\0\0\x29\x02\x80\0\0\x80\x01\0\x04\xfd\xe9\0\0";

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Asserts the wire response while propagating unexpected codec errors"
)]
fn truncated_reply_keeps_edns_without_echoing_options() -> Result<(), Fault> {
    let mut work = Workspace::new();
    let idna = Backend::new(
        &mut work,
        IdnaLimits::GNUNET,
        NativeProfile::Libunistring1_5Unicode18_0,
    );
    let mut name = [0; MAX_NATIVE_NAME_BYTES];
    let (query, _) = Question::parse(&[QUESTION, OPT].concat(), LIMITS, &idna, &mut name)?;
    let now = u64::MAX - 10_000_000;
    // This TXT answer fits the advertised 640 bytes only if OPT is omitted.
    let records = vec![Record {
        origin: Origin::Literal,
        expiration_time: now + 1_000_000,
        record_type: RecordType::TXT,
        flags: RecordFlags::NONE,
        data: vec![b'x'; 585],
    }];
    let reply = query.reply(&Ok(records), now, LIMITS)?;
    let header = Header::decode(&reply.bytes)?;
    assert!(reply.truncated && header.flags.message_truncated());
    assert!(!header.flags.authenticated_data());
    assert_eq!(header.counts.answers, 0);
    assert_eq!(header.counts.additional, 1);
    assert_eq!(
        &reply.bytes[QUESTION.len()..],
        b"\0\0\x29\x04\xd0\0\0\x80\0\0\0"
    );
    Ok(())
}

#[test]
fn edns_version_and_extended_query_code_are_not_intercepted() {
    let mut work = Workspace::new();
    let idna = Backend::new(
        &mut work,
        IdnaLimits::GNUNET,
        NativeProfile::Libunistring1_5Unicode18_0,
    );
    let mut name = [0; MAX_NATIVE_NAME_BYTES];
    for offset in [5, 6] {
        let mut input = [QUESTION, OPT].concat();
        input[QUESTION.len() + offset] = 1;
        assert!(matches!(
            Question::parse(&input, LIMITS, &idna, &mut name),
            Err(Fault::Unsupported)
        ));
    }
}
