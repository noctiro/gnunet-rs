//! A borrowed decode uses arena bytes only for expansion.
use gnunet_dns::{
    AbsoluteTime, Arena, Error, HEADER_LEN, Limits, Packet, Query, RData, Reader, Record,
};

const HEADER: &[u8] = b"\x12\x34\x84\0\0\x01\0\x01\0\0\0\x01";
const QUESTION: &[u8] = b"\x01x\0\0\x10\0\x01";
const ANSWER: &[u8] = b"\x01y\xc0\x0c\0\x10\0\x01\0\0\0\x03\0\x03\x02hi";
const OPT: &[u8] = b"\0\0\x29\x04\xd0\0\0\x80\0\0\x05\xfd\xe9\0\x01\xaa";
const EXPANDED_OWNER: &[u8] = b"\x01y\x01x\0";

#[test]
fn reads_uncompressed_questions_in_place_and_expands_compression() -> Result<(), Error> {
    let compressed = b"\x01y\xc0\x0c\0\x10\0\x01";
    let wire = [HEADER, QUESTION, compressed].concat();
    let mut reader = Reader::at(&wire, HEADER_LEN, wire.len(), Limits::DNS)?;
    let question = reader.query_borrowed(&mut Arena::new(&mut []))?;
    assert!(core::ptr::eq(
        question.name.wire(),
        &wire[HEADER_LEN..HEADER_LEN + 3]
    ));
    assert_eq!(reader.position(), HEADER_LEN + QUESTION.len());

    let mut scratch = [0; EXPANDED_OWNER.len()];
    let mut arena = Arena::new(&mut scratch);
    let question = reader.query_borrowed(&mut arena)?;
    assert_eq!(question.name.wire(), EXPANDED_OWNER);
    assert_eq!(arena.used(), EXPANDED_OWNER.len());
    assert_eq!(reader.position(), wire.len());
    Ok(())
}

#[test]
fn borrows_pointer_only_question_name_from_final_target() -> Result<(), Error> {
    let wire = b"\x01x\0\xc0\0\xc0\x03\0\x10\0\x01";
    let mut arena = Arena::new(&mut []);
    let mut reader = Reader::at(wire, 5, wire.len(), Limits::DNS)?;
    let question = reader.query_borrowed(&mut arena)?;
    assert!(core::ptr::eq(question.name.wire(), &wire[..3]));
    assert_eq!(arena.used(), 0);
    assert_eq!(reader.position(), wire.len());
    Ok(())
}

#[test]
fn framing_only_records_validate_names_and_charge_the_complete_original_extent() -> Result<(), Error>
{
    let wire = [HEADER, QUESTION, ANSWER].concat();
    let mut typed = Reader::at(&wire, HEADER_LEN, wire.len(), Limits::DNS)?;
    typed.query_borrowed(&mut Arena::new(&mut []))?;
    let before_record = typed.remaining_work();
    let mut scratch = [0; EXPANDED_OWNER.len()];
    typed.record_borrowed(AbsoluteTime::UNIX_EPOCH, &mut Arena::new(&mut scratch))?;

    let mut skipped = Reader::at(&wire, HEADER_LEN, wire.len(), Limits::DNS)?;
    skipped.skip_query()?;
    assert_eq!(skipped.remaining_work(), before_record);
    skipped.skip_opaque_record()?;
    assert_eq!(skipped.position(), wire.len());
    assert_eq!(skipped.remaining_work(), typed.remaining_work());

    let start = HEADER_LEN + QUESTION.len();
    let mut short = Reader::at(&wire, start, wire.len() - 1, Limits::DNS)?;
    assert_eq!(short.skip_opaque_record(), Err(Error::Truncated));
    assert_eq!(short.position(), start);
    let mut limited = Reader::at(
        &wire,
        start,
        wire.len(),
        Limits {
            maximum_work: before_record - typed.remaining_work() - 1,
            ..Limits::DNS
        },
    )?;
    assert_eq!(limited.skip_opaque_record(), Err(Error::Capacity));
    assert_eq!(limited.position(), start);
    Ok(())
}

#[test]
fn reads_one_borrowed_record_with_only_name_expansion_space() -> Result<(), Error> {
    let wire = [HEADER, QUESTION, ANSWER].concat();
    let mut scratch = [0; EXPANDED_OWNER.len()];
    let mut reader = Reader::at(&wire, HEADER_LEN + QUESTION.len(), wire.len(), Limits::DNS)?;
    let record = reader.record_borrowed(AbsoluteTime::UNIX_EPOCH, &mut Arena::new(&mut scratch))?;
    assert_eq!(record.name.wire(), EXPANDED_OWNER);
    assert!(
        matches!(record.data, RData::Raw(payload) if core::ptr::eq(payload, &wire[wire.len() - 3..]))
    );
    assert_eq!(reader.position(), wire.len());
    Ok(())
}

#[test]
fn borrows_names_options_payload_and_trailing_bytes() -> Result<(), Error> {
    let wire = [HEADER, QUESTION, ANSWER, OPT, b"\xfe"].concat();
    let mut bytes = [0; EXPANDED_OWNER.len()];
    let mut arena = Arena::new(&mut bytes);
    let mut queries = [Query::EMPTY];
    let mut records = [Record::EMPTY; 2];
    let parsed = Packet::parse_borrowed_with_edns(
        &wire,
        AbsoluteTime::UNIX_EPOCH,
        &mut arena,
        &mut queries,
        &mut records,
        Limits::DNS,
        EXPANDED_OWNER.len(),
    )?;
    let packet = parsed.packet();
    let answer = packet.answers[0];
    let answer_end = HEADER_LEN + QUESTION.len() + ANSWER.len();
    let opt_end = answer_end + OPT.len();
    assert!(core::ptr::eq(
        packet.queries[0].name.wire(),
        &wire[HEADER_LEN..HEADER_LEN + 3]
    ));
    assert_eq!(answer.name.wire(), EXPANDED_OWNER);
    assert!(
        matches!(answer.data, RData::Raw(bytes) if core::ptr::eq(bytes, &wire[answer_end - 3..answer_end]))
    );
    let opt = parsed.edns()?.ok_or(Error::NotFound)?;
    assert!(core::ptr::eq(opt.options, &wire[opt_end - 5..opt_end]));
    assert!(core::ptr::eq(packet.trailing, &wire[opt_end..]));
    assert_eq!(arena.used(), EXPANDED_OWNER.len());
    Ok(())
}

#[test]
fn distinguishes_arena_refusal_from_work_exhaustion() {
    let wire = [HEADER, QUESTION, ANSWER, OPT].concat();
    for (work, exceeded) in [(Limits::DNS.maximum_work, true), (HEADER_LEN, false)] {
        let mut bytes = [0; EXPANDED_OWNER.len() - 1];
        let mut arena = Arena::new(&mut bytes);
        let mut queries = [Query::EMPTY];
        let mut records = [Record::EMPTY; 2];
        assert_eq!(
            Packet::parse_borrowed(
                &wire,
                AbsoluteTime::UNIX_EPOCH,
                &mut arena,
                &mut queries,
                &mut records,
                Limits {
                    maximum_work: work,
                    ..Limits::DNS
                },
            ),
            Err(Error::Capacity)
        );
        assert_eq!(arena.capacity_exceeded(), exceeded);
        assert_eq!(queries, [Query::EMPTY]);
        assert_eq!(records, [Record::EMPTY; 2]);
    }
}
