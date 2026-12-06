use super::*;
use crate::prepare_publication_at;
use gnunet_gnsrecord::{RecordData, RecordType, serialize};
fn record<'a>(kind: RecordType, expiry: u64, flags: RecordFlags, data: &'a [u8]) -> RecordData<'a> {
    RecordData {
        expiration_time: expiry,
        record_type: kind,
        flags,
        data,
    }
}

#[test]
fn filtering_is_order_independent_and_never_returns_relative_or_expired_shadow() -> Result<(), Error>
{
    let records = [
        record(RecordType::TXT, 50, RecordFlags::SHADOW, b"fallback"),
        record(RecordType::TXT, 10, RecordFlags::NONE, b"active"),
        record(
            RecordType::A,
            100,
            RecordFlags::RELATIVE_EXPIRATION,
            &[192, 0, 2, 1],
        ),
        record(RecordType::TXT, 1, RecordFlags::SHADOW, b"expired"),
    ];
    let mut wire = [0; 256];
    let size = serialize(&records, &mut wire)?;
    let set = RecordSet::parse_padded(&wire[..size], MAX_RECORDS)?;
    let mut at_boundary = OpenedRecords::new(set, 10, None).iter();
    assert_eq!(at_boundary.next().ok_or(Error::NotFound)??.data, b"active");
    assert!(at_boundary.next().is_none());
    let mut after = OpenedRecords::new(set, 11, None).iter();
    let selected = after.next().ok_or(Error::NotFound)??;
    assert_eq!(selected.data, b"fallback");
    assert!(!selected.flags.contains(RecordFlags::SHADOW));
    assert!(after.next().is_none());
    let sole = [record(RecordType::TXT, 1, RecordFlags::SHADOW, b"expired")];
    let size = serialize(&sole, &mut wire)?;
    let sole = OpenedRecords::new(
        RecordSet::parse_padded(&wire[..size], MAX_RECORDS)?,
        2,
        None,
    );
    assert!(sole.iter().next().is_none());
    Ok(())
}

#[test]
fn publication_converts_relative_removes_private_and_extends_shadow_lifetime() -> Result<(), Error>
{
    let mut scalars = ['\0'; 20];
    let mut text = [0; 20];
    let label = Label::normalize("test", &mut scalars, &mut text)?;
    let records = [
        record(
            RecordType::TXT,
            10,
            RecordFlags::RELATIVE_EXPIRATION,
            b"active",
        ),
        record(RecordType::TXT, 50, RecordFlags::SHADOW, b"fallback"),
        record(RecordType::TXT, 100, RecordFlags::PRIVATE, b"secret"),
        record(RecordType::TOMBSTONE, 100, RecordFlags::MAINTENANCE, b""),
        record(RecordType::TXT, 4, RecordFlags::NONE, b"expired"),
    ];
    let placeholder = record(RecordType::TXT, 0, RecordFlags::NONE, b"");
    let mut out = [placeholder; 5];
    let public =
        prepare_publication_at(label, &records, 5, |kind| kind == RecordType::TXT, &mut out)?;
    assert_eq!(public.records().len(), 2);
    assert_eq!(public.records()[0].expiration_time, 15);
    assert!(!public.records()[0].has_relative_expiration());
    assert!(public.records()[0].flags.contains(RecordFlags::CRITICAL));
    assert_eq!(public.expiration(), 50);
    let mut small = [placeholder; 1];
    assert!(matches!(
        prepare_publication_at(label, &records, 5, |_| false, &mut small),
        Err(Error::Capacity)
    ));
    assert_eq!(small, [placeholder]);
    let mixed = [
        record(RecordType::EDKEY, 100, RecordFlags::NONE, &[3; 32]),
        record(RecordType::TXT, 100, RecordFlags::NONE, b"invalid"),
    ];
    assert!(matches!(
        prepare_publication_at(label, &mixed, 5, |_| false, &mut out),
        Err(Error::InvalidInput)
    ));
    let mut apex_bytes = [0; 20];
    let apex = Label::normalize("@", &mut scalars, &mut apex_bytes)?;
    assert!(matches!(
        prepare_publication_at(apex, &mixed[..1], 5, |_| false, &mut out),
        Err(Error::InvalidInput)
    ));
    let forever = [record(
        RecordType::TXT,
        u64::MAX,
        RecordFlags::RELATIVE_EXPIRATION,
        b"forever",
    )];
    assert_eq!(
        prepare_publication_at(label, &forever, 5, |_| false, &mut out)?.expiration(),
        u64::MAX
    );
    Ok(())
}

#[test]
fn malformed_padding_and_relative_private_publication_are_refused_atomically() -> Result<(), Error>
{
    let owner = ZoneSecret::Edkey(EdkeySecret::from_seed([1; 32]));
    let mut chars = ['\0'; 8];
    let mut name = [0; 8];
    let label = Label::normalize("test", &mut chars, &mut name)?;
    let mut wire = [0; 32];
    let mut output = [0xa5; 256];
    for flags in [
        RecordFlags::PRIVATE,
        RecordFlags::MAINTENANCE,
        RecordFlags::RELATIVE_EXPIRATION,
    ] {
        let records = [record(RecordType::TXT, 100, flags, b"x")];
        let size = serialize(&records, &mut wire)?;
        assert!(matches!(
            owner.seal(label, 100, &wire[..size], &mut output),
            Err(Error::InvalidInput)
        ));
        assert_eq!(output, [0xa5; 256]);
    }
    let size = serialize(
        &[record(RecordType::TXT, 100, RecordFlags::NONE, b"x")],
        &mut wire,
    )?;
    wire[size - 1] = 1;
    assert!(matches!(
        owner.seal(label, 100, &wire[..size], &mut output),
        Err(Error::Truncated | Error::Malformed)
    ));
    assert_eq!(output, [0xa5; 256]);
    wire[size - 1] = 0;
    assert!(matches!(
        owner.seal(label, 100, &wire[..size], &mut output[..1]),
        Err(Error::Capacity)
    ));
    assert_eq!(output, [0xa5; 256]);
    assert!(matches!(Block::decode(&[0; 111]), Err(Error::Truncated)));
    let mut bad = [0; 112];
    bad[..4].copy_from_slice(&112_u32.to_be_bytes());
    bad[4..8].copy_from_slice(&65556_u32.to_be_bytes());
    assert!(matches!(Block::decode(&bad), Err(Error::Truncated)));
    Ok(())
}

#[test]
fn excessive_record_count_and_wire_width_are_bounded_before_output() -> Result<(), Error> {
    let owner = ZoneSecret::Pkey(PkeySecret::from_bytes([3; 32])?);
    let mut chars = ['\0'; 4];
    let mut name = [0; 4];
    let label = Label::normalize("test", &mut chars, &mut name)?;
    let records = [record(RecordType::TXT, 100, RecordFlags::NONE, b"x"); MAX_RECORDS + 1];
    let mut plaintext = [0; (MAX_RECORDS + 1) * 17];
    gnunet_gnsrecord::serialize_to_size(&records, &mut plaintext)?;
    let mut output = [0xa5; 256];
    assert!(matches!(
        owner.seal(label, 100, &plaintext, &mut output),
        Err(Error::Capacity)
    ));
    assert_eq!(output, [0xa5; 256]);
    let mut oversized = [0; BLOCK_HEADER_LEN + 65536];
    let size = u32::try_from(oversized.len()).map_err(|_| Error::Overflow)?;
    oversized[..4].copy_from_slice(&size.to_be_bytes());
    oversized[4..8].copy_from_slice(&65536_u32.to_be_bytes());
    assert!(matches!(Block::decode(&oversized), Err(Error::TooLarge)));
    Ok(())
}

#[test]
fn authenticated_bad_tag_and_malformed_plaintext_erase_output() -> Result<(), Error> {
    let seed = [7; 32];
    let owner = ZoneSecret::Edkey(EdkeySecret::from_seed(seed));
    let mut chars = ['\0'; 8];
    let mut text = [0; 8];
    let label = Label::normalize("test", &mut chars, &mut text)?;
    let zone = owner.public_key();
    let mut bytes = [0; 256];
    let mut records = [0; 32];
    let n = serialize(
        &[record(RecordType::TXT, 100, RecordFlags::NONE, b"x")],
        &mut records,
    )?;
    let length = owner
        .seal(label, 100, &records[..n], &mut bytes)?
        .as_bytes()
        .len();
    bytes[112] ^= 1;
    write_purpose(&mut bytes[..length])?;
    let derived = EdkeySecret::from_seed(seed).derive(label.as_str(), "gns")?;
    let signature = derived.sign(15, &[&bytes[96..length]])?;
    bytes[40..104].copy_from_slice(&signature);
    let verified = Block::decode(&bytes[..length])?.verify_for(zone, label)?;
    let mut output = [0xa5; 64];
    assert!(matches!(
        verified.open_at(0, &mut output),
        Err(Error::Authentication)
    ));
    assert_eq!(&output[..n], &[0; 32][..n]);
    assert_eq!(&output[n..], &[0xa5; 64][n..]);
    // Re-sign a correctly encrypted but malformed serialized set, as a
    // malicious authenticated zone owner could do; parsing must erase it.
    records[31] = 1;
    let material = Material::derive(zone, label, 100)?;
    symmetric::xsalsa20poly1305_seal(
        &material.key,
        &material.nonce,
        &records,
        &mut bytes[112..length],
    )?;
    write_purpose(&mut bytes[..length])?;
    let signature = derived.sign(15, &[&bytes[96..length]])?;
    bytes[40..104].copy_from_slice(&signature);
    let verified = Block::decode(&bytes[..length])?.verify_for(zone, label)?;
    output.fill(0xa5);
    assert!(matches!(
        verified.open_at(0, &mut output),
        Err(Error::Malformed | Error::Truncated)
    ));
    assert_eq!(&output[..32], &[0; 32]);
    Ok(())
}
