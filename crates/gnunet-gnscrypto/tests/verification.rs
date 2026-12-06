//! Public verification of official zone blocks with ciphertext only.

use gnunet_gnscrypto::{Authority, BLOCK_HEADER_LEN, Block, LabelArray};
use gnunet_gnsrecord::ZoneKey;
use gnunet_types::Error;

#[test]
fn signatures_bind_the_expected_zone_label_and_ciphertext() -> Result<(), Error> {
    for (wire, zone, label) in [
        (
            include_bytes!("fixtures/pkey_ascii-block.bin").as_slice(),
            include_bytes!("fixtures/pkey_ascii-zone.bin"),
            include_str!("fixtures/pkey_ascii-label_input.bin"),
        ),
        (
            include_bytes!("fixtures/edkey_ascii-block.bin").as_slice(),
            include_bytes!("fixtures/edkey_ascii-zone.bin"),
            include_str!("fixtures/edkey_ascii-label_input.bin"),
        ),
    ] {
        let zone = ZoneKey::from_wire(zone)?;
        let mut scratch = ['\0'; 32];
        let mut expected = Authority::new(zone, LabelArray::<32>::normalize(label, &mut scratch)?);
        let block = Block::decode(wire)?;
        let authority = expected.prepare()?;
        assert_eq!(block.query()?, authority.query());
        authority.verify_signature(block)?;

        let mut other = Authority::new(zone, LabelArray::<32>::normalize("other", &mut scratch)?);
        assert_eq!(
            other.prepare()?.verify_signature(block),
            Err(Error::Authentication)
        );

        let mut changed = wire.to_vec();
        changed[BLOCK_HEADER_LEN] ^= 1;
        assert_eq!(
            authority.verify_signature(Block::decode(&changed)?),
            Err(Error::Authentication)
        );
    }
    Ok(())
}
