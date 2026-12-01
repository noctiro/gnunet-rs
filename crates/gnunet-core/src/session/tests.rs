use super::{Event, HeapSession, Identity, Phase, SECOND, Session, flight::Storage};
use crate::wire::WordOrder;
use gnunet_crypto::Entropy;
use gnunet_types::Error;

struct FixtureEntropy(u64);

impl Entropy for FixtureEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        for byte in bytes {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            *byte = (self.0 >> 56) as u8;
        }
        Ok(())
    }
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Fallible exchange steps precede assertions about original flight bytes and storage"
)]
fn heap_flights_match_fixed_storage_and_release_after_confirmation() -> Result<(), Error> {
    const LIMIT: usize = 1024;
    type Heap<'a> = HeapSession<'a, LIMIT>;
    type Fixed<'a> = Session<'a, LIMIT>;

    let a = Identity::from_seed([11; 32]);
    let b = Identity::from_seed([12; 32]);
    let info = [b'c'; Heap::MAX_LOCAL_INFO_BYTES];
    let sa = Heap::new(&a, b.public_key(), WordOrder::Little, &info)?;
    let sb = Heap::new(&b, a.public_key(), WordOrder::Little, &info)?;
    let (mut i, mut r) = if sa.phase() == Phase::Ready {
        (sa, sb)
    } else {
        (sb, sa)
    };
    let mut fixed = Fixed::new(
        i.identity,
        r.identity.public_key(),
        WordOrder::Little,
        &info,
    )?;
    let mut entropy = FixtureEntropy(33);
    let mut output = [0; LIMIT];
    let mut input = [0; LIMIT];
    let mut scratch = [0; LIMIT];

    assert!(size_of::<Heap>() < size_of::<Fixed>());
    assert_eq!(
        (i.flight.retained_bytes(), r.flight.retained_bytes()),
        (0, 0)
    );
    assert_eq!(i.tick(0, &mut entropy, &mut output)?, Event::Send(LIMIT));
    assert_eq!(
        fixed.tick(0, &mut FixtureEntropy(33), &mut input)?,
        Event::Send(LIMIT)
    );
    assert_eq!(output, input);
    assert_eq!(i.flight.bytes(), &input);
    let hello_storage = i.flight.retained_bytes();
    assert!(hello_storage >= LIMIT);
    assert_eq!(
        i.tick(SECOND, &mut entropy, &mut output)?,
        Event::Send(LIMIT)
    );
    assert_eq!(output, input);

    let Event::Send(n) = r.receive(SECOND, &input, &mut entropy, &mut output, &mut scratch)? else {
        return Err(Error::NotReady);
    };
    assert_eq!(r.flight.bytes(), &output[..n]);
    input[..n].copy_from_slice(&output[..n]);
    let Event::Send(n) = i.receive(SECOND, &input[..n], &mut entropy, &mut output, &mut scratch)?
    else {
        return Err(Error::NotReady);
    };
    assert_eq!(i.flight.bytes(), &output[..n]);
    assert!(i.flight.retained_bytes() < hello_storage);
    input[..n].copy_from_slice(&output[..n]);
    let Event::Established(n) =
        r.receive(SECOND, &input[..n], &mut entropy, &mut output, &mut scratch)?
    else {
        return Err(Error::NotReady);
    };
    assert_eq!(r.flight.retained_bytes(), 0);
    input[..n].copy_from_slice(&output[..n]);
    assert_eq!(
        i.receive(SECOND, &input[..n], &mut entropy, &mut output, &mut scratch)?,
        Event::Established(0)
    );
    assert_eq!(i.flight.retained_bytes(), 0);
    Ok(())
}
