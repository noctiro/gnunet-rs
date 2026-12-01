use super::{INLINE_WORDS, WORD_BITS};
use crate::routing::{Candidate, Estimate, PeerBloom, Selection, SliceRoster};
use gnunet_crypto::Entropy;
use gnunet_types::Error;

struct Draws(core::array::IntoIter<u64, 2>);

impl Entropy for Draws {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
        let word = self.0.next().ok_or(Error::Entropy)?;
        let out: &mut [u8; 8] = out.try_into().map_err(|_| Error::InvalidInput)?;
        *out = word.to_be_bytes();
        Ok(())
    }
}

fn key(bit: u8) -> [u8; 64] {
    let mut key = [0; 64];
    for word in key.as_chunks_mut::<4>().0 {
        word[3] = bit;
    }
    key
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Assert exact selection and filter effects in both fallible planners."
)]
fn both_roster_sizes_prune_the_same_bloom_collision_between_choices() -> Result<(), Error> {
    const INLINE_ROWS: usize = INLINE_WORDS * WORD_BITS;
    let local = key(0);
    let first = key(7);
    let last = key(8);
    let previsited = key(11);
    // These identities differ in XOR distance but have the same Bloom positions.
    let mut collision = first;
    collision[0] = 0x80;
    let mut rows = [Candidate {
        origin: 0,
        key: local,
    }; INLINE_ROWS + 1];
    rows[0] = Candidate {
        origin: 2,
        key: last,
    };
    rows[WORD_BITS] = Candidate {
        origin: 1,
        key: first,
    };
    rows[2 * WORD_BITS + 1] = Candidate {
        origin: 3,
        key: collision,
    };
    rows[INLINE_ROWS - 1] = Candidate {
        origin: 4,
        key: previsited,
    };
    let mut visited = PeerBloom::empty();
    visited.insert_key(&previsited);
    let mut expected = visited;
    for key in [&local, &first, &last] {
        expected.insert_key(key);
    }

    for span in [INLINE_ROWS, rows.len()] {
        let roster = SliceRoster {
            local: &local,
            peers: &rows[..span],
            bucket_size: span,
        };
        // Rank one skips the early peer, then the new Bloom match leaves one choice.
        let mut entropy = Draws([u64::MAX, 4].into_iter());
        let plan = Selection::new(&local, &last).plan(
            &roster,
            visited,
            Estimate::new(1.0)?,
            0,
            2,
            &mut entropy,
        )?;
        assert!(plan.selected().eq([1, 2]), "roster length {span}");
        assert_eq!(plan.bloom(), &expected);
        assert!(entropy.0.next().is_none());
    }
    Ok(())
}
