//! Signed plaintext generation through the portable public interface.

use gnunet_secretsharing::{Error, Group, Limits, PlaintextGenerate, Progress, Subgroup};

#[test]
fn signed_integer_and_general_magnitude_agree() -> Result<(), Error> {
    let group = Group::new()?;
    let limits = Limits {
        units_per_turn: 64,
        ..Limits::default()
    };
    for value in [i64::MIN, -257, -1, 0, 1, 257, i64::MAX] {
        let magnitude = value.unsigned_abs().to_be_bytes();
        let mut general =
            PlaintextGenerate::from_signed_bytes(&group, &magnitude, value < 0, limits)?;
        let mut direct = PlaintextGenerate::from_i64(&group, value, limits)?;
        assert!(matches!(direct.take_result(), Err(Error::NotReady)));
        assert_eq!(direct.advance(63)?, Progress::Advanced, "exponent {value}");
        assert_eq!(direct.advance(1)?, Progress::Ready, "exponent {value}");
        for _ in 0..16 {
            assert_eq!(general.advance(64)?, Progress::Advanced);
        }
        assert_eq!(general.advance(64)?, Progress::Ready);
        let actual = direct.take_result()?.to_bytes();
        assert_eq!(
            *actual,
            *general.take_result()?.to_bytes(),
            "exponent {value}"
        );
        if value == 0 {
            assert_eq!(*actual, Subgroup::identity().to_bytes());
        } else if value == 1 {
            assert_eq!(*actual, group.generator().to_bytes());
        }
        assert!(matches!(direct.take_result(), Err(Error::Finished)));
    }

    let mut cancelled = PlaintextGenerate::from_i64(&group, i64::MIN, limits)?;
    assert_eq!(cancelled.advance(1)?, Progress::Advanced);
    cancelled.cancel();
    assert_eq!(cancelled.advance(64), Err(Error::Cancelled));
    assert!(matches!(cancelled.take_result(), Err(Error::Cancelled)));
    Ok(())
}
