//! Shared camera measurement values and their GNU metadata text.

use std::{
    fmt,
    num::{NonZeroI64, NonZeroU64},
};

pub(super) const EXPOSURE: u32 = 97;
pub(super) const APERTURE: u32 = 98;
pub(super) const EXPOSURE_BIAS: u32 = 99;
pub(super) const FOCAL_LENGTH: u32 = 102;
pub(super) const FOCAL_LENGTH_35MM: u32 = 103;
pub(super) const ISO_SPEED: u32 = 104;

/// Positive as-shot gains in red, first green, second green, blue order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AsShotGains([NonZeroU64; 4]);

impl AsShotGains {
    pub(super) fn new(rggb: [u64; 4]) -> Option<Self> {
        let [red, green, second_green, blue] = rggb.map(NonZeroU64::new);
        Some(Self([red?, green?, second_green?, blue?]))
    }

    /// Express positive red and blue ratios with a common green reference.
    pub(super) fn from_red_blue(red: Rational, blue: Rational) -> Option<Self> {
        let red_den = u64::try_from(red.denominator.get()).ok()?;
        let blue_den = u64::try_from(blue.denominator.get()).ok()?;
        let divisor = gcd(red_den, blue_den);
        let red_scale = blue_den / divisor;
        let blue_scale = red_den / divisor;
        let green = red_den.checked_mul(red_scale)?;
        Self::new([
            u64::try_from(red.numerator).ok()?.checked_mul(red_scale)?,
            green,
            green,
            u64::try_from(blue.numerator)
                .ok()?
                .checked_mul(blue_scale)?,
        ])
    }
}

impl fmt::Display for AsShotGains {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [red, green, second_green, blue] = self.0;
        if green == second_green {
            write!(f, "As-shot RGB gains {red}:{green}:{blue}")
        } else {
            write!(f, "As-shot RGGB gains {red}:{green}:{second_green}:{blue}")
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Rational {
    pub(super) numerator: i64,
    pub(super) denominator: NonZeroI64,
}

impl Rational {
    pub(super) fn new(numerator: i64, denominator: i64) -> Option<Self> {
        Some(Self {
            numerator,
            denominator: NonZeroI64::new(denominator)?,
        })
    }

    pub(super) fn value(self) -> f64 {
        self.numerator as f64 / self.denominator.get() as f64
    }

    pub(super) fn exposure(self) -> Option<String> {
        let time = self.positive()?;
        let denominator = self.denominator.get();
        Some(if self.numerator == denominator {
            "1 s".to_owned()
        } else if denominator % self.numerator == 0 {
            format!("1/{} s", denominator / self.numerator)
        } else {
            format!("{} s", significant(time, 6))
        })
    }

    pub(super) fn aperture(self) -> Option<String> {
        self.positive()
            .map(|value| format!("F{}", significant(value, 2)))
    }

    pub(super) fn exposure_bias(self) -> String {
        let numerator = self.numerator.unsigned_abs();
        let denominator = self.denominator.get().unsigned_abs();
        let divisor = gcd(numerator, denominator);
        let sign = if numerator != 0 && (self.numerator < 0) != (self.denominator.get() < 0) {
            "-"
        } else {
            ""
        };
        if denominator == divisor {
            format!("{sign}{} EV", numerator / divisor)
        } else {
            format!("{sign}{}/{} EV", numerator / divisor, denominator / divisor)
        }
    }

    pub(super) fn focal_length(self) -> Option<String> {
        focal_length_mm(self.value())
    }

    fn positive(self) -> Option<f64> {
        let value = self.value();
        (value > 0.0).then_some(value)
    }
}

pub(super) fn focal_length_mm(length: f64) -> Option<String> {
    (length.is_finite() && length > 0.0).then(|| format!("{length:.1} mm"))
}

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

fn significant(value: f64, digits: i32) -> String {
    let scale = 10_f64.powi(digits - 1 - value.log10().floor() as i32);
    ((value * scale).round() / scale).to_string()
}
