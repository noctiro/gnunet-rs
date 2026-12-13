//! Checked Gregorian fields and complete ISO calendar input, independent of FFI.
use std::io;

pub(crate) fn leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}
pub(crate) fn month_days(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u8::from(leap_year(i64::from(year))),
        _ => 0,
    }
}
pub(crate) fn days(year: i32, month: u8, day: u8) -> i64 {
    let year = i64::from(year) - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let within = year - era * 400;
    let month = i64::from(month) + if month > 2 { -3 } else { 9 };
    let ordinal = (153 * month + 2) / 5 + i64::from(day) - 1;
    era * 146_097 + within * 365 + within / 4 - within / 100 + ordinal - 719_468
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Date {
    pub(crate) year: u16,
    pub(crate) month: u16,
    pub(crate) day: u16,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Time {
    pub(crate) hour: u16,
    pub(crate) minute: u16,
    pub(crate) second: u16,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Fields {
    date: Date,
    time: Time,
}
impl Fields {
    pub(crate) fn new(date: Date, time: Time) -> io::Result<Self> {
        let month = u8::try_from(date.month).map_err(|_| invalid())?;
        let maximum = u16::from(month_days(i32::from(date.year), month));
        if !(1..=9999).contains(&date.year)
            || !(1..=maximum).contains(&date.day)
            || time.hour > 23
            || time.minute > 59
            || time.second > 60
        {
            return Err(invalid());
        }
        Ok(Self { date, time })
    }
    pub(crate) fn date(self) -> Date {
        self.date
    }
    pub(crate) fn time(self) -> Time {
        self.time
    }
    pub(crate) fn utc_seconds(self) -> i64 {
        let date = self.date;
        days(i32::from(date.year), date.month as u8, date.day as u8) * 86_400
            + i64::from(self.time.hour) * 3600
            + i64::from(self.time.minute) * 60
            + i64::from(self.time.second)
    }
}
pub(crate) fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid calendar date")
}

pub(crate) struct Cursor<'input> {
    pub(crate) input: &'input [u16],
    pub(crate) at: usize,
}
impl Cursor<'_> {
    pub(crate) fn number(&mut self, digits: usize) -> io::Result<u16> {
        let start = self.at;
        let mut value = 0;
        while self.at - start < digits {
            let Some(digit) = self
                .input
                .get(self.at)
                .and_then(|unit| unit.checked_sub(u16::from(b'0')))
                .filter(|unit| *unit <= 9)
            else {
                break;
            };
            value = value * 10 + digit;
            self.at += 1;
        }
        if start == self.at {
            return Err(invalid());
        }
        Ok(value)
    }
    pub(crate) fn literal(&mut self, byte: u8) -> io::Result<()> {
        if self.input.get(self.at) != Some(&u16::from(byte)) {
            return Err(invalid());
        }
        self.at += 1;
        Ok(())
    }
    pub(crate) fn spaces(&mut self) -> bool {
        let start = self.at;
        while self
            .input
            .get(self.at)
            .is_some_and(|unit| char::from_u32(u32::from(*unit)).is_some_and(char::is_whitespace))
        {
            self.at += 1;
        }
        self.at != start
    }
    pub(crate) fn end(&self) -> bool {
        self.at == self.input.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checked_fields_keep_leap_seconds_and_reject_wide_months() -> io::Result<()> {
        let date = Date {
            year: 1999,
            month: 12,
            day: 31,
        };
        let time = Time {
            hour: 23,
            minute: 59,
            second: 60,
        };
        let fields = Fields::new(date, time)?;
        assert_eq!(fields.utc_seconds(), 946_684_800);
        assert_eq!(fields.time(), time);
        assert!(Fields::new(Date { month: 268, ..date }, time).is_err());
        Ok(())
    }
    #[test]
    fn bounded_native_fields_keep_epoch_and_leap_validation() -> io::Result<()> {
        for (year, month, day, seconds) in [
            (1, 1, 1, -62_135_596_800),
            (1970, 1, 1, 0),
            (2000, 2, 29, 951_782_400),
            (9999, 1, 1, 253_370_764_800),
        ] {
            let date = Date { year, month, day };
            let value = Fields::new(date, Time::default())?;
            assert_eq!(value.date(), date);
            assert_eq!(value.time(), Time::default());
            assert_eq!(value.utc_seconds(), seconds);
        }
        assert!(
            Fields::new(
                Date {
                    year: 2100,
                    month: 2,
                    day: 29
                },
                Time::default()
            )
            .is_err()
        );
        Ok(())
    }
}
