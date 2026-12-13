//! Official scalar conversions over the configuration's lookup and diagnostic path.

use super::Configuration;
use crate::diagnostic::{Argument as A, Diagnostic, Level, Site};
use crate::{CaseSnapshot, Error, values};

fn optional<T>(value: Result<T, Error>) -> Result<Option<T>, Error> {
    match value {
        Ok(value) => Ok(Some(value)),
        Err(Error::Missing) => Ok(None),
        Err(error) => Err(error),
    }
}

impl Configuration {
    fn typed_value(
        &self,
        section: &[u8],
        key: &[u8],
        observer: Option<crate::diagnostic::BorrowedObserver<'_>>,
    ) -> Result<(&[u8], CaseSnapshot), Error> {
        let profile = self.case_context.snapshot();
        let value = self
            .entry_in(section, key, &profile, observer)
            .and_then(super::Entry::value)
            .ok_or(Error::Missing)?;
        Ok((value, profile))
    }

    /// Read a decimal unsigned value, if present.
    ///
    /// Missing and removed options return `None`. A present invalid value
    /// returns the same error as [`Self::get_number`].
    pub fn get_optional_number(&self, section: &[u8], key: &[u8]) -> Result<Option<u64>, Error> {
        optional(self.get_number(section, key))
    }
    /// Decimal unsigned configuration value.
    pub fn get_number(&self, section: &[u8], key: &[u8]) -> Result<u64, Error> {
        self.get_number_observed(section, key, None)
    }
    /// Same typed conversion with a local source-lookup diagnostic route.
    pub fn get_number_observed(
        &self,
        section: &[u8],
        key: &[u8],
        observer: Option<crate::diagnostic::BorrowedObserver<'_>>,
    ) -> Result<u64, Error> {
        let (value, profile) = self.typed_value(section, key, observer)?;
        values::parse_number_in(value, &profile)
    }
    /// C-locale float, including hexadecimal, inf and NaN forms.
    pub fn get_float(&self, section: &[u8], key: &[u8]) -> Result<f32, Error> {
        self.get_float_observed(section, key, None)
    }
    /// Same typed conversion with a local source-lookup diagnostic route.
    pub fn get_float_observed(
        &self,
        section: &[u8],
        key: &[u8],
        observer: Option<crate::diagnostic::BorrowedObserver<'_>>,
    ) -> Result<f32, Error> {
        let (value, profile) = self.typed_value(section, key, observer)?;
        values::parse_float(value, &profile)
    }
    /// Read an official fancy-size value, in bytes, if present.
    ///
    /// Missing and removed options return `None`. A present invalid value
    /// returns the same error as [`Self::get_size`].
    pub fn get_optional_size(&self, section: &[u8], key: &[u8]) -> Result<Option<u64>, Error> {
        optional(self.get_size(section, key))
    }
    /// Official fancy-size conversion, in bytes.
    pub fn get_size(&self, section: &[u8], key: &[u8]) -> Result<u64, Error> {
        self.get_size_observed(section, key, None)
    }
    /// Same typed conversion with a local source-lookup diagnostic route.
    pub fn get_size_observed(
        &self,
        section: &[u8],
        key: &[u8],
        observer: Option<crate::diagnostic::BorrowedObserver<'_>>,
    ) -> Result<u64, Error> {
        let (value, profile) = self.typed_value(section, key, observer)?;
        values::parse_size_in(value, &profile)
    }
    /// Read an official relative time, in microseconds, if present.
    ///
    /// Missing and removed options return `None`. A present invalid value
    /// returns the same error as [`Self::get_time`].
    pub fn get_optional_time(&self, section: &[u8], key: &[u8]) -> Result<Option<u64>, Error> {
        optional(self.get_time(section, key))
    }
    /// Official relative time conversion, in microseconds.
    pub fn get_time(&self, section: &[u8], key: &[u8]) -> Result<u64, Error> {
        self.get_time_observed(section, key, None)
    }
    /// Local-observed time conversion. Malformed input is a safe Rust error;
    /// the undefined C malformed-relative path is never executed as an oracle.
    pub fn get_time_observed(
        &self,
        section: &[u8],
        key: &[u8],
        observer: Option<crate::diagnostic::BorrowedObserver<'_>>,
    ) -> Result<u64, Error> {
        let (value, profile) = self.typed_value(section, key, observer)?;
        let result = values::parse_relative_time_in(value, &profile);
        if result.is_err() {
            // The source's malformed relative parser has an uninitialized read.
            // This is a safe Rust error observation, never C-execution evidence.
            self.emit_to(observer, Diagnostic {
                level: Level::ERROR,
                component: None,
                site: Site {
                    id: "common.config.invalid",
                    file: b"common_logging.c",
                    function: b"GNUNET_log_config_invalid",
                    line: 1534,
                },
                domain: Some(b"gnunet"),
                template:
                    b"Configuration specifies invalid value for option `%s' in section `%s': %s\n",
                arguments: &[
                    A::Bytes(key),
                    A::Bytes(section),
                    A::Translated {
                        domain: b"gnunet",
                        message: b"Not a valid relative time specification",
                    },
                ],
            });
        }
        result
    }
    /// Match a choice case-insensitively and return the caller's canonical bytes.
    pub fn get_choice<'a>(
        &self,
        section: &[u8],
        key: &[u8],
        choices: &[&'a [u8]],
    ) -> Result<&'a [u8], Error> {
        self.get_choice_observed(section, key, choices, None)
    }
    /// Same canonical choice lookup with local inaccessible/invalid diagnostics.
    pub fn get_choice_observed<'a>(
        &self,
        section: &[u8],
        key: &[u8],
        choices: &[&'a [u8]],
        observer: Option<crate::diagnostic::BorrowedObserver<'_>>,
    ) -> Result<&'a [u8], Error> {
        let (value, profile) = self.typed_value(section, key, observer)?;
        let choice = choices
            .iter()
            .find(|choice| profile.equals(choice, value))
            .copied();
        if let Some(choice) = choice {
            return Ok(choice);
        }
        self.emit_to(observer, Diagnostic {
            level: Level::ERROR,
            component: Some(b"util"),
            site: Site { id: "config.choice.invalid", file: b"configuration.c", function: b"GNUNET_CONFIGURATION_get_value_choice", line: 2621 },
            domain: Some(b"gnunet"),
            template: b"Configuration value '%s' for '%s' in section '%s' is not in set of legal choices\n",
            arguments: &[A::Bytes(value), A::Bytes(key), A::Bytes(section)],
        });
        Err(Error::InvalidValue)
    }
    /// Read an official YES or NO value, if present.
    ///
    /// Missing and removed options return `None`. A present invalid value
    /// returns the same error as [`Self::get_yesno`].
    pub fn get_optional_yesno(&self, section: &[u8], key: &[u8]) -> Result<Option<bool>, Error> {
        optional(self.get_yesno(section, key))
    }
    /// Only YES or NO, case-insensitive, are official boolean settings.
    pub fn get_yesno(&self, section: &[u8], key: &[u8]) -> Result<bool, Error> {
        self.get_yesno_observed(section, key, None)
    }
    /// Boolean choice with a local source diagnostic route.
    pub fn get_yesno_observed(
        &self,
        section: &[u8],
        key: &[u8],
        observer: Option<crate::diagnostic::BorrowedObserver<'_>>,
    ) -> Result<bool, Error> {
        Ok(self.get_choice_observed(section, key, &[b"YES", b"NO"], observer)? == b"YES")
    }
    /// Decode the official Crockford byte-string setting into the exact output
    /// size. As in C, unknown characters/size mismatch fail and low padding bits
    /// are not required to be zero. A bad digit leaves complete bytes decoded
    /// before it in the destination; a size mismatch writes nothing.
    pub fn get_data(&self, section: &[u8], key: &[u8], output: &mut [u8]) -> Result<(), Error> {
        self.get_data_observed(section, key, output, None)
    }
    /// Fixed-size data lookup with a local source diagnostic route.
    pub fn get_data_observed(
        &self,
        section: &[u8],
        key: &[u8],
        output: &mut [u8],
        observer: Option<crate::diagnostic::BorrowedObserver<'_>>,
    ) -> Result<(), Error> {
        let value = self
            .get_observed(section, key, observer)
            .ok_or(Error::Missing)?;
        values::decode_data(value, output)
    }

    /// Set an unsigned decimal setting.
    pub fn set_number(&mut self, section: &[u8], key: &[u8], value: u64) -> Result<(), Error> {
        self.set_number_observed(section, key, value, None)
    }
    /// Numeric setter through a local source diagnostic route.
    pub fn set_number_observed(
        &mut self,
        section: &[u8],
        key: &[u8],
        value: u64,
        observer: Option<crate::diagnostic::BorrowedObserver<'_>>,
    ) -> Result<(), Error> {
        self.set_value_observed(section, key, Some(value.to_string().as_bytes()), observer)
    }
    /// Set a C-locale float using the upstream six fractional digits.
    pub fn set_float(&mut self, section: &[u8], key: &[u8], value: f32) -> Result<(), Error> {
        self.set_float_observed(section, key, value, None)
    }
    /// Float setter through the same local lookup diagnostic route.
    pub fn set_float_observed(
        &mut self,
        section: &[u8],
        key: &[u8],
        value: f32,
        observer: Option<crate::diagnostic::BorrowedObserver<'_>>,
    ) -> Result<(), Error> {
        if let CaseSnapshot::CurrentThread(locale) = self.case_context.snapshot() {
            let formatted = locale
                .format_configuration_float(value)
                .map_err(values::native_value_error)?;
            return self.set_value_observed(section, key, Some(&formatted), observer);
        }
        let formatted = if value.is_nan() {
            if value.is_sign_negative() {
                "-nan".to_owned()
            } else {
                "nan".to_owned()
            }
        } else {
            format!("{value:.6}")
        };
        self.set_value_observed(section, key, Some(formatted.as_bytes()), observer)
    }
}
