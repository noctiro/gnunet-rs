//! Shared record text and JSON projection for GNS and NAMESTORE routes.

use crate::{
    Context, Error,
    output::{Json, bytes},
};
use gnunet_gnsrecord::{RecordData, RecordFlags, RecordType};
use gnunet_gnsrecord_text::{Codec, Limits, Workspace};
use gnunet_types::Error as Fault;

impl<I: gnunet_dns::Idna> Context<'_, I> {
    pub(crate) fn with_record_codec<T>(
        &self,
        use_codec: impl FnOnce(&mut Codec<'_, I>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut stage = bytes(self.limits.text_bytes)?;
        let mut names = [0; 510];
        let mut work = [0; 1024];
        let limits = Limits {
            input_bytes: self.limits.bytes.max(self.limits.text_bytes),
            output_bytes: self.limits.text_bytes,
            ..Default::default()
        };
        let mut codec = Codec::new(
            self.idna,
            Workspace::new(&mut stage, &mut names, &mut work),
            self.profile,
            limits,
        )?;
        use_codec(&mut codec)
    }

    pub(crate) fn record_json<'record>(
        &self,
        json: &mut Json,
        label: &[u8],
        records: impl Iterator<Item = Result<RecordData<'record>, Fault>>,
        filter: Option<RecordType>,
    ) -> Result<bool, Error> {
        let mut records = records.filter(|record| {
            !matches!(record, Ok(record) if filter.is_some_and(|f| f.value() != 0 && f != record.record_type))
        });
        let Some(first) = records.next().transpose()? else {
            return Ok(false);
        };
        self.with_record_codec(|codec| {
            json.raw(b"{\"record_name\":")?;
            json.string(label)?;
            json.raw(b",\"data\":[")?;
            for (count, record) in std::iter::once(Ok(first)).chain(records).enumerate() {
                let record = record?;
                if count >= self.limits.items {
                    return Err(Fault::Capacity.into());
                }
                if count != 0 {
                    json.raw(b",")?
                }
                codec.with_value_text(record.record_type, record.data, |text| {
                    json.raw(b"{\"value\":")?;
                    json.text(text)
                })??;
                json.raw(b",\"record_type\":")?;
                json.text(
                    gnunet_gnsrecord_text::type_name(record.record_type)
                        .ok_or(Fault::Unsupported)?,
                )?;
                let relative = record.flags.contains(RecordFlags::RELATIVE_EXPIRATION);
                json.raw(if relative {
                    b",\"relative_expiration\":"
                } else {
                    b",\"absolute_expiration\":"
                })?;
                json.number(record.expiration_time)?;
                for (name, flag) in [
                    (b",\"is_maintenance\":".as_slice(), RecordFlags::MAINTENANCE),
                    (b",\"is_private\":", RecordFlags::PRIVATE),
                    (b",\"is_supplemental\":", RecordFlags::SUPPLEMENTAL),
                    (
                        b",\"is_relative_expiration\":",
                        RecordFlags::RELATIVE_EXPIRATION,
                    ),
                    (b",\"is_shadow\":", RecordFlags::SHADOW),
                ] {
                    json.raw(name)?;
                    json.boolean(record.flags.contains(flag))?;
                }
                json.raw(b"}")?;
            }
            json.raw(b"]}")
        })?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ConsumeProfile,
        test_support::{Failure, Setup},
    };
    use std::time::Duration;

    #[test]
    fn record_json_preserves_filter_order_escaping_and_output_limit() -> Result<(), Failure> {
        let setup = Setup::new()?;
        let context = setup.context(ConsumeProfile::Canonical, Duration::from_secs(10))?;
        let address = RecordData {
            expiration_time: 123,
            record_type: RecordType::A,
            flags: RecordFlags::from_bits_preserve(0),
            data: &[192, 0, 2, 17],
        };
        let text = RecordData {
            record_type: RecordType::TXT,
            data: b"say \"hi\"",
            ..address
        };
        let records = [address, text];
        let mut json = Json::new(1024)?;
        assert!(!context.record_json(
            &mut json,
            b"example",
            records.into_iter().map(Ok),
            Some(RecordType::AAAA),
        )?);
        assert!(json.bytes.is_empty());
        assert!(context.record_json(&mut json, b"example", records.into_iter().map(Ok), None,)?);
        let output = std::str::from_utf8(&json.bytes)?;
        let a = output.find(r#""value":"192.0.2.17","record_type":"A""#);
        let txt = output.find(r#""value":"say \"hi\"","record_type":"TXT""#);
        assert!(matches!((a, txt), (Some(a), Some(txt)) if a < txt));
        assert!(output.ends_with("]}"));
        assert!(matches!(
            context.record_json(
                &mut Json::new(16)?,
                b"example",
                records.into_iter().map(Ok),
                None
            ),
            Err(Error::Core(Fault::Capacity))
        ));
        Ok(())
    }
}
