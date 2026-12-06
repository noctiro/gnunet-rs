//! Bounded callback-to-owned-metadata bridge; no borrowed native pointer escapes.
use crate::{Extraction, Failure, Format, Item, Limits, NativeError, PanicPayload};
use std::{
    ffi::{c_char, c_int, c_void},
    panic::{AssertUnwindSafe, catch_unwind},
};
pub(super) struct Collector<'a, G, E> {
    guard: &'a mut G,
    limits: Limits,
    items: Vec<Item>,
    callbacks: usize,
    payload_bytes: usize,
    failure: Option<Failure<E>>,
}
impl<'a, G: FnMut() -> Result<(), E>, E> Collector<'a, G, E> {
    pub(super) fn new(
        mut limits: Limits,
        output_bytes: usize,
        guard: &'a mut G,
    ) -> Result<Self, NativeError> {
        limits.output_bytes = limits.output_bytes.min(output_bytes);
        if limits.output_bytes < size_of::<Item>() {
            return Err(NativeError::Limit("metadata record storage"));
        }
        limits.value_bytes = limits.value_bytes.min(limits.output_bytes);
        limits.name_bytes = limits.name_bytes.min(limits.output_bytes - 1);
        Ok(Self {
            guard,
            limits,
            items: Vec::new(),
            callbacks: 0,
            payload_bytes: 0,
            failure: None,
        })
    }
    pub(super) fn check(&mut self) -> Result<(), Failure<E>> {
        (self.guard)().map_err(Failure::caller)
    }
    pub(super) fn finish(mut self) -> Result<Extraction, Failure<E>> {
        if let Some(error) = self.failure.take() {
            return Err(error);
        }
        self.check()?;
        let retained = self.payload_bytes + self.items.capacity() * size_of::<Item>();
        Ok(Extraction {
            items: self.items,
            callbacks: self.callbacks,
            retained,
        })
    }
    fn push(
        &mut self,
        kind: c_int,
        format: c_int,
        plugin: Option<&[u8]>,
        mime: Option<&[u8]>,
        data: &[u8],
    ) -> Result<(), NativeError> {
        self.callbacks = self
            .callbacks
            .checked_add(1)
            .filter(|n| *n <= self.limits.callbacks)
            .ok_or(NativeError::Limit("metadata callbacks"))?;
        if self.items.len() >= self.limits.items || data.len() > self.limits.value_bytes {
            return Err(NativeError::Limit("metadata item/data extent"));
        }
        let kind =
            u32::try_from(kind).map_err(|_| NativeError::Invalid("negative metadata type"))?;
        let format = match format {
            1 => Format::Utf8,
            2 => Format::Binary,
            3 => Format::CString,
            _ => return Err(NativeError::Invalid("metadata format")),
        };
        let append = format != Format::Binary && data.last() != Some(&0);
        let overflow = || NativeError::Limit("metadata retained capacity");
        let projected = [
            data.len(),
            usize::from(append),
            plugin.map_or(0, <[u8]>::len),
            mime.map_or(0, <[u8]>::len),
        ]
        .into_iter()
        .try_fold(self.payload_bytes, usize::checked_add)
        .ok_or_else(overflow)?;
        let slots = self
            .limits
            .output_bytes
            .checked_sub(projected)
            .ok_or_else(overflow)?
            / size_of::<Item>();
        if slots <= self.items.len() {
            return Err(overflow());
        }
        if self.items.capacity() > slots {
            // Spare slots from earlier growth must not displace an observed value.
            self.items.shrink_to(self.items.len() + 1);
        }
        if self.items.len() == self.items.capacity() {
            let next = self
                .items
                .len()
                .saturating_mul(2)
                .max(1)
                .min(slots)
                .min(self.limits.items);
            self.items
                .try_reserve_exact(next - self.items.len())
                .map_err(|_| NativeError::Limit("metadata record allocation"))?;
        }
        if self.items.capacity() > slots {
            return Err(overflow());
        }
        let item = Item {
            kind,
            format,
            plugin: plugin.map(|p| copy(p, false)).transpose()?,
            mime: mime.map(|m| copy(m, false)).transpose()?,
            data: copy(data, append)?,
        };
        let payload_bytes = self
            .payload_bytes
            .checked_add(
                item.retained()
                    .ok_or(NativeError::Limit("metadata arithmetic"))?,
            )
            .filter(|n| *n <= self.limits.output_bytes - self.items.capacity() * size_of::<Item>())
            .ok_or(NativeError::Limit("metadata actual retained capacity"))?;
        self.items.push(item);
        self.payload_bytes = payload_bytes;
        Ok(())
    }
}
fn copy(bytes: &[u8], append: bool) -> Result<Vec<u8>, NativeError> {
    let n = bytes
        .len()
        .checked_add(usize::from(append))
        .ok_or(NativeError::Limit("metadata copy extent"))?;
    let mut out = Vec::new();
    out.try_reserve_exact(n)
        .map_err(|_| NativeError::Limit("metadata payload allocation"))?;
    out.extend_from_slice(bytes);
    if append {
        out.push(0);
    }
    Ok(out)
}
unsafe fn name<'a>(raw: *const c_char, bound: usize) -> Result<Option<&'a [u8]>, NativeError> {
    if raw.is_null() {
        return Ok(None);
    }
    // SAFETY: libextractor's callback ABI supplies a valid NUL-terminated name.
    // The scan stops at that NUL and no unbounded CStr scan is used.
    let mut n = 0;
    // SAFETY: inspect only the original string through its first NUL; no Rust
    // slice is fabricated for bytes beyond a possibly shorter native string.
    while n <= bound && unsafe { raw.add(n).read() } != 0 {
        n += 1;
    }
    if n > bound {
        return Err(NativeError::Limit("metadata name"));
    }
    // SAFETY: n bytes and its NUL are within the original callback string.
    Ok(Some(unsafe {
        std::slice::from_raw_parts(raw.cast(), n + 1)
    }))
}
pub(super) unsafe extern "C" fn receive<G: FnMut() -> Result<(), E>, E>(
    cls: *mut c_void,
    plugin: *const c_char,
    kind: c_int,
    format: c_int,
    mime: *const c_char,
    data: *const c_char,
    len: usize,
) -> c_int {
    // SAFETY: run passes this exact live stack collector for one synchronous
    // IN_PROCESS extraction. Native pointers are borrowed only inside this call.
    let state = unsafe { &mut *cls.cast::<Collector<'_, G, E>>() };
    if state.failure.is_some() {
        return 1;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        state.check()?;
        if len > state.limits.value_bytes {
            return Err(Failure::native(NativeError::Limit(
                "metadata callback data extent",
            )));
        }
        if data.is_null() && len != 0 {
            return Err(Failure::native(NativeError::Invalid(
                "metadata callback data extent",
            )));
        }
        // SAFETY: native ABI guarantees exactly len readable original bytes;
        // policy checks precede constructing a slice. NULL/zero is handled.
        let data = if len == 0 {
            &[]
        } else {
            // SAFETY: the checked non-null ABI pointer has len readable bytes.
            unsafe { std::slice::from_raw_parts(data.cast(), len) }
        };
        // SAFETY: original callback names are live terminated ABI strings.
        let plugin = unsafe { name(plugin, state.limits.name_bytes) }.map_err(Failure::native)?;
        // SAFETY: same callback ABI, with NULL preserving an absent MIME.
        let mime = unsafe { name(mime, state.limits.name_bytes) }.map_err(Failure::native)?;
        state
            .push(kind, format, plugin, mime, data)
            .map_err(Failure::native)?;
        state.check()
    }));
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => {
            state.failure = Some(error);
            1
        }
        Err(payload) => {
            state.failure = Some(Failure::native(NativeError::CallbackPanicked(
                PanicPayload(payload),
            )));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Selection;
    use std::convert::Infallible;

    #[test]
    fn file_output_limit_keeps_observations_or_reports_callback_failure()
    -> Result<(), Box<dyn std::error::Error>> {
        type Guard = fn() -> Result<(), Infallible>;
        fn title(records: &mut Collector<'_, Guard, Infallible>) -> c_int {
            // SAFETY: The callback receives this exact live collector and static
            // C strings for the duration of the call, just as in Provider::run.
            unsafe {
                receive::<Guard, Infallible>(
                    (records as *mut Collector<'_, Guard, Infallible>).cast(),
                    std::ptr::null(),
                    4,
                    1,
                    std::ptr::null(),
                    c"x".as_ptr(),
                    1,
                )
            }
        }
        let mut guard: Guard = || Ok(());
        let limits = Limits::default();
        let one = size_of::<Item>() + 2;

        let mut small = Collector::new(limits, one, &mut guard)?;
        assert_eq!(title(&mut small), 0);
        let observed = small.finish()?;
        assert_eq!(observed.items()[0].data, b"x\0");
        assert_eq!(observed.retained_bytes(), one);

        let mut short = Collector::new(limits, one, &mut guard)?;
        assert_eq!(title(&mut short), 0);
        assert_eq!(title(&mut short), 1);
        assert!(matches!(
            short.finish(),
            Err(Failure {
                cause: crate::Cause::Native(NativeError::Limit(_)),
                ..
            })
        ));

        let mut larger = Collector::new(limits, 2 * one, &mut guard)?;
        assert_eq!(title(&mut larger), 0);
        assert_eq!(title(&mut larger), 0);
        assert_eq!(larger.finish()?.callbacks(), 2);
        Ok(())
    }

    #[test]
    fn spare_record_slots_do_not_displace_a_later_value() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut guard = || Ok::<(), Infallible>(());
        let slot = size_of::<Item>();
        let limits = Limits::default();
        let mut records = Collector::new(limits, 9 * slot, &mut guard)?;
        for kind in 0..5 {
            records.push(kind, 2, None, None, b"")?;
        }
        records.push(5, 2, None, None, &[0; 3 * size_of::<Item>()])?;
        let observed = records.finish()?;
        assert_eq!(observed.items().len(), 6);
        assert!(observed.retained_bytes() <= 9 * slot);
        Ok(())
    }

    #[test]
    fn native_record_formats_keep_binary_zero_and_terminate_text() -> Result<(), NativeError> {
        let mut guard = || Ok::<(), Infallible>(());
        let limits = Limits::default();
        let mut records = Collector::new(limits, limits.output_bytes, &mut guard)?;
        // These are extractor.h's actual public values, not renamed private
        // format IDs. Empty binary is valid; empty text still needs its NUL.
        records.push(4, 1, Some(b"title\0"), Some(b"text/plain\0"), b"title")?;
        records.push(45, 2, None, None, b"")?;
        records.push(13, 3, Some(b"legacy\0"), None, b"")?;
        assert_eq!(records.items[0].data, b"title\0");
        assert_eq!(records.items[1].format, Format::Binary);
        assert!(records.items[1].data.is_empty());
        assert_eq!(records.items[2].data, b"\0");
        assert_eq!(
            records.items[0].plugin.as_deref(),
            Some(b"title\0".as_slice())
        );
        assert_eq!(
            records.items[0].mime.as_deref(),
            Some(b"text/plain\0".as_slice())
        );
        Ok(())
    }

    #[test]
    fn own_limit_or_original_stop_never_returns_empty_observation() -> Result<(), NativeError> {
        let mut guard = || Err::<(), _>(17u32);
        let limits = Limits {
            items: 2,
            value_bytes: 4,
            ..Limits::default()
        };
        let mut records = Collector::new(limits, limits.output_bytes, &mut guard)?;
        assert!(matches!(
            records.check(),
            Err(Failure {
                cause: crate::Cause::Caller(17),
                ..
            })
        ));
        records.push(4, 1, None, None, b"abc")?;
        let payload_bytes = records.payload_bytes;
        assert!(matches!(
            records.push(1, 2, None, None, b"too long"),
            Err(NativeError::Limit(_))
        ));
        assert_eq!(records.items.len(), 1);
        assert_eq!(records.payload_bytes, payload_bytes);
        assert!(matches!(
            Selection::from_fs(false, Some(b"-")),
            Selection::Disabled
        ));
        assert!(matches!(
            Selection::from_fs(false, Some(b"-mime:png")),
            Selection::DefaultsWith(b"-mime:png")
        ));
        Ok(())
    }
}
