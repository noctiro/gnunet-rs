//! Registration of ivar-free Apple runtime classes owned by this process.
use objc2::runtime::{AnyClass, ClassBuilder};
use std::{io, sync::Mutex};

pub(crate) struct NativeClass(Mutex<Option<&'static AnyClass>>);

impl NativeClass {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(None))
    }

    pub(crate) fn get_or_register(
        &self,
        build: impl FnOnce() -> io::Result<ClassBuilder>,
    ) -> io::Result<&'static AnyClass> {
        let mut registered = self
            .0
            .lock()
            .map_err(|_| io::Error::other("native class registration failed"))?;
        if let Some(class) = *registered {
            return Ok(class);
        }
        let class = build()?.register();
        *registered = Some(class);
        Ok(class)
    }
}
