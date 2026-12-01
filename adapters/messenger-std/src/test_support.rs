//! Temporary local namespaces shared by native Messenger component fixtures.
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

/// A real original for tests focused on the delivery and transport owners.
pub(crate) fn retained_peer<'c>(
    core: &mut crate::core::Core<'c>,
    room: crate::core::Room<'c>,
) -> Result<crate::core::RetainedId<'c>, crate::core::Error> {
    use crate::core::{OriginalLayout, ReceiveMeta, SourceRole, crypto::signature, wire};
    use gnunet_crypto::EddsaPrivateKey;
    use gnunet_types::Error as Fault;
    let key = EddsaPrivateKey::from_seed([8; 32]);
    let peer = *key.public_key().as_bytes();
    let profile = wire::profile::Profile::LITTLE_255;
    let source = core.attach_source(
        room,
        SourceRole::Peer(peer),
        wire::padding::Decode::Absent,
        None,
    )?;
    let mut frame = [0; 256];
    let len = signature::encode_signed_peer(
        &key,
        signature::SigningHeader {
            timestamp: gnunet_wire::official::AbsoluteTime::from_micros(10),
            sender_id: &peer,
            previous: &[0; 64],
        },
        wire::envelope::Kind::PEER,
        wire::SensitiveBytes::new(&peer),
        profile,
        wire::padding::Encode::Absent,
        &mut frame,
    )?;
    let hash = core.receive_borrowed(
        source,
        ReceiveMeta {
            epoch: [0; 64],
            flags: 0,
            requested: false,
            sender_hash: None,
            context: None,
        },
        OriginalLayout::same(profile),
        &frame[..len],
    )?;
    core.advance(room, 10)?;
    core.source_stopped(source)?;
    core.retained_id(room, &hash)?
        .ok_or_else(|| Fault::NotFound.into())
}

static NEXT: AtomicU64 = AtomicU64::new(0);
pub(crate) struct Directory(pub(crate) PathBuf);
impl Directory {
    pub(crate) fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!(
            "msg-host-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        #[cfg(unix)]
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        #[cfg(windows)]
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.0);
    }
}
