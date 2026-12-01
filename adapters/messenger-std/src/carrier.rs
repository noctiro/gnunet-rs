//! Prepare the shared Messenger carrier using the original producer layout.

use gnunet_messenger_core::wire::{self, padding, profile::Profile};
use gnunet_types::Error;

use gnunet_messenger_core::carrier::{MAX_FRAME_BYTES, Prepared};
pub(crate) use gnunet_messenger_core::carrier::{VERSION, decode, port};

pub(crate) fn prepare(
    raw: &[u8],
    layout: gnunet_messenger_core::OriginalLayout,
    decode: padding::Decode,
    output_profile: Profile,
) -> Result<Prepared<'_>, Error> {
    let kind = wire::envelope::Envelope::decode(raw)?.header()?.kind;
    let profile = layout.body_profile(kind).map_err(|_| Error::Unsupported)?;
    let message =
        wire::message::Message::decode_with_profiles(raw, profile, layout.padding, decode)?;
    Prepared::new(message, output_profile, MAX_FRAME_BYTES)
}
