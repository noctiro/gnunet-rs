//! Standard HKDF-SHA256 and the GNUnet SHA-512 extract variant.

use crate::hmac::{PreparedHmac, hmac512_parts};
use core::{iter::once, slice};
use gnunet_types::Error;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

const DIGEST_BYTES: usize = 32;
const MAX_OUTPUT: usize = u8::MAX as usize * DIGEST_BYTES;

/// Prepared standard HKDF-SHA256 expansion from one 32-byte PRK.
///
/// Use this owner for independent contexts under the same PRK. Its keyed state
/// is erased on drop.
pub struct HkdfSha256(PreparedHmac<Sha256>);

impl HkdfSha256 {
    /// Extract a standard PRK over the ordered concatenation of the input parts.
    #[must_use]
    pub fn extract(salt: &[u8], ikm: &[&[u8]]) -> Zeroizing<[u8; 32]> {
        PreparedHmac::<Sha256>::new(salt).into_tag(ikm.iter().copied())
    }

    /// Prepare the keyed state for independent expansions.
    #[must_use]
    pub fn new(prk: &[u8; 32]) -> Self {
        Self(PreparedHmac::new(prk))
    }

    /// Expand exact ordered context slices, restarting the counter at one.
    ///
    /// Returns a length error and erases the output if it exceeds 8160 bytes
    /// or if the context plus one digest and counter would overflow C `size_t`.
    pub fn expand(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), Error> {
        Expansion::new(info, output)?.write(&self.0);
        Ok(())
    }

    /// Expand one context from a standard PRK. This validates lengths before
    /// preparing the keyed state, with the same output contract as [`Self::expand`].
    pub fn expand_from_prk(prk: &[u8; 32], info: &[&[u8]], output: &mut [u8]) -> Result<(), Error> {
        expand_once(info, output, || Self::new(prk).0)
    }
}

/// Exact `GNUNET_CRYPTO_hkdf_gnunet`: concatenate info slices without lengths
/// or NUL terminators. This differs from standard HKDF-SHA256's extract step.
/// Output is erased on an invalid output or context length.
pub fn hkdf_gnunet(
    salt: &[u8],
    ikm: &[u8],
    info: &[&[u8]],
    output: &mut [u8],
) -> Result<(), Error> {
    expand_once(info, output, || {
        PreparedHmac::new(hmac512_parts(salt, &[ikm]).as_ref())
    })
}

pub(crate) fn hkdf256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    expand_once(&[info], output, || {
        HkdfSha256::new(&HkdfSha256::extract(salt, &[ikm])).0
    })
}

fn expand_once(
    info: &[&[u8]],
    output: &mut [u8],
    prepare: impl FnOnce() -> PreparedHmac<Sha256>,
) -> Result<(), Error> {
    let expansion = Expansion::new(info, output)?;
    if !expansion.output.is_empty() {
        expansion.write(&prepare());
    }
    Ok(())
}

struct Expansion<'info, 'output> {
    info: &'info [&'info [u8]],
    output: &'output mut [u8],
}

impl<'info, 'output> Expansion<'info, 'output> {
    fn new(info: &'info [&'info [u8]], output: &'output mut [u8]) -> Result<Self, Error> {
        if output.len() > MAX_OUTPUT {
            output.zeroize();
            return Err(Error::InvalidInput);
        }
        if let Err(error) = check_context_lengths(info.iter().map(|part| part.len()), usize::MAX) {
            output.zeroize();
            return Err(error);
        }
        Ok(Self { info, output })
    }

    fn write(self, mac: &PreparedHmac<Sha256>) {
        // Every chunk that can feed the next block is a full digest.
        let mut previous: &[u8] = &[];
        for (chunk, counter) in self.output.chunks_mut(DIGEST_BYTES).zip(1..=u8::MAX) {
            let next: Zeroizing<[u8; DIGEST_BYTES]> = mac.tag(
                once(previous)
                    .chain(self.info.iter().copied())
                    .chain(once(slice::from_ref(&counter))),
            );
            chunk.copy_from_slice(&next[..chunk.len()]);
            previous = chunk;
        }
    }
}

// GNUnet's C expand checks the combined context and reserves room for the
// previous digest and counter. An explicit ceiling models narrower size_t.
fn check_context_lengths(
    lengths: impl IntoIterator<Item = usize>,
    maximum: usize,
) -> Result<(), Error> {
    let total = lengths
        .into_iter()
        .try_fold(DIGEST_BYTES + 1, |total, len| total.checked_add(len))
        .ok_or(Error::Overflow)?;
    if total > maximum {
        return Err(Error::Overflow);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "KDF boundary and framing assertions."
    )]
    use super::*;
    use crate::test_support::hex;

    #[test]
    fn rfc4231_short_and_hashed_keys() -> Result<(), Error> {
        // RFC 4231 sections 4.2 and 4.7. Separate message slices exercise the
        // streaming contract used by RFC6979 and GNUnet's ordered KDF context.
        let cases: [(&[u8], &[u8], &str, &str); 2] = [
            (
                &[0x0b; 20],
                b"Hi There",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            ),
            (
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
                "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
            ),
        ];
        for (key, message, expected256, expected512) in cases {
            let parts = [&message[..3], &[], &message[3..]];
            assert_eq!(*HkdfSha256::extract(key, &parts), hex::<32>(expected256)?);
            assert_eq!(*hmac512_parts(key, &parts), hex::<64>(expected512)?);
        }
        Ok(())
    }

    #[test]
    fn split_info_has_no_framing_and_oversized_output_is_erased() -> Result<(), Error> {
        let mut whole = [0; 97];
        let mut split = [0; 97];
        hkdf_gnunet(b"salt", b"input", &[b"context"], &mut whole)?;
        hkdf_gnunet(b"salt", b"input", &[b"con", b"", b"text"], &mut split)?;
        assert_eq!(whole, split);
        let mut oversized = [0xa5; 255 * 32 + 1];
        assert_eq!(
            hkdf_gnunet(b"salt", b"input", &[], &mut oversized),
            Err(Error::InvalidInput)
        );
        assert_eq!(oversized, [0; 255 * 32 + 1]);
        Ok(())
    }

    #[test]
    fn prepared_expansion_reaches_counter_255_and_restarts_for_a_new_context() -> Result<(), Error>
    {
        // HKDF expand vectors generated independently with Python stdlib HMAC.
        let expand = HkdfSha256::new(&[0x9c; 32]);
        let mut output = [0; MAX_OUTPUT];
        expand.expand(&[b"an", b"ordered", b"context"], &mut output)?;
        assert_eq!(
            output[MAX_OUTPUT - DIGEST_BYTES..],
            hex::<32>("b452b6fbbbcc01dcb04b71c0bb178d8489e786731906bc1c583a92a84ea07301")?
        );
        expand.expand(&[b"different\0context"], &mut output[..DIGEST_BYTES])?;
        assert_eq!(
            output[..DIGEST_BYTES],
            hex::<32>("3831695427338d3aadb31123cf89a3f8825ce8a4959c5b9b6b46a83adf8d61db")?
        );
        Ok(())
    }

    #[test]
    fn native_size_t_preflight_rejects_sum_and_digest_counter_overflow() {
        assert_eq!(check_context_lengths([], usize::MAX), Ok(()));
        assert_eq!(check_context_lengths([usize::MAX - 33], usize::MAX), Ok(()));
        assert_eq!(
            check_context_lengths([usize::MAX - 32], usize::MAX),
            Err(Error::Overflow)
        );
        assert_eq!(
            check_context_lengths([usize::MAX, 1], usize::MAX),
            Err(Error::Overflow)
        );
        assert_eq!(
            check_context_lengths([usize::MAX - 40, 7], usize::MAX),
            Ok(())
        );
        assert_eq!(
            check_context_lengths([usize::MAX - 40, 8], usize::MAX),
            Err(Error::Overflow)
        );
    }

    #[test]
    fn exact_32_bit_size_t_boundary_uses_the_same_checked_kernel_without_hashing() {
        let maximum = u32::MAX as usize;
        assert_eq!(check_context_lengths([maximum - 33], maximum), Ok(()));
        assert_eq!(
            check_context_lengths([maximum - 32], maximum),
            Err(Error::Overflow)
        );
        assert_eq!(
            check_context_lengths([maximum, 1], maximum),
            Err(Error::Overflow)
        );
        // The same slice can be repeated without allocating multi-GiB input.
        assert_eq!(
            check_context_lengths(core::iter::repeat_n(65535, 65538), maximum),
            Err(Error::Overflow)
        );
        assert_eq!(
            check_context_lengths(core::iter::repeat_n(65535, 65536), maximum),
            Ok(())
        );
    }
}
