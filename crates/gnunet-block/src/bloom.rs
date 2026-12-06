//! Exact native nonce and GNUnet container Bloom bit selection.
use crate::{BlockType, GroupState, Hash, ReturnValue};
use gnunet_types::Error;
use sha2::{Digest, Sha512};

#[cfg(feature = "alloc")]
mod owned;
#[cfg(feature = "alloc")]
pub use owned::OwnedBloomGroup;

const NONCE_LEN: usize = size_of::<u32>();

/// Native unsigned32 serialization profile; it is not network byte order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeEndian {
    /// Little-endian C process.
    Little,
    /// Big-endian C process.
    Big,
}
impl NativeEndian {
    /// Current Rust target's C-compatible unsigned32 byte order.
    #[must_use]
    pub const fn native() -> Self {
        if cfg!(target_endian = "little") {
            Self::Little
        } else {
            Self::Big
        }
    }
    fn encode(self, value: u32) -> [u8; 4] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }
    fn decode(self, value: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(value),
            Self::Big => u32::from_be_bytes(value),
        }
    }
}
/// SHA512(original64 || native packed uint32), exactly68 input bytes.
#[must_use]
pub fn mingle_hash(hash: &Hash, mingle: u32, profile: NativeEndian) -> Hash {
    let mut hasher = Sha512::new_with_prefix(hash);
    hasher.update(profile.encode(mingle));
    hasher.finalize().into()
}
/// Source unsigned32 multiplication wraps before division; minimum8/max32768.
#[must_use]
pub fn compute_size(entry_count: u32, k: u32) -> usize {
    if entry_count > 32768 {
        return 32768;
    }
    let ideal = entry_count.wrapping_mul(k) / 4;
    let mut size = 8u32;
    while size < 32768 && size < ideal {
        size *= 2;
    }
    size as usize
}

#[derive(Clone, Copy, Debug)]
struct Format {
    kind: BlockType,
    rounds: u32,
    profile: NativeEndian,
}

impl Format {
    const fn active(self, bit_bytes: usize) -> bool {
        self.rounds != 0 && bit_bytes != 0
    }
}

struct Seed<'a> {
    nonce: [u8; NONCE_LEN],
    bits: Option<&'a [u8]>,
}

impl<'a> Seed<'a> {
    fn restore(
        size: usize,
        raw: Option<&'a [u8]>,
        fresh_nonce: u32,
        profile: NativeEndian,
    ) -> Result<Self, Error> {
        u32::try_from(size).map_err(|_| Error::Capacity)?;
        let Some(raw) = raw else {
            return Ok(Self {
                nonce: profile.encode(fresh_nonce),
                bits: None,
            });
        };
        let (nonce, bits) = raw
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(Error::Truncated)?;
        Ok(Self {
            nonce: *nonce,
            bits: (bits.len() == size).then_some(bits),
        })
    }
}

/// A native Bloom-backed group borrowing only the caller's exact filter bytes.
/// k0 or size0 retains source's group-with-NULL-filter semantics. Values k above
/// INT32_MAX follow the observed two's-complement signed iteration profile:
/// zero rounds, test true, add no-op. No file-counter mode is used by BLOCK.
#[derive(Debug)]
pub struct BloomGroup<'a> {
    format: Format,
    bytes: &'a mut [u8],
    nonce: u32,
}
impl<'a> BloomGroup<'a> {
    /// Restore optional serialized state or clear a fresh group. Short raw<4 is
    /// rejected before changing storage. Wrong raw filter length preserves nonce
    /// but creates a new empty filter, as bg_bf.c. Fresh nonce is caller-supplied;
    /// production entropy must sample0..UINT32_MAX, excluding UINT32_MAX.
    pub fn new(
        storage: &'a mut [u8],
        kind: BlockType,
        k: u32,
        raw: Option<&[u8]>,
        fresh_nonce: u32,
        profile: NativeEndian,
    ) -> Result<Self, Error> {
        let seed = Seed::restore(storage.len(), raw, fresh_nonce, profile)?;
        if let Some(bits) = seed.bits {
            storage.copy_from_slice(bits);
        } else {
            storage.fill(0);
        }
        Ok(Self {
            format: Format {
                kind,
                rounds: k,
                profile,
            },
            bytes: storage,
            nonce: profile.decode(seed.nonce),
        })
    }
    /// Borrow the current actual filter bits without clearing or restoring them.
    /// The caller owns these bounded bytes and the matching original native
    /// nonce; this creates no new group state and preserves prior admissions.
    pub fn borrow_existing(
        storage: &'a mut [u8],
        kind: BlockType,
        k: u32,
        nonce: u32,
        profile: NativeEndian,
    ) -> Result<Self, Error> {
        u32::try_from(storage.len()).map_err(|_| Error::Capacity)?;
        Ok(Self {
            format: Format {
                kind,
                rounds: k,
                profile,
            },
            bytes: storage,
            nonce,
        })
    }
    /// Imported or caller-selected native nonce.
    #[must_use]
    pub const fn nonce(&self) -> u32 {
        self.nonce
    }
    /// Exact current raw filter bytes, without the serialized native nonce prefix.
    #[must_use]
    pub fn bits(&self) -> &[u8] {
        self.bytes
    }
    /// Address count as the source unsigned C field.
    #[must_use]
    pub const fn rounds(&self) -> u32 {
        self.format.rounds
    }

    fn is_active(&self) -> bool {
        self.format.active(self.bytes.len())
    }
    fn contains_mingled(&self, key: &Hash) -> bool {
        let mut yes = true;
        each_bit(self.bytes.len(), self.format.rounds, key, |bit| {
            yes = self.bytes[bit / 8] & (1u8 << (bit % 8)) != 0;
            yes
        });
        yes
    }
    fn add_mingled(&mut self, key: &Hash) {
        each_bit(self.bytes.len(), self.format.rounds, key, |bit| {
            self.bytes[bit / 8] |= 1u8 << (bit % 8);
            true
        });
    }
    /// Test an actual whole-result hash without changing this group's bits.
    /// This uses the same native nonce mingling and bit addresses as insertion.
    #[must_use]
    pub fn contains(&self, hash: &Hash) -> bool {
        let key = mingle_hash(hash, self.nonce, self.format.profile);
        self.contains_mingled(&key)
    }
    /// A real group with NULL internal filter reports duplicate. A NULL group is
    /// a different state handled by test_and_set(None), which reports not seen.
    pub fn test_and_set(&mut self, hash: &Hash) -> bool {
        let key = mingle_hash(hash, self.nonce, self.format.profile);
        if self.contains_mingled(&key) {
            true
        } else {
            self.add_mingled(&key);
            false
        }
    }

    fn merge_bits(
        &mut self,
        nonce: u32,
        format: Format,
        bits: &[u8],
    ) -> Result<ReturnValue, Error> {
        if self.nonce != nonce || self.bytes.len() != bits.len() {
            return Ok(ReturnValue::No);
        }
        if !self.is_active() {
            return Ok(ReturnValue::Yes);
        }
        if !format.active(bits.len()) {
            return Err(Error::InvalidInput);
        }
        for (left, right) in self.bytes.iter_mut().zip(bits) {
            *left |= *right;
        }
        Ok(ReturnValue::Yes)
    }
}

fn each_bit(bit_bytes: usize, rounds: u32, key: &Hash, mut visit: impl FnMut(usize) -> bool) {
    if bit_bytes == 0 {
        return;
    }
    let bit_count = bit_bytes as u64 * 8;
    let mut hash = *key;
    let mut slot = 0;
    for _ in 0..rounds as i32 {
        if slot == 16 {
            hash = Sha512::digest(hash).into();
            slot = 0;
        }
        let start = slot * 4;
        let word = u32::from_be_bytes([
            hash[start],
            hash[start + 1],
            hash[start + 2],
            hash[start + 3],
        ]);
        let bit = (u64::from(word) % bit_count) as usize;
        if !visit(bit) {
            return;
        }
        slot += 1;
    }
}
impl GroupState for BloomGroup<'_> {
    fn block_type(&self) -> BlockType {
        self.format.kind
    }
    fn serialize_into(&self, output: &mut [u8]) -> Result<Option<usize>, Error> {
        if !self.is_active() {
            return Err(Error::NotReady);
        }
        let len = self
            .bytes
            .len()
            .checked_add(NONCE_LEN)
            .ok_or(Error::Overflow)?;
        if output.len() < len {
            return Err(Error::Capacity);
        }
        output[..NONCE_LEN].copy_from_slice(&self.format.profile.encode(self.nonce));
        output[NONCE_LEN..len].copy_from_slice(self.bytes);
        Ok(Some(len))
    }
    fn mark_seen(&mut self, hashes: &[Hash]) -> crate::MarkSeen {
        for hash in hashes {
            let key = mingle_hash(hash, self.nonce, self.format.profile);
            self.add_mingled(&key);
        }
        crate::MarkSeen::Marked
    }
    fn has_merge(&self) -> bool {
        true
    }
    fn merge_from(&mut self, other: &Self) -> Result<ReturnValue, Error> {
        self.merge_bits(other.nonce, other.format, other.bytes)
    }
}
/// A NULL group is definitively not a duplicate and stores no state.
pub fn test_and_set(group: Option<&mut BloomGroup<'_>>, hash: &Hash) -> bool {
    group.is_some_and(|g| g.test_and_set(hash))
}
