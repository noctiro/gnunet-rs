//! Revocation plugin wire/key/PoW rules from fixed gnsrecord_pow.c.
use crate::{
    Clock, Hash, KeyResult, ReturnValue,
    fields::{be32, be64},
    pow,
};
use gnunet_crypto::{gns, hash512, hash512_parts};
use gnunet_types::Error;
/// Exact16-byte Argon2 salt; the C initializer fills its array with no NUL.
pub const SALT: [u8; 16] = *b"GnsRevocationPow";
const PROOF_BYTES: usize = 372;

/// Snapshot of the two required REVOCATION configuration values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RevocationConfig {
    /// Original unsigned32 WORKBITS; host parsing narrows the configured u64.
    pub matching_bits: u32,
    /// Original EPOCH_DURATION microseconds, including FOREVER.
    pub epoch_duration: u64,
}

impl RevocationConfig {
    /// Apply the same unsigned32 narrowing as the native service.
    #[must_use]
    pub const fn from_native_values(workbits: u64, epoch_duration: u64) -> Self {
        Self {
            matching_bits: workbits as u32,
            epoch_duration,
        }
    }
}

/// A caller-owned source for reusable Argon2 work memory.
pub trait Workspace {
    /// Supply at least `pow::MEMORY_BLOCKS` blocks, or report a resource error.
    fn blocks(&mut self) -> Result<&mut [pow::Block], Error>;
}

/// Select fixed or lazily acquired work memory without requiring an allocator.
pub enum Scratch<'a> {
    /// The caller already owns the work blocks.
    Fixed(&'a mut [pow::Block]),
    /// The caller supplies work blocks after proof authentication.
    Provider(&'a mut dyn Workspace),
}

impl Scratch<'_> {
    fn blocks(&mut self) -> Result<&mut [pow::Block], Error> {
        match self {
            Self::Fixed(blocks) => Ok(blocks),
            Self::Provider(workspace) => workspace.blocks(),
        }
    }
}

struct Proof<'a> {
    bytes: &'a [u8],
    kind: u32,
    key: &'a [u8],
}
fn parse(block: &[u8]) -> Result<Option<Proof<'_>>, Error> {
    if block.len() < 280 || u64::from(be32(block, 4)?) + 8 != block.len() as u64 {
        return Ok(None);
    }
    if block.len() < 316 {
        return Ok(None);
    }
    let kind = be32(block, 280)?;
    if ![65536, 65556].contains(&kind) {
        return Ok(None);
    }
    Ok(Some(Proof {
        bytes: &block[8..],
        kind,
        key: &block[280..316],
    }))
}
/// Source get_key hashes serialized type+public-key36 bytes. It does not require
/// a signature, PoW validity, difficulty or expiry. A malformed block writes no key.
pub fn key(block: &[u8]) -> Result<KeyResult, Error> {
    Ok(match parse(block)? {
        Some(proof) => KeyResult {
            status: ReturnValue::Yes,
            key: Some(hash512(proof.key)),
        },
        None => KeyResult {
            status: ReturnValue::No,
            key: None,
        },
    })
}
/// Plugin check_block maps every native non-YES PoW result to NO. The input
/// message header type/size is deliberately not an additional block condition.
/// Short missing signatures are safely rejected; the C helper would read outside
/// such an untrusted buffer, so that case is not executed in the C oracle.
/// Scratch is requested once, after authenticating the proof and nonce order.
pub fn check(
    block: &[u8],
    config: RevocationConfig,
    scratch: &mut Scratch<'_>,
    clock: &mut (impl Clock + ?Sized),
) -> Result<ReturnValue, Error> {
    let Some(proof) = parse(block)? else {
        return Ok(ReturnValue::No);
    };
    let Some(mut work) = Verification::new(proof.bytes, config)? else {
        return Ok(ReturnValue::No);
    };
    let memory = scratch.blocks()?;
    while !work.complete() {
        work.step(memory)?;
    }
    work.outcome(clock)
}
/// Original signature-purpose region for one typed public key and timestamp.
/// This is public data, not a signature or proof of possession.
#[must_use]
pub fn signing_message(timestamp: u64, public: &[u8; 36]) -> [u8; 52] {
    let mut region = [0; 52];
    region[..4].copy_from_slice(&52u32.to_be_bytes());
    region[4..8].copy_from_slice(&3u32.to_be_bytes());
    region[8..16].copy_from_slice(&timestamp.to_be_bytes());
    region[16..].copy_from_slice(public);
    region
}
fn parse_proof(bytes: &[u8]) -> Result<Option<Proof<'_>>, Error> {
    if bytes.len() < 308 {
        return Ok(None);
    }
    let kind = be32(bytes, 272)?;
    if ![65536, 65556].contains(&kind) {
        return Ok(None);
    }
    Ok(Some(Proof {
        bytes,
        kind,
        key: &bytes[272..308],
    }))
}
/// Check only the actual original certificate signature. TTL and nonce set are
/// not signed; successful signature checking is not valid work or revocation.
pub fn signature_valid(bytes: &[u8]) -> Result<bool, Error> {
    let Some(proof) = parse_proof(bytes)? else {
        return Ok(false);
    };
    if bytes.len() < PROOF_BYTES {
        return Ok(false);
    }
    let public = proof.key[4..36].try_into().map_err(|_| Error::Truncated)?;
    let signature = bytes[308..PROOF_BYTES]
        .try_into()
        .map_err(|_| Error::Truncated)?;
    let key = proof.key.try_into().map_err(|_| Error::Truncated)?;
    let region = signing_message(be64(bytes, 0)?, key);
    let parts = [&region[..]];
    Ok(match proof.kind {
        65536 => gns::verify_pkey(&public, 3, &parts, &signature),
        65556 => gns::verify_edkey(&public, 3, &parts, &signature),
        _ => return Ok(false),
    }
    .is_ok())
}
/// Allocation-free original proof verification, with one Argon2 hash per step.
/// The immutable borrowed bytes cannot be replaced between signature and work.
/// Caller owns the reusable1MiB scratch and scheduling; there is no hidden task.
pub struct Verification<'a> {
    original: &'a [u8; PROOF_BYTES],
    config: RevocationConfig,
    progress: Progress,
}
#[derive(Default)]
struct Progress {
    next: u8,
    sum: u32,
}

fn authenticate(original: &[u8; PROOF_BYTES]) -> Result<bool, Error> {
    let nonces = original[16..272].as_chunks::<8>().0;
    if nonces.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Ok(false);
    }
    signature_valid(original)
}

impl Progress {
    const fn complete(&self) -> bool {
        self.next == 32
    }

    fn step(
        &mut self,
        original: &[u8; PROOF_BYTES],
        memory: &mut [pow::Block],
    ) -> Result<bool, Error> {
        if self.complete() {
            return Err(Error::Replay);
        }
        let mut input = [0; 52];
        let offset = 16 + usize::from(self.next) * 8;
        input[..8].copy_from_slice(&original[offset..offset + 8]);
        input[8..16].copy_from_slice(&original[..8]);
        input[16..].copy_from_slice(&original[272..308]);
        let mut output = [0; 64];
        pow::hash(&SALT, &input, &mut output, memory)?;
        let score = leading_zeros(&output);
        self.sum = self.sum.checked_add(score).ok_or(Error::Overflow)?;
        self.next += 1;
        Ok(self.complete())
    }

    fn score(&self) -> Option<u32> {
        self.complete().then_some(self.sum / 32)
    }
}

impl<'a> Verification<'a> {
    /// Authenticate the original signature and ordered nonce set before work.
    /// Invalid proofs return None; no PoW hash or clock call occurs here.
    pub fn new(bytes: &'a [u8], config: RevocationConfig) -> Result<Option<Self>, Error> {
        let Some(original) = bytes.first_chunk::<PROOF_BYTES>() else {
            return Ok(None);
        };
        if !authenticate(original)? {
            return Ok(None);
        }
        Ok(Some(Self {
            original,
            config,
            progress: Progress::default(),
        }))
    }
    /// Whether all32 original nonce hashes have actually completed.
    #[must_use]
    pub const fn complete(&self) -> bool {
        self.progress.complete()
    }
    /// Actual completed hash count, independent of service admission or IO.
    #[must_use]
    pub const fn completed_hashes(&self) -> u8 {
        self.progress.next
    }
    /// Execute at most one real hash. Completed work cannot silently restart.
    /// On scratch refusal/error, the original counter and score are unchanged.
    pub fn step(&mut self, memory: &mut [pow::Block]) -> Result<bool, Error> {
        self.progress.step(self.original, memory)
    }
    /// Actual average leading-zero score; absent while any work remains.
    #[must_use]
    pub fn score(&self) -> Option<u32> {
        self.progress.score()
    }
    /// Check current official lifetime after all original work. Keeps the
    /// reference's clock/FOREVER behavior; informational TTL grants no validity.
    pub fn outcome(&self, clock: &mut (impl Clock + ?Sized)) -> Result<ReturnValue, Error> {
        let score = self.score().ok_or(Error::NotReady)?;
        Ok(valid_lifetime(
            score,
            self.config,
            be64(self.original, 0)?,
            clock,
        ))
    }
}
/// Bounded certificate work whose original proof and progress remain owned
/// between steps. Each step uses the same Argon2 operation as [Verification].
pub struct OwnedVerification {
    original: [u8; PROOF_BYTES],
    config: RevocationConfig,
    progress: Progress,
}

impl OwnedVerification {
    /// Authenticate the same proof fields as [Verification::new] and retain
    /// their original bytes without retaining the caller's input buffer.
    pub fn new(bytes: &[u8], config: RevocationConfig) -> Result<Option<Self>, Error> {
        let Some(original) = bytes.first_chunk::<PROOF_BYTES>() else {
            return Ok(None);
        };
        Self::from_original(*original, config)
    }

    /// Take an exact fixed certificate. Structure and signature are checked
    /// before its original work cursor becomes available.
    pub fn from_original(
        original: [u8; PROOF_BYTES],
        config: RevocationConfig,
    ) -> Result<Option<Self>, Error> {
        if !authenticate(&original)? {
            return Ok(None);
        }
        Ok(Some(Self {
            original,
            config,
            progress: Progress::default(),
        }))
    }

    /// The original signed issue time in UTC microseconds.
    #[must_use]
    pub const fn issued_at(&self) -> u64 {
        u64::from_be_bytes(self.original.as_chunks::<8>().0[0])
    }

    /// The original signed issue time in UTC microseconds.
    pub fn issue_time(&self) -> Result<u64, Error> {
        Ok(self.issued_at())
    }

    /// Actual completed nonce hashes in this original work cursor.
    #[must_use]
    pub const fn completed_hashes(&self) -> u8 {
        self.progress.next
    }

    /// Consume all completed work, retaining its exact original and policy.
    /// The returned score grants no time validity until a clock check succeeds.
    pub fn into_completed(self) -> Result<([u8; PROOF_BYTES], u32, RevocationConfig), Error> {
        let score = self.progress.score().ok_or(Error::NotReady)?;
        Ok((self.original, score, self.config))
    }

    /// Identify identical authenticated inputs to the work and lifetime checks.
    /// The informational TTL cannot change those checks. A digest is not a
    /// proof verdict and does not authenticate another original by itself.
    #[must_use]
    pub fn work_digest(&self) -> Hash {
        hash512_parts(&[&self.original[..8], &self.original[16..]])
    }

    /// Execute at most one original nonce hash and return whether all work is complete.
    pub fn step(&mut self, memory: &mut [pow::Block]) -> Result<bool, Error> {
        self.progress.step(&self.original, memory)
    }

    /// The verified UTC deadline, or None if the completed score is insufficient.
    /// The caller must still check the issue time and deadline against UTC.
    pub fn expiration(&self) -> Result<Option<u64>, Error> {
        let score = self.progress.score().ok_or(Error::NotReady)?;
        Ok(expiration(score, self.config, self.issued_at()))
    }
}

/// Count public work-hash leading zero bits, from0 through512.
#[must_use]
pub fn leading_zeros(bytes: &[u8; 64]) -> u32 {
    let mut score = 0;
    for &byte in bytes {
        score += byte.leading_zeros();
        if byte != 0 {
            break;
        }
    }
    score
}
/// Calculate only the original work-score/time policy at a sampled instant.
/// This does not authenticate the supplied score, signature, proof or storage.
/// Actual verified receipts may reuse their fixed score without repeating hashes.
#[must_use]
pub fn valid_at(score: u32, config: RevocationConfig, timestamp: u64, now: u64) -> ReturnValue {
    valid_lifetime(score, config, timestamp, &mut || now)
}
/// Deadline at one explicitly sampled time, when the given score and timestamp
/// meet the lifetime policy. Inputs still require independent authentication.
#[must_use]
pub fn expiration_at(
    score: u32,
    config: RevocationConfig,
    timestamp: u64,
    now: u64,
) -> Option<u64> {
    checked_expiration(score, config, timestamp, &mut || now)
}
/// Deadline established by an already authenticated proof's score and issue
/// time. The caller must still check the issue time and deadline against UTC.
#[must_use]
pub fn expiration(score: u32, config: RevocationConfig, timestamp: u64) -> Option<u64> {
    if score < config.matching_bits || timestamp == u64::MAX {
        return None;
    }
    let epochs = u64::from(score - config.matching_bits) + 1;
    let ttl = config.epoch_duration.saturating_mul(epochs);
    let buffer = if config.epoch_duration == u64::MAX {
        u64::MAX
    } else {
        config.epoch_duration / 10
    };
    Some(timestamp.saturating_add(ttl).saturating_add(buffer))
}

fn valid_lifetime(
    score: u32,
    config: RevocationConfig,
    timestamp: u64,
    clock: &mut (impl Clock + ?Sized),
) -> ReturnValue {
    if checked_expiration(score, config, timestamp, clock).is_some() {
        ReturnValue::Yes
    } else {
        ReturnValue::No
    }
}

fn checked_expiration(
    score: u32,
    config: RevocationConfig,
    timestamp: u64,
    clock: &mut (impl Clock + ?Sized),
) -> Option<u64> {
    let expiration = expiration(score, config, timestamp)?;
    // get_remaining(NEVER) returns FOREVER without reading the clock, even atMAX.
    if timestamp > clock.now() {
        return None;
    }
    if expiration != u64::MAX && expiration <= clock.now() {
        return None;
    }
    Some(expiration)
}

/// Hash bytes are public; a successful key result does not verify revocation.
#[must_use]
pub fn public_key_hash(serialized_key: &[u8; 36]) -> Hash {
    hash512(serialized_key)
}

#[cfg(test)]
mod boundaries {
    extern crate std;

    use super::*;

    fn signed_proof() -> Result<[u8; PROOF_BYTES], Error> {
        let signer = gnunet_crypto::EddsaPrivateKey::from_seed([9; 32]);
        let mut proof = [0; PROOF_BYTES];
        proof[..8].copy_from_slice(&10_u64.to_be_bytes());
        for (index, nonce) in proof[16..272].as_chunks_mut::<8>().0.iter_mut().enumerate() {
            *nonce = (index as u64).to_be_bytes();
        }
        let mut public = [0; 36];
        public[..4].copy_from_slice(&65556_u32.to_be_bytes());
        public[4..].copy_from_slice(signer.public_key().as_bytes());
        proof[272..308].copy_from_slice(&public);
        proof[308..].copy_from_slice(signer.sign(3, &signing_message(10, &public))?.as_bytes());
        Ok(proof)
    }

    #[cfg(feature = "plugins")]
    #[test]
    fn only_authenticated_revocation_requests_scratch_through_nested_consensus() -> Result<(), Error>
    {
        use crate::{
            BlockType,
            bloom::NativeEndian,
            plugins::{Context, Plugin, Work},
        };

        #[derive(Default)]
        struct Refused(usize);
        impl Workspace for Refused {
            fn blocks(&mut self) -> Result<&mut [pow::Block], Error> {
                self.0 += 1;
                Err(Error::Capacity)
            }
        }

        const HEADER: usize = 8;
        const WRAPPERS: usize = 6;
        let plugins = [
            Plugin::Test,
            Plugin::Consensus,
            Plugin::Revocation(RevocationConfig::from_native_values(0, 100)),
        ];
        let ctx = Context::new(&plugins, NativeEndian::native());
        let mut provider = Refused::default();
        let mut work = Work {
            hello: gnunet_hello::Scratch::Fixed(&mut []),
            hello_limits: gnunet_hello::Limits {
                maximum_input_bytes: 0,
                maximum_address_bytes: 0,
                maximum_addresses: 0,
            },
            hello_profile: gnunet_hello::SignatureProfile::Gnunet029,
            pow: Scratch::Provider(&mut provider),
        };
        let mut clock = || 10;
        assert_eq!(
            ctx.check_block(BlockType::TEST, b"ordinary block", &mut work, &mut clock)?,
            ReturnValue::Yes
        );
        assert_eq!(
            ctx.check_block(BlockType::REVOCATION, &[], &mut work, &mut clock)?,
            ReturnValue::No
        );

        let mut frame = [0; WRAPPERS + HEADER + PROOF_BYTES];
        frame[..WRAPPERS].copy_from_slice(&[0, 25, 0, 0, 12, 0]);
        frame[WRAPPERS + 4..WRAPPERS + HEADER].copy_from_slice(&(PROOF_BYTES as u32).to_be_bytes());
        frame[WRAPPERS + HEADER..].copy_from_slice(&signed_proof()?);
        frame[WRAPPERS + HEADER + 308] ^= 1;
        assert_eq!(
            ctx.check_block(BlockType::CONSENSUS_ELEMENT, &frame, &mut work, &mut clock)?,
            ReturnValue::No
        );
        frame[WRAPPERS + HEADER + 308] ^= 1;
        assert_eq!(
            ctx.check_block(BlockType::CONSENSUS_ELEMENT, &frame, &mut work, &mut clock),
            Err(Error::Capacity)
        );
        assert_eq!(provider.0, 1);
        Ok(())
    }

    #[test]
    fn work_identity_requires_each_original_signature_and_ignores_only_ttl() -> Result<(), Error> {
        let config = RevocationConfig {
            matching_bits: 22,
            epoch_duration: 100,
        };
        let mut original = signed_proof()?;
        let mut first = OwnedVerification::new(&original, config)?.ok_or(Error::Authentication)?;
        assert_eq!(first.issue_time()?, 10);
        assert_eq!(first.expiration(), Err(Error::NotReady));
        assert_eq!(first.step(&mut []), Err(Error::Capacity));
        assert_eq!(first.completed_hashes(), 0);
        assert!(!first.step(&mut std::vec![pow::Block::new(); pow::MEMORY_BLOCKS])?);
        assert_eq!(first.completed_hashes(), 1);
        original[8..16].copy_from_slice(&90_u64.to_be_bytes());
        let repeated = OwnedVerification::new(&original, config)?.ok_or(Error::Authentication)?;
        assert_eq!(first.work_digest(), repeated.work_digest());
        original[264..272].copy_from_slice(&32_u64.to_be_bytes());
        let changed = OwnedVerification::new(&original, config)?.ok_or(Error::Authentication)?;
        assert_ne!(first.work_digest(), changed.work_digest());
        original[308] ^= 1;
        assert!(OwnedVerification::new(&original, config)?.is_none());
        assert_eq!(first.into_completed(), Err(Error::NotReady));
        Ok(())
    }

    #[test]
    fn exact_lifetime_boundary_and_two_original_clock_reads() {
        let cfg = RevocationConfig {
            matching_bits: 0,
            epoch_duration: 10,
        };
        for (now, result) in [
            (99, ReturnValue::No),
            (100, ReturnValue::Yes),
            (110, ReturnValue::Yes),
            (111, ReturnValue::No),
        ] {
            let mut reads = 0;
            let mut clock = || {
                reads += 1;
                now
            };
            assert_eq!(valid_lifetime(0, cfg, 100, &mut clock), result);
            assert_eq!(reads, if now < 100 { 1 } else { 2 });
        }
    }
    #[test]
    fn never_timestamp_score_failure_and_saturated_expiration_skip_clock_reads() {
        let mut reads = 0;
        let mut clock = || {
            reads += 1;
            u64::MAX
        };
        let cfg = RevocationConfig {
            matching_bits: 1,
            epoch_duration: u64::MAX,
        };
        assert_eq!(valid_lifetime(0, cfg, 100, &mut clock), ReturnValue::No);
        assert_eq!(
            valid_lifetime(1, cfg, u64::MAX, &mut clock),
            ReturnValue::No
        );
        assert_eq!(valid_lifetime(1, cfg, 100, &mut clock), ReturnValue::Yes);
        assert_eq!(reads, 1);
    }
    #[test]
    fn source_epoch_score_and_clock_continuation_are_not_replaced_with_ttl_field() {
        assert_eq!(
            RevocationConfig::from_native_values(u64::MAX, 10).matching_bits,
            u32::MAX
        );
        let cfg = RevocationConfig::from_native_values(u64::from(u32::MAX) + 3, 10);
        let mut seq = [100, 120].into_iter();
        let mut clock = || seq.next().unwrap_or(0);
        assert_eq!(valid_lifetime(3, cfg, 100, &mut clock), ReturnValue::Yes);
        let mut clock = || 121;
        assert_eq!(valid_lifetime(3, cfg, 100, &mut clock), ReturnValue::No);
    }
}
