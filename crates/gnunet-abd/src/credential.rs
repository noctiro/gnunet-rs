use alloc::vec::Vec;
use core::mem::size_of;
use gnunet_crypto::{
    EddsaPrivateKey,
    gns::{PkeySecret, verify_edkey, verify_pkey},
};
use gnunet_identity::SecretKey;
use gnunet_types::Error;
use gnunet_wire::official::abd::{self, Delegate, Key, SignedDelegate};
use zeroize::Zeroizing;

const KEY_TAG_BYTES: usize = size_of::<u32>();

/// Owned public blindable key including its original BE32 curve type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Principal([u8; abd::KEY_BYTES]);
impl Principal {
    /// Validate the supported official key type; authorization is not implied.
    pub fn new(bytes: [u8; abd::KEY_BYTES]) -> Result<Self, Error> {
        Key::new(&bytes)?;
        Ok(Self(bytes))
    }
    /// Copy an already structurally validated public key.
    #[must_use]
    pub fn from_key(key: Key<'_>) -> Self {
        Self(*key.bytes())
    }
    /// Exact official typed public key.
    #[must_use]
    pub const fn bytes(&self) -> &[u8; abd::KEY_BYTES] {
        &self.0
    }
    /// Borrow its validated wire view, without a panic or crypto operation.
    pub fn view(&self) -> Result<Key<'_>, Error> {
        Key::new(&self.0)
    }
}

/// Caller-observed monotonic time and conservative trusted UTC interval.
#[derive(Clone, Copy, Debug)]
pub struct Time {
    /// Monotonic microseconds in the original query's clock domain.
    pub monotonic_us: u64,
    /// Earliest possible actual UTC microseconds.
    pub utc_earliest_us: u64,
    /// Latest possible actual UTC microseconds.
    pub utc_latest_us: u64,
}
impl Time {
    /// Reject incoherent clock intervals; no clock or UTC is manufactured here.
    pub fn validate(self) -> Result<(), Error> {
        if self.utc_earliest_us > self.utc_latest_us {
            Err(Error::InvalidInput)
        } else {
            Ok(())
        }
    }
    /// Establish strict nonexpiration across the entire trusted UTC interval.
    pub fn valid_until(self, expiration_us: u64) -> Result<(), Error> {
        self.validate()?;
        if expiration_us == u64::MAX {
            return Ok(());
        }
        if self.utc_earliest_us >= expiration_us {
            return Err(Error::Timeout);
        }
        if self.utc_latest_us >= expiration_us {
            return Err(Error::TimeUncertain);
        }
        Ok(())
    }
}

/// Canonical original signed DEL owner. Construction actually verifies both
/// purpose28 and the issuer's signature. It contains no private key material.
pub struct Credential {
    bytes: Vec<u8>,
}
impl Credential {
    /// Authenticate an exact singular GNS record and preserve its signed bytes.
    /// Signed attributes remain byte-for-byte original, including case; graph
    /// role normalization is separate and cannot change the signed payload.
    pub fn verify_record(
        input: &[u8],
        time: Time,
        maximum: usize,
        available: usize,
    ) -> Result<Self, Error> {
        let signed = SignedDelegate::decode(input)?;
        let value = signed.delegate();
        check_attributes(value, maximum)?;
        time.valid_until(value.expiration_us)?;
        authenticate(value, &[signed.signed_bytes()])?;
        Ok(Self {
            bytes: crate::resource::copy(input, available)?,
        })
    }
    /// Restore the C IPC leaf's omitted canonical NUL/length before verifying
    /// its original signature. A raw any-nonzero status never reaches this path.
    pub fn verify_ipc(
        value: Delegate<'_>,
        time: Time,
        maximum: usize,
        available: usize,
    ) -> Result<Self, Error> {
        if value.subject_attribute.is_some() {
            return Err(Error::Unsupported);
        }
        check_attributes(value, maximum)?;
        time.valid_until(value.expiration_us)?;
        let canonical = value.canonical()?;
        if canonical.encoded_len() > available {
            return Err(Error::Capacity);
        }
        canonical.with_signed_parts(|parts| authenticate(value, parts))?;
        let mut bytes = crate::resource::filled(canonical.encoded_len(), 0u8, available)?;
        canonical.encode(&mut bytes)?;
        Ok(Self { bytes })
    }
    /// Borrow the immutable canonical signed record.
    pub fn view(&self) -> Result<SignedDelegate<'_>, Error> {
        SignedDelegate::decode(&self.bytes)
    }
    /// Exact canonical record, suitable for an actual GNS/namestore owner.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Actual retained public allocation, including unused spare capacity.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.bytes.capacity()
    }
}
fn authenticate(delegate: Delegate<'_>, parts: &[&[u8]]) -> Result<(), Error> {
    let public = delegate
        .issuer
        .material()
        .try_into()
        .map_err(|_| Error::Malformed)?;
    let signature = delegate.signature[KEY_TAG_BYTES..]
        .try_into()
        .map_err(|_| Error::Malformed)?;
    match delegate.issuer.kind() {
        abd::PKEY => verify_pkey(public, abd::DELEGATE_PURPOSE, parts, signature),
        abd::EDKEY => verify_edkey(public, abd::DELEGATE_PURPOSE, parts, signature),
        _ => Err(Error::Unsupported),
    }
}
fn check_attributes(value: Delegate<'_>, maximum: usize) -> Result<(), Error> {
    let valid = |s: &[u8]| {
        !s.is_empty() && s.len() <= maximum && !s.contains(&0) && core::str::from_utf8(s).is_ok()
    };
    if !valid(value.issuer_attribute) || value.subject_attribute.is_some_and(|s| !valid(s)) {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

/// Fields granted together under one issuer signature and expiration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Grant<'a> {
    /// Principal to which the issuer grants the role.
    pub subject: Principal,
    /// Issuer role to grant, excluding the canonical NUL.
    pub issuer_attribute: &'a [u8],
    /// Optional role restriction on the subject, excluding the canonical NUL.
    pub subject_attribute: Option<&'a [u8]>,
    /// Absolute UTC expiration in GNUnet microseconds.
    pub expiration_us: u64,
}

/// Issue a real original-key PKEY/EDKEY purpose28 credential. The secret owner
/// is borrowed, temporary seeds/scalars are erased, and no entropy/FFI or native
/// service is hidden here. Public attributes are signed exactly as supplied.
pub fn issue(
    secret: &SecretKey,
    grant: Grant<'_>,
    time: Time,
    maximum: usize,
    available: usize,
) -> Result<Credential, Error> {
    time.valid_until(grant.expiration_us)?;
    let issuer = secret.public_key()?;
    let issuer = Key::new(&issuer)?;
    let mut signature = [0u8; abd::SIGNATURE_BYTES];
    signature[..KEY_TAG_BYTES].copy_from_slice(&issuer.kind().to_be_bytes());
    let fields = Delegate {
        signature: &signature,
        issuer,
        subject: grant.subject.view()?,
        expiration_us: grant.expiration_us,
        issuer_attribute: grant.issuer_attribute,
        subject_attribute: grant.subject_attribute,
    };
    check_attributes(fields, maximum)?;
    let canonical = fields.canonical()?;
    let mut bytes = crate::resource::filled(canonical.encoded_len(), 0u8, available)?;
    canonical.encode(&mut bytes)?;
    let (signature, region) = bytes.split_at_mut(abd::SIGNATURE_BYTES);
    let mut material = Zeroizing::new([0u8; 32]);
    material.copy_from_slice(&secret.expose_serialized()[KEY_TAG_BYTES..]);
    let sig = match issuer.kind() {
        abd::PKEY => PkeySecret::from_bytes(*material)?.sign(abd::DELEGATE_PURPOSE, &[region])?,
        abd::EDKEY => *EddsaPrivateKey::from_seed(*material)
            .sign(abd::DELEGATE_PURPOSE, region)?
            .as_bytes(),
        _ => return Err(Error::Unsupported),
    };
    signature[KEY_TAG_BYTES..].copy_from_slice(&sig);
    Ok(Credential { bytes })
}
