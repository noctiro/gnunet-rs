//! Certificate-bound ML-KEM recipient opening (RFCs 9629, 9935 and 9936).

use std::borrow::Cow;

use fips203::{
    SharedSecretKey, ml_kem_512, ml_kem_768, ml_kem_1024,
    traits::{Decaps, KeyGen, SerDes},
};
use hkdf::{GenericHkdf, HmacImpl};
use p256::elliptic_curve::pkcs8::{PrivateKeyInfoRef, der::Decode};
use sha2::{Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use x509_parser::x509::SubjectPublicKeyInfo;
use zeroize::{Zeroize, Zeroizing};

use super::{
    Ber, IMPLICIT_OCTETS, Item, OCTETS, RecipientId, SEQUENCE, algorithm, asn1::Der, kem_recipient,
    key_wrap::Algorithm as WrapAlgorithm,
};

const ML_KEM_OID: &[u8] = b"\x60\x86\x48\x01\x65\x03\x04\x04";
const HKDF_OID: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x03";
const SEED_PART_BYTES: usize = 32;
// The encapsulation key in dk is followed by H(ek) and the rejection seed z.
const EXPANDED_TRAILER_BYTES: usize = 32 + SEED_PART_BYTES;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Algorithm {
    MlKem512,
    MlKem768,
    MlKem1024,
}

impl Algorithm {
    fn parse(oid: &[u8]) -> Option<Self> {
        match oid.strip_prefix(ML_KEM_OID)? {
            [1] => Some(Self::MlKem512),
            [2] => Some(Self::MlKem768),
            [3] => Some(Self::MlKem1024),
            _ => None,
        }
    }

    const fn ciphertext_bytes(self) -> usize {
        match self {
            Self::MlKem512 => ml_kem_512::CT_LEN,
            Self::MlKem768 => ml_kem_768::CT_LEN,
            Self::MlKem1024 => ml_kem_1024::CT_LEN,
        }
    }

    fn allows_wrap(self, wrap: WrapAlgorithm) -> bool {
        let minimum = match self {
            Self::MlKem512 => 16,
            Self::MlKem768 => 24,
            Self::MlKem1024 => 32,
        };
        wrap.is_aes() && wrap.key_bytes() >= minimum
    }
}

pub(super) fn supports(oid: &[u8]) -> bool {
    Algorithm::parse(oid).is_some()
}

pub(super) struct Key(KeyMaterial);

enum KeyMaterial {
    MlKem512(Box<ml_kem_512::DecapsKey>),
    MlKem768(Box<ml_kem_768::DecapsKey>),
    MlKem1024(Box<ml_kem_1024::DecapsKey>),
}

impl Key {
    pub(super) fn parse(certificate: &SubjectPublicKeyInfo<'_>, pkcs8: &[u8]) -> Option<Self> {
        let oid = certificate.algorithm.algorithm.as_bytes();
        if certificate.algorithm.parameters.is_some()
            || certificate.subject_public_key.unused_bits != 0
        {
            return None;
        }
        let algorithm = Algorithm::parse(oid)?;
        let pkcs8 = PrivateKeyInfoRef::from_der(pkcs8).ok()?;
        if pkcs8.algorithm.oid.as_bytes() != oid || pkcs8.algorithm.parameters.is_some() {
            return None;
        }
        let public = certificate.subject_public_key.data.as_ref();
        if let Some(embedded) = pkcs8.public_key
            && embedded.as_bytes()? != public
        {
            return None;
        }
        let private = PrivateEncoding::parse(pkcs8.private_key.as_bytes())?;
        let key = match algorithm {
            Algorithm::MlKem512 => {
                KeyMaterial::MlKem512(private.bind::<ml_kem_512::KG, _, _>(public)?)
            }
            Algorithm::MlKem768 => {
                KeyMaterial::MlKem768(private.bind::<ml_kem_768::KG, _, _>(public)?)
            }
            Algorithm::MlKem1024 => {
                KeyMaterial::MlKem1024(private.bind::<ml_kem_1024::KG, _, _>(public)?)
            }
        };
        Some(Self(key))
    }

    fn algorithm(&self) -> Algorithm {
        match self.0 {
            KeyMaterial::MlKem512(_) => Algorithm::MlKem512,
            KeyMaterial::MlKem768(_) => Algorithm::MlKem768,
            KeyMaterial::MlKem1024(_) => Algorithm::MlKem1024,
        }
    }

    fn with_shared<T>(
        &self,
        ciphertext: &[u8],
        use_secret: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Option<T> {
        let secret = match &self.0 {
            KeyMaterial::MlKem512(key) => decapsulate(key.as_ref(), ciphertext)?,
            KeyMaterial::MlKem768(key) => decapsulate(key.as_ref(), ciphertext)?,
            KeyMaterial::MlKem1024(key) => decapsulate(key.as_ref(), ciphertext)?,
        };
        let secret = Zeroizing::new(secret.into_bytes());
        use_secret(secret.as_slice())
    }
}

fn decapsulate<D, C>(key: &D, ciphertext: &[u8]) -> Option<SharedSecretKey>
where
    D: Decaps<CipherText = C, SharedSecretKey = SharedSecretKey>,
    C: SerDes,
    C::ByteArray: for<'a> TryFrom<&'a [u8]>,
{
    let ciphertext = C::try_from_bytes(ciphertext.try_into().ok()?).ok()?;
    key.try_decaps(&ciphertext).ok()
}

#[derive(Clone, Copy)]
struct Seed<'a> {
    d: &'a [u8; SEED_PART_BYTES],
    z: &'a [u8; SEED_PART_BYTES],
}

impl<'a> Seed<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (d, z) = bytes.split_first_chunk()?;
        Some(Self {
            d,
            z: z.try_into().ok()?,
        })
    }

    fn expand<G: KeyGen>(self) -> (G::EncapsKey, G::DecapsKey) {
        G::keygen_from_seed(*self.d, *self.z)
    }
}

enum PrivateEncoding<'a> {
    Seed(Seed<'a>),
    Expanded(&'a [u8]),
    Both { seed: Seed<'a>, expanded: &'a [u8] },
}

impl<'a> PrivateEncoding<'a> {
    fn parse(encoded: &'a [u8]) -> Option<Self> {
        match encoded.first().copied()? {
            IMPLICIT_OCTETS => {
                let seed = Seed::parse(Der::single(encoded, IMPLICIT_OCTETS)?.data)?;
                Some(Self::Seed(seed))
            }
            OCTETS => Some(Self::Expanded(Der::single(encoded, OCTETS)?.data)),
            SEQUENCE => {
                let mut fields = Ber::der_sequence(encoded)?;
                let seed = Seed::parse(fields.take(OCTETS)?.data)?;
                let expanded = fields.take(OCTETS)?.data;
                fields.finish()?;
                Some(Self::Both { seed, expanded })
            }
            _ => None,
        }
    }

    fn bind<G, const EK: usize, const DK: usize>(self, public: &[u8]) -> Option<Box<G::DecapsKey>>
    where
        G: KeyGen,
        G::EncapsKey: SerDes<ByteArray = [u8; EK]>,
        G::DecapsKey: Clone + SerDes<ByteArray = [u8; DK]>,
    {
        let public: &[u8; EK] = public.try_into().ok()?;
        let key = match self {
            Self::Expanded(expanded) => {
                let expanded: &[u8; DK] = expanded.try_into().ok()?;
                let public_end = DK - EXPANDED_TRAILER_BYTES;
                if &expanded[public_end - EK..public_end] != public {
                    return None;
                }
                // The backend checks the embedded key, its hash, and secret coefficients.
                G::DecapsKey::try_from_bytes(*expanded).ok()?
            }
            Self::Seed(seed) | Self::Both { seed, .. } => {
                let (generated, key) = seed.expand::<G>();
                if generated.into_bytes() != *public {
                    return None;
                }
                if let Self::Both { expanded, .. } = self {
                    let actual = Zeroizing::new(key.clone().into_bytes());
                    if !bool::from(actual.as_slice().ct_eq(expanded)) {
                        return None;
                    }
                }
                key
            }
        };
        Some(Box::new(key))
    }
}

enum Kdf {
    Sha256,
    Sha384,
    Sha512,
}

impl Kdf {
    fn parse(oid: &[u8]) -> Option<Self> {
        match oid.strip_prefix(HKDF_OID)? {
            [28] => Some(Self::Sha256),
            [29] => Some(Self::Sha384),
            [30] => Some(Self::Sha512),
            _ => None,
        }
    }

    fn derive(self, secret: &[u8], info: &[u8], kek: &mut [u8]) -> Option<()> {
        match self {
            Self::Sha256 => hkdf::<hmac::Hmac<Sha256>>(secret, info, kek),
            Self::Sha384 => hkdf::<hmac::Hmac<Sha384>>(secret, info, kek),
            Self::Sha512 => hkdf::<hmac::Hmac<Sha512>>(secret, info, kek),
        }
    }
}

fn hkdf<H: HmacImpl>(secret: &[u8], info: &[u8], kek: &mut [u8]) -> Option<()> {
    let (mut prk, derivation) = GenericHkdf::<H>::extract(None, secret);
    prk.as_mut_slice().zeroize();
    derivation.expand(info, kek).ok()
}

pub(super) struct Recipient<'a> {
    key: &'a Key,
    ciphertext: Cow<'a, [u8]>,
    kdf: Kdf,
    wrap: kem_recipient::Wrap<'a>,
}

impl Recipient<'_> {
    pub(super) fn open(self) -> Option<Zeroizing<Vec<u8>>> {
        self.key.with_shared(&self.ciphertext, |secret| {
            self.wrap.open(secret, |secret, info, kek| {
                self.kdf.derive(secret, info, kek)
            })
        })
    }
}

pub(super) fn select<'a>(
    key: &'a Key,
    rid: &RecipientId,
    entry: Item<'a>,
) -> Option<Option<Recipient<'a>>> {
    let Some(info) = kem_recipient::select(rid, entry)? else {
        return Some(None);
    };
    let (oid, params) = algorithm(info.algorithm)?;
    let kem = Algorithm::parse(oid)?;
    if kem != key.algorithm() || params.is_some() || !kem.allows_wrap(info.wrap.algorithm()) {
        return None;
    }
    let size = kem.ciphertext_bytes();
    let ciphertext = info.ciphertext.octets(OCTETS, size)?;
    if ciphertext.len() != size {
        return None;
    }
    let (oid, params) = algorithm(info.kdf)?;
    if params.is_some() {
        return None;
    }
    let kdf = Kdf::parse(oid)?;
    Some(Some(Recipient {
        key,
        ciphertext,
        kdf,
        wrap: info.wrap,
    }))
}

#[cfg(test)]
mod tests;
