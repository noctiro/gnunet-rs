//! Cipher suite definitions shared by TLS and QUIC.
use crate::{aead, schedule};
use rustls::{
    CipherSuite, SupportedCipherSuite, Tls13CipherSuite,
    crypto::{CipherSuiteCommon, hash::Hash, tls13::Hkdf},
};
#[cfg(feature = "tls12")]
use rustls::{
    SignatureScheme, Tls12CipherSuite,
    crypto::{KeyExchangeAlgorithm, tls12::Prf},
};

#[cfg(feature = "tls12")]
const ECDSA_SIGNATURES: &[SignatureScheme] = &[
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];
#[cfg(feature = "tls12")]
const RSA_SIGNATURES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

const SHA256: Schedule = Schedule {
    hash: &schedule::SHA256,
    hkdf: &schedule::HKDF_SHA256,
    #[cfg(feature = "tls12")]
    prf: &schedule::PRF_SHA256,
};
const SHA384: Schedule = Schedule {
    hash: &schedule::SHA384,
    hkdf: &schedule::HKDF_SHA384,
    #[cfg(feature = "tls12")]
    prf: &schedule::PRF_SHA384,
};
const AES128: CipherPrimitives = CipherPrimitives {
    aead: &aead::AES128_GCM,
    schedule: SHA256,
    record_limit: 1 << 24,
};
const AES256: CipherPrimitives = CipherPrimitives {
    aead: &aead::AES256_GCM,
    schedule: SHA384,
    record_limit: 1 << 24,
};
const CHACHA: CipherPrimitives = CipherPrimitives {
    aead: &aead::CHACHA20_POLY1305,
    schedule: SHA256,
    record_limit: u64::MAX,
};

static TLS13_AES128: Tls13CipherSuite = AES128.tls13(CipherSuite::TLS13_AES_128_GCM_SHA256);

pub(super) const DEFAULT_SUITES: &[SupportedCipherSuite] = &[
    SupportedCipherSuite::Tls13(&AES256.tls13(CipherSuite::TLS13_AES_256_GCM_SHA384)),
    SupportedCipherSuite::Tls13(&TLS13_AES128),
    SupportedCipherSuite::Tls13(&CHACHA.tls13(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)),
    #[cfg(feature = "tls12")]
    SupportedCipherSuite::Tls12(&AES256.tls12(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        ECDSA_SIGNATURES,
    )),
    #[cfg(feature = "tls12")]
    SupportedCipherSuite::Tls12(&AES128.tls12(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ECDSA_SIGNATURES,
    )),
    #[cfg(feature = "tls12")]
    SupportedCipherSuite::Tls12(&CHACHA.tls12(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        ECDSA_SIGNATURES,
    )),
    #[cfg(feature = "tls12")]
    SupportedCipherSuite::Tls12(&AES256.tls12(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        RSA_SIGNATURES,
    )),
    #[cfg(feature = "tls12")]
    SupportedCipherSuite::Tls12(&AES128.tls12(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        RSA_SIGNATURES,
    )),
    #[cfg(feature = "tls12")]
    SupportedCipherSuite::Tls12(&CHACHA.tls12(
        CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        RSA_SIGNATURES,
    )),
];

struct Schedule {
    hash: &'static dyn Hash,
    hkdf: &'static dyn Hkdf,
    #[cfg(feature = "tls12")]
    prf: &'static dyn Prf,
}

struct CipherPrimitives {
    aead: &'static aead::Algorithm,
    schedule: Schedule,
    record_limit: u64,
}

impl CipherPrimitives {
    const fn common(&self, suite: CipherSuite) -> CipherSuiteCommon {
        CipherSuiteCommon {
            suite,
            hash_provider: self.schedule.hash,
            confidentiality_limit: self.record_limit,
        }
    }

    const fn tls13(&self, suite: CipherSuite) -> Tls13CipherSuite {
        Tls13CipherSuite {
            common: self.common(suite),
            hkdf_provider: self.schedule.hkdf,
            aead_alg: self.aead,
            quic: Some(self.aead),
        }
    }

    #[cfg(feature = "tls12")]
    const fn tls12(
        &self,
        suite: CipherSuite,
        signatures: &'static [SignatureScheme],
    ) -> Tls12CipherSuite {
        Tls12CipherSuite {
            common: self.common(suite),
            prf_provider: self.schedule.prf,
            kx: KeyExchangeAlgorithm::ECDHE,
            sign: signatures,
            aead_alg: self.aead,
        }
    }
}
