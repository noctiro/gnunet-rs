//! Fixed GNUnet threshold arithmetic, explicit original jobs and real proofs.
//!
//! The `fair` feature adds Paillier equations and scalar recovery for the
//! reference generation transcript. See the package README for the limits of
//! that transcript and the host adapters for job orchestration.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "alloc")]
mod aggregate;
#[cfg(feature = "alloc")]
mod combine;
mod elgamal;
mod error;
#[cfg(feature = "fair")]
mod fair;
#[cfg(feature = "fair")]
mod fair_prover;
mod field;
mod local_share;
mod partial;
#[cfg(feature = "alloc")]
mod polynomial;
#[cfg(feature = "fair")]
mod recovery;
#[cfg(feature = "alloc")]
mod roster;

#[cfg(feature = "alloc")]
pub use aggregate::{AggregateContribution, AggregateJob, AggregateMaterial};
#[cfg(feature = "alloc")]
pub use combine::CombineJob;
pub use elgamal::{
    Ciphertext, CiphertextCheck, EncryptJob, LocalDecryptJob, Plaintext, PlaintextGenerate,
};
pub use error::{Error, Limits, Progress};
#[cfg(feature = "fair")]
pub use fair::{FairEquationCheck, FairEquationResult};
#[cfg(feature = "fair")]
pub use fair_prover::FairProver;
pub use field::{Element, Group, MembershipJob, Scalar, ShareCheck, Subgroup};
pub use gnunet_types::Entropy;
pub use local_share::{LocalShare, LocalShareJob};
pub use partial::authenticate_element;
pub use partial::{
    PartialProver, PartialVerifier, Participant, SignedPartial, UnsignedPartial, VerifiedPartial,
};
#[cfg(feature = "alloc")]
pub use polynomial::{
    CommitmentJob, Commitments, Evaluation, Polynomial, PolynomialCheck, PolynomialGenerator,
    presecret_hash,
};
#[cfg(feature = "fair")]
pub use recovery::FairRecoveryJob;
#[cfg(feature = "alloc")]
pub use roster::{Roster, RosterBuilder, RosterCheck};

/// Exact fixed field/scalar size in the public1024-bit profile.
pub use gnunet_wire::official::secretsharing::FIELD_BYTES;
