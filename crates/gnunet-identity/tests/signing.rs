//! Raw EdDSA signing through a typed identity key.
use gnunet_eddsa::EddsaPublicKey;
use gnunet_identity::{KEY_LEN, KeyType, SecretKey};
use gnunet_types::Error;

#[test]
fn raw_signing_uses_only_the_selected_eddsa_ego() -> Result<(), Error> {
    let ego = SecretKey::anonymous();
    let message = b"identity/sign";
    let signature = ego.sign_raw_eddsa(message).ok_or(Error::InvalidInput)?;
    let mut public = [0; 32];
    public.copy_from_slice(&ego.public_key()?[4..]);
    let public = EddsaPublicKey::from_bytes(public);
    public.verify_message(message, &signature)?;
    assert!(
        public
            .verify_message(b"identity/sign\0", &signature)
            .is_err()
    );

    let mut ecdsa = [0; KEY_LEN];
    ecdsa[..4].copy_from_slice(&KeyType::Ecdsa.value().to_be_bytes());
    assert!(SecretKey::new(ecdsa)?.sign_raw_eddsa(message).is_none());
    Ok(())
}
