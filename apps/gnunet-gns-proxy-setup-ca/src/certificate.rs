//! Generate and encode one local P-256 proxy CA with a checked lifetime.
use crate::{Cause, budget::Budget};
use gnunet_certificate_host::{P256Key, certificate_pem};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, DnValue, IsCa, KeyUsagePurpose,
};
use zeroize::Zeroizing;

pub(super) struct Generated {
    pub certificate: String,
    pub private_key: Zeroizing<String>,
}
pub(super) async fn generate(budget: &Budget) -> Result<Generated, Cause> {
    budget.check().await?;
    let now = time::OffsetDateTime::now_utc();
    let mut name = DistinguishedName::new();
    name.push(DnType::CountryName, "ZZ");
    name.push(DnType::LocalityName, "World");
    name.push(DnType::OrganizationName, "GNU");
    name.push(DnType::OrganizationalUnitName, "GNUnet");
    name.push(DnType::CommonName, "GNS Proxy CA");
    name.push(
        DnType::CustomDnType(vec![1, 2, 840, 113549, 1, 9, 1]),
        DnValue::Ia5String("bounce@gnunet.org".try_into()?),
    );
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.not_before = now
        .checked_sub(time::Duration::minutes(5))
        .ok_or("CA not-before overflow")?;
    params.not_after = now
        .checked_add(time::Duration::days(3650))
        .ok_or("CA expiration overflow")?;
    params.distinguished_name = name;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    params.use_authority_key_identifier_extension = true;
    let key = P256Key::generate()?;
    budget.check().await?;
    let certificate = key.self_signed_with(params)?;
    budget.check().await?;
    let generated = Generated {
        certificate: certificate_pem(&certificate)?,
        private_key: key.pkcs8_pem()?,
    };
    if generated.certificate.len() > 16 * 1024 || generated.private_key.len() > 16 * 1024 {
        return Err("generated CA exceeds the local PEM profile".into());
    }
    budget.check().await?;
    Ok(generated)
}
