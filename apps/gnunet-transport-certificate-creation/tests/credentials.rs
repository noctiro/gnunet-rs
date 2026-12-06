//! Verify the installed credential generator through its positional file arguments.

use p256::{
    Sec1Point,
    ecdsa::{Signature, SigningKey, signature::Verifier},
    pkcs8::DecodePrivateKey,
};
use std::{
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Output},
};
use x509_parser::{parse_x509_certificate, pem::parse_x509_pem};

fn generate(key: &Path, certificate: &Path) -> io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_gnunet-transport-certificate-creation"))
        .arg(key)
        .arg(certificate)
        .output()
}

fn generate_and_verify_pair(key: &Path, certificate: &Path) -> io::Result<Sec1Point> {
    let output = generate(key, certificate)?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "credential generation failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        if fs::metadata(key)?.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::other("private key is accessible to other users"));
        }
    }

    let signing = SigningKey::read_pkcs8_pem_file(key)
        .map_err(|_| io::Error::other("private key is not P-256 PKCS#8 PEM"))?;
    let public = signing.verifying_key().to_sec1_point(false);
    let contents = fs::read(certificate)?;
    let (remainder, pem) = parse_x509_pem(&contents)
        .map_err(|_| io::Error::other("output is not a PEM certificate"))?;
    if pem.label != "CERTIFICATE" || !remainder.iter().all(u8::is_ascii_whitespace) {
        return Err(io::Error::other("expected exactly one PEM certificate"));
    }
    let (remainder, cert) = parse_x509_certificate(&pem.contents)
        .map_err(|_| io::Error::other("output is not a DER certificate"))?;
    if !remainder.is_empty()
        || cert.public_key().subject_public_key.data.as_ref() != public.as_bytes()
    {
        return Err(io::Error::other(
            "certificate does not contain the generated public key",
        ));
    }
    let signature = Signature::from_der(cert.signature_value.data.as_ref())
        .map_err(|_| io::Error::other("invalid ECDSA certificate signature"))?;
    signing
        .verifying_key()
        .verify(cert.tbs_certificate.as_ref(), &signature)
        .map_err(|_| io::Error::other("certificate signature does not verify with its key"))?;
    Ok(public)
}

#[test]
fn creates_and_replaces_matching_credentials() -> io::Result<()> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let key = directory.path().join("transport key.pem");
    let certificate = directory.path().join("transport certificate.pem");

    let original_key = generate_and_verify_pair(&key, &certificate)?;
    let replacement_key = generate_and_verify_pair(&key, &certificate)?;
    if original_key == replacement_key {
        return Err(io::Error::other("regeneration reused the original key"));
    }
    Ok(())
}

#[test]
fn rejects_same_output_path_without_clobbering_it() -> io::Result<()> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let path = directory.path().join("existing file.pem");
    let original = b"original file contents";
    fs::write(&path, original)?;

    let alias = directory.path().join("hard link.pem");
    fs::hard_link(&path, &alias)?;
    let certificate = directory.path().join("new certificate.pem");
    let mut directory_path = OsString::from(&path);
    directory_path.push("/.");
    let directory_path = PathBuf::from(directory_path);
    for (key, cert) in [
        (path.as_path(), path.as_path()),
        (&path, &alias),
        (&directory_path, &certificate),
    ] {
        if generate(key, cert)?.status.success() {
            return Err(io::Error::other(format!(
                "accepted invalid output paths {key:?}, {cert:?}"
            )));
        }
    }
    assert_eq!(
        fs::read(&path)?,
        original,
        "invalid key path clobbered a file"
    );
    assert_eq!(
        fs::read(alias)?,
        original,
        "invalid certificate path clobbered an alias"
    );
    assert!(
        !certificate.try_exists()?,
        "invalid key path published a certificate"
    );
    Ok(())
}

#[test]
fn refuses_aliases_in_case_insensitive_directories() -> io::Result<()> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let key = directory.path().join("credential.pem");
    let certificate = directory.path().join("Credential.pem");
    let original = b"original credential";
    fs::write(&key, original)?;

    if !certificate.try_exists()? {
        // On a case-sensitive filesystem these are legitimate distinct paths.
        generate_and_verify_pair(&key, &certificate)?;
        return Ok(());
    }
    assert!(
        !generate(&key, &certificate)?.status.success(),
        "accepted an existing credential under two names",
    );
    assert_eq!(fs::read(&key)?, original, "changed the existing credential");
    fs::remove_file(&key)?;
    assert!(
        !generate(&key, &certificate)?.status.success(),
        "published a pair to two aliases of the same name",
    );
    assert!(!key.try_exists()?, "left a credential after alias refusal");
    Ok(())
}
