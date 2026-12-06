use crate::{Error, Fault, limits::MAX_URI_BYTES};
use url::Url;

fn check_bytes(input: &[u8]) -> Result<(), Error> {
    if input.len() > MAX_URI_BYTES || input.iter().any(|b| *b <= 0x20 || *b == 0x7f) {
        return Err(Fault::Capacity.into());
    }
    Ok(())
}

fn web_scheme(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
}

fn require_host(url: Url) -> Result<Url, Error> {
    if url.host_str().is_none() {
        return Err(Fault::Unsupported.into());
    }
    Ok(url)
}

/// Validate an actual configured or advertised HTTP(S) URL.
/// Errors carry no username, password, query or path.
pub fn validate_uri(input: &[u8]) -> Result<Url, Error> {
    check_bytes(input)?;
    let url = Url::parse(std::str::from_utf8(input).map_err(|_| Fault::InvalidInput)?)?;
    if !web_scheme(&url) {
        return Err(Fault::Unsupported.into());
    }
    require_host(url)
}

pub(crate) fn resolve_redirect(
    current: &Url,
    location: &[u8],
    limit: usize,
    https_only: bool,
) -> Result<Url, Error> {
    if location.len() > limit {
        return Err(Fault::Capacity.into());
    }
    let next = current.join(std::str::from_utf8(location).map_err(|_| Fault::Malformed)?)?;
    let bytes = next.as_str().as_bytes();
    if bytes.len() > limit {
        return Err(Fault::Capacity.into());
    }
    if !web_scheme(&next) || https_only && next.scheme() != "https" {
        return Err(Fault::PermissionDenied.into());
    }
    check_bytes(bytes)?;
    require_host(next)
}

#[cfg(test)]
#[test]
fn redirect_uses_the_joined_url_and_enforces_the_original_job_limits() -> Result<(), Error> {
    let origin = validate_uri(b"https://example.test/catalog/list")?;
    let location = b"../other?q=a%2Fb";
    let next = resolve_redirect(&origin, location, 128, true)?;
    assert_eq!(next.as_str(), "https://example.test/other?q=a%2Fb");
    assert!(matches!(
        resolve_redirect(&origin, location, next.as_str().len() - 1, true),
        Err(Error::Fault(Fault::Capacity))
    ));
    assert!(matches!(
        resolve_redirect(&origin, b"http://example.test/", 128, true),
        Err(Error::Fault(Fault::PermissionDenied))
    ));
    Ok(())
}
