use crate::{
    Error,
    http::validate_http_origin,
    output::{bytes, copy},
};
use gnunet_rest::route::{Router, decode};
use gnunet_types::Error as Fault;
use std::ops::Range;
use zeroize::Zeroizing;

pub(super) const ISSUER_FIELD_BYTES: usize = 4096;

pub(super) struct Issuer {
    pub(super) url: IssuerUrl,
    pub(super) login_ui: Zeroizing<Vec<u8>>,
    pub(super) client_secret: Option<Zeroizing<Vec<u8>>>,
}
impl Issuer {
    pub(super) fn new(
        origin: &[u8],
        login_ui: &[u8],
        client_secret: Option<&[u8]>,
    ) -> Result<Self, Error> {
        let url = IssuerUrl::new(origin)?;
        origin_end(login_ui)?;
        if client_secret
            .is_some_and(|secret| secret.is_empty() || secret.len() > ISSUER_FIELD_BYTES)
        {
            return Err(Fault::InvalidInput.into());
        }
        Ok(Self {
            url,
            login_ui: copy(login_ui)?,
            client_secret: client_secret.map(copy).transpose()?,
        })
    }
}

/// Preserve the exact configured identifier for JWTs, discovery and snapshots.
/// The mounted paths use the same URL with a final slash removed, if present.
pub(super) struct IssuerUrl {
    original: Zeroizing<Vec<u8>>,
    path: Range<usize>,
}
impl IssuerUrl {
    fn new(original: &[u8]) -> Result<Self, Error> {
        let start = origin_end(original)?;
        if original.contains(&b'?') {
            return Err(Fault::InvalidInput.into());
        }
        let end = original.strip_suffix(b"/").unwrap_or(original).len();
        let path = &original[start..end];
        // URI path characters, excluding a raw semicolon that would terminate
        // the login cookie's Path attribute. Spaces must be percent encoded.
        if path.iter().any(|b| {
            !b.is_ascii_alphanumeric()
                && !matches!(
                    b,
                    b'-' | b'.'
                        | b'_'
                        | b'~'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b'='
                        | b':'
                        | b'@'
                        | b'/'
                        | b'%'
                )
        }) {
            return Err(Fault::InvalidInput.into());
        }
        // Clients can normalize dot segments before sending a request. Check
        // each segment independently so encoded separators cannot hide one.
        let mut scratch = bytes(path.len())?;
        for segment in path.split(|b| *b == b'/').skip(1) {
            let len = decode(segment, &mut scratch, false).map_err(|_| Fault::InvalidInput)?;
            let decoded = &scratch[..len];
            if decoded.is_empty()
                || matches!(decoded, b"." | b"..")
                || decoded.iter().any(|b| matches!(b, b'/' | b'\\'))
            {
                return Err(Fault::InvalidInput.into());
            }
        }
        Ok(Self {
            original: copy(original)?,
            path: start..end,
        })
    }

    pub(super) fn original(&self) -> &[u8] {
        &self.original
    }

    pub(super) fn base(&self) -> &[u8] {
        &self.original[..self.path.end]
    }

    pub(super) fn prefix(&self) -> &[u8] {
        &self.original[self.path.clone()]
    }

    pub(super) fn router(&self) -> Result<Router<'_>, Error> {
        Ok(Router::with_openid_prefix(self.prefix())?)
    }

    pub(super) fn secure(&self) -> bool {
        self.original.starts_with(b"https://")
    }
}

fn origin_end(uri: &[u8]) -> Result<usize, Error> {
    if uri.len() > ISSUER_FIELD_BYTES
        || uri
            .iter()
            .any(|b| matches!(b, 0..=32 | 127..=255 | b'#' | b'\\'))
    {
        return Err(Fault::InvalidInput.into());
    }
    let authority = uri
        .strip_prefix(b"https://")
        .or_else(|| uri.strip_prefix(b"http://"))
        .ok_or(Fault::InvalidInput)?;
    let end = uri.len() - authority.len()
        + authority
            .iter()
            .position(|b| matches!(b, b'/' | b'?'))
            .unwrap_or(authority.len());
    validate_http_origin(&uri[..end]).map_err(|_| Fault::InvalidInput)?;
    Ok(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuer_rejects_ambiguous_or_unroutable_urls() {
        for invalid in [
            b"https:///tenant".as_slice(),
            b"https://user@issuer.test/tenant",
            b"https://issuer.test:99999/tenant",
            b"https://issuer.test/tenant?query",
            b"https://issuer.test/tenant#fragment",
            b"https://issuer.test/tenant;scope",
            b"https://issuer.test/tenant//scope",
            b"https://issuer.test/tenant/%2E%2e/scope",
            b"https://issuer.test/tenant%2fscope",
            b"https://issuer.test/tenant%00scope",
            b"https://issuer.test/tenant%g0",
        ] {
            assert!(matches!(
                IssuerUrl::new(invalid),
                Err(Error::Core(Fault::InvalidInput))
            ));
        }
    }
}
